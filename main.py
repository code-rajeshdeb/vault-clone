"""
Vault Clone — Redacted Secret Browser + Self-Serve Add Key
==========================================================
A read-only redacted mirror of OpenBao production secrets.
Syncs paths/keys every 5 minutes, redacts values at ingest (never stores raw),
and provides a self-serve Add Key form that triggers Slack approval.

Security: Redact-at-ingest — original values are NEVER stored in memory or disk.
"""

import asyncio
import base64
import logging
import os
import re
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlencode

import httpx
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

# =============================================================================
# Configuration
# =============================================================================

VAULT_ADDR = os.environ.get("VAULT_ADDR", "https://vault.example.com")
VAULT_TOKEN_FILE = os.environ.get("VAULT_TOKEN_FILE", "/token/vault-token")
VAULT_MOUNT = os.environ.get("VAULT_MOUNT", "secret")
SYNC_INTERVAL = int(os.environ.get("SYNC_INTERVAL", "300"))  # 5 minutes
MAX_CONCURRENCY = int(os.environ.get("MAX_CONCURRENCY", "10"))
APPROVAL_HANDLER_URL = os.environ.get(
    "APPROVAL_HANDLER_URL",
    "http://approval-handler.argo-access-control.svc:8080",
)

# Google OAuth SSO
GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "")
GOOGLE_REDIRECT_URI = os.environ.get(
    "GOOGLE_REDIRECT_URI", "https://vault-updater.example.com/auth/google/callback"
)
ALLOWED_EMAIL_DOMAIN = os.environ.get("ALLOWED_EMAIL_DOMAIN", "example.com")
SESSION_SECRET_KEY = os.environ.get("SESSION_SECRET_KEY", secrets.token_hex(32))
SESSION_MAX_AGE = 604800  # 7 days
SESSION_COOKIE = "vc_session"

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v3/userinfo"

# Public paths that don't require auth
PUBLIC_PREFIXES = ("/auth/", "/health")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("vault-clone")


# =============================================================================
# Session Helpers — Signed cookie-based auth (no DB needed)
# =============================================================================

_serializer = URLSafeTimedSerializer(SESSION_SECRET_KEY)


def create_session_cookie(email: str, name: str = "") -> str:
    """Create a signed session token containing user email and name."""
    return _serializer.dumps({"email": email, "name": name})


def get_current_user(request: Request) -> Optional[dict]:
    """Read session cookie and return user dict or None."""
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    try:
        data = _serializer.loads(token, max_age=SESSION_MAX_AGE)
        return data  # {"email": "...", "name": "..."}
    except (BadSignature, SignatureExpired):
        return None


# =============================================================================
# Redaction Logic — SECURITY CRITICAL
# =============================================================================

# Base64 pattern: long runs of [A-Za-z0-9+/=]
_BASE64_RE = re.compile(r"^[A-Za-z0-9+/=]{20,}$")


def redact_value(value: str) -> str:
    """Redact a secret value, showing only first/last character hints.

    This function is the ONLY place raw values are processed.
    The return value is the ONLY thing stored — originals are never persisted.
    """
    if not value:
        return "(empty)"
    # Detect binary/non-printable
    if not value.isprintable():
        return f"(binary data — {len(value)} bytes)"
    # Detect base64-encoded data
    if _BASE64_RE.match(value) and len(value) > 40:
        return f"(base64 — {len(value)} chars)"
    n = len(value)
    if n == 1:
        return "*"
    if n == 2:
        return f"*{value[-1]}"
    # Truncate display for very long values
    if n > 200:
        return f"{value[0]}{'*' * 8}...{'*' * 8}{value[-1]} ({n} chars)"
    return f"{value[0]}{'*' * (n - 2)}{value[-1]}"


def detect_value_type(value: str) -> str:
    """Detect the type of value for display purposes."""
    if not value:
        return "empty"
    if not value.isprintable():
        return "binary"
    if _BASE64_RE.match(value) and len(value) > 40:
        return "base64"
    # Check for JSON
    stripped = value.strip()
    if (stripped.startswith("{") and stripped.endswith("}")) or (
        stripped.startswith("[") and stripped.endswith("]")
    ):
        return "json"
    if "\n" in value:
        return "multiline"
    return "string"


# =============================================================================
# Vault Cache — Double-Buffered In-Memory Store
# =============================================================================


class VaultCache:
    """Thread-safe double-buffered cache for redacted vault data.

    SECURITY: Only redacted values are ever stored. Raw values from OpenBao
    are processed by redact_value() inline and immediately discarded.
    """

    def __init__(self):
        # Active cache served to UI
        self._data: dict = {}
        # Metadata
        self._last_sync: Optional[datetime] = None
        self._sync_error: Optional[str] = None
        self._syncing: bool = False
        self._path_count: int = 0
        self._key_count: int = 0

    @property
    def last_sync(self) -> Optional[datetime]:
        return self._last_sync

    @property
    def sync_error(self) -> Optional[str]:
        return self._sync_error

    @property
    def is_syncing(self) -> bool:
        return self._syncing

    @property
    def path_count(self) -> int:
        return self._path_count

    @property
    def key_count(self) -> int:
        return self._key_count

    def get_tree(self) -> dict:
        """Get the full path tree for browse view."""
        return self._data

    def get_path(self, path: str) -> Optional[dict]:
        """Get data for a specific path."""
        return self._data.get(path)

    def get_all_paths(self) -> list[str]:
        """Get all paths sorted alphabetically."""
        return sorted(self._data.keys())

    def search_paths(self, query: str) -> list[str]:
        """Search paths by substring match."""
        q = query.lower()
        return sorted(p for p in self._data if q in p.lower())

    def swap(self, new_data: dict):
        """Atomically swap the active cache with new data (double-buffer)."""
        self._data = new_data
        self._path_count = len(new_data)
        self._key_count = sum(len(v.get("keys", {})) for v in new_data.values())
        self._last_sync = datetime.now(timezone.utc)
        self._sync_error = None
        self._syncing = False

    def set_error(self, error: str):
        self._sync_error = error
        self._syncing = False

    def set_syncing(self):
        self._syncing = True


# Global cache instance
cache = VaultCache()


# =============================================================================
# Vault Sync Engine
# =============================================================================


def _get_vault_token() -> str:
    """Read vault token from file (memory-only volume)."""
    token_path = Path(VAULT_TOKEN_FILE)
    if token_path.exists():
        return token_path.read_text().strip()
    # Fallback to env var (for local development only)
    token = os.environ.get("VAULT_TOKEN", "")
    if not token:
        raise RuntimeError("No vault token available")
    return token



# HTTP client for direct OpenBao API calls (bypasses hvac compatibility issues)
_http_client: Optional[httpx.Client] = None
_vault_token: Optional[str] = None


def _get_vault_client() -> httpx.Client:
    """Create/return a persistent httpx client for OpenBao API calls.

    Uses raw HTTP instead of hvac because hvac's KV engine methods
    send incompatible requests to OpenBao (Bad Request on LIST).
    """
    global _http_client, _vault_token
    if _http_client is None:
        _vault_token = _get_vault_token()
        _http_client = httpx.Client(
            base_url=VAULT_ADDR,
            headers={"X-Vault-Token": _vault_token},
            verify=True,
            timeout=30.0,
        )
        # Verify authentication
        resp = _http_client.get("/v1/auth/token/lookup-self")
        if resp.status_code != 200:
            raise RuntimeError(f"Vault token is not authenticated: {resp.status_code}")
        logger.info("Vault token authenticated successfully")
    return _http_client


def _raw_list(client: httpx.Client, path: str) -> list[str]:
    """LIST secrets using raw HTTP GET with ?list=true.

    Uses the KV v2 metadata path: GET /v1/{mount}/metadata/{path}?list=true
    The ?list=true query parameter is the standard way to LIST in Vault/OpenBao
    without relying on the HTTP LIST method which some clients handle incorrectly.
    """
    url = f"/v1/{VAULT_MOUNT}/metadata/{path}".rstrip("/")
    response = client.request("GET", url, params={"list": "true"})
    if response.status_code == 404:
        return []
    response.raise_for_status()
    return response.json().get("data", {}).get("keys", [])


def _raw_read(client: httpx.Client, path: str) -> dict:
    """READ a secret using raw HTTP GET.

    Uses the KV v2 data path: GET /v1/{mount}/data/{path}
    Returns the full response JSON.
    """
    url = f"/v1/{VAULT_MOUNT}/data/{path}"
    response = client.get(url)
    response.raise_for_status()
    return response.json()


async def _list_paths_recursive(client: httpx.Client, path: str = "") -> list[str]:
    """Recursively list all secret paths under the given path.

    Uses BFS with semaphore-limited concurrency.
    Uses raw HTTP calls for OpenBao compatibility.
    """
    paths = []
    semaphore = asyncio.Semaphore(MAX_CONCURRENCY)

    async def _list_level(prefix: str):
        async with semaphore:
            # Small delay to avoid rate limiting
            await asyncio.sleep(0.05)
            try:
                keys = _raw_list(client, prefix)
                tasks = []
                for key in keys:
                    full_path = f"{prefix}{key}" if prefix else key
                    if key.endswith("/"):
                        # It's a folder — recurse
                        tasks.append(_list_level(full_path))
                    else:
                        paths.append(full_path)
                if tasks:
                    await asyncio.gather(*tasks)
            except Exception as e:
                if "404" in str(e) or "Not Found" in str(e):
                    pass  # Path doesn't exist or is empty — skip
                else:
                    logger.warning(f"Error listing path '{prefix}': {e}")

    await _list_level(path)
    return sorted(paths)


async def _sync_vault():
    """Full sync: list all paths, read each secret, redact values, store in cache.

    SECURITY: Raw values are processed by redact_value() inline.
    The original value variable goes out of scope immediately after redaction.
    """
    cache.set_syncing()
    logger.info("Starting vault sync...")
    start = time.monotonic()

    try:
        client = _get_vault_client()
    except Exception as e:
        error_msg = f"Failed to create vault client: {e}"
        logger.error(error_msg)
        cache.set_error(error_msg)
        return

    try:
        all_paths = await _list_paths_recursive(client)
        logger.info(f"Found {len(all_paths)} secret paths")
    except Exception as e:
        error_msg = f"Failed to list paths: {e}"
        logger.error(error_msg)
        cache.set_error(error_msg)
        return

    # Build new cache (double-buffer pattern)
    new_data: dict = {}
    semaphore = asyncio.Semaphore(MAX_CONCURRENCY)

    async def _read_secret(path: str):
        async with semaphore:
            await asyncio.sleep(0.05)  # Rate limit
            try:
                result = _raw_read(client, path)
                # KV v2: data nested under data.data, metadata under data.metadata
                secret_data = result.get("data", {}).get("data", {})
                metadata = result.get("data", {}).get("metadata", {})

                # SECURITY CRITICAL: Redact values inline — never store raw
                redacted_keys = {}
                for key, value in (secret_data or {}).items():
                    str_value = str(value) if not isinstance(value, str) else value
                    redacted_keys[key] = {
                        "redacted": redact_value(str_value),
                        "length": len(str_value),
                        "type": detect_value_type(str_value),
                    }
                    # 'str_value' and 'value' go out of scope after this iteration
                    # GC eligible immediately — never stored

                new_data[path] = {
                    "keys": redacted_keys,
                    "version": metadata.get("version", 0),
                    "created_time": metadata.get("created_time", ""),
                    "updated_time": metadata.get("updated_time", ""),
                    "key_count": len(redacted_keys),
                }
            except Exception as e:
                if "404" in str(e) or "Not Found" in str(e):
                    logger.debug(f"Path '{path}' not found (deleted?)")
                else:
                    logger.warning(f"Error reading secret '{path}': {e}")

    # Read all secrets concurrently
    tasks = [_read_secret(path) for path in all_paths]
    await asyncio.gather(*tasks)

    # Atomic swap — UI instantly sees the new data
    cache.swap(new_data)
    elapsed = time.monotonic() - start
    logger.info(
        f"Vault sync complete: {cache.path_count} paths, "
        f"{cache.key_count} keys in {elapsed:.1f}s"
    )


async def _sync_loop():
    """Background sync loop — runs every SYNC_INTERVAL seconds."""
    while True:
        try:
            await _sync_vault()
        except Exception as e:
            logger.error(f"Sync loop error: {e}")
            cache.set_error(str(e))
        await asyncio.sleep(SYNC_INTERVAL)


# =============================================================================
# Teams Cache — Fetched from Approval Handler
# =============================================================================

_teams_cache: list[str] = []
_teams_last_fetched: float = 0.0
_TEAMS_CACHE_TTL = 300  # 5 minutes


async def _fetch_teams() -> list[str]:
    """Fetch team names from approval-handler's public endpoint."""
    global _teams_cache, _teams_last_fetched
    now = time.time()
    if _teams_cache and (now - _teams_last_fetched) < _TEAMS_CACHE_TTL:
        return _teams_cache
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(f"{APPROVAL_HANDLER_URL}/api/teams/list")
            if resp.status_code == 200:
                _teams_cache = resp.json().get("teams", [])
                _teams_last_fetched = now
                logger.info(f"Teams cache refreshed: {len(_teams_cache)} teams")
            else:
                logger.warning(f"Failed to fetch teams: {resp.status_code}")
    except Exception as e:
        logger.warning(f"Cannot fetch teams from approval-handler: {e}")
    return _teams_cache


# =============================================================================
# Tree Builder — for browse UI
# =============================================================================


def build_tree(paths: list[str]) -> dict:
    """Build a nested tree structure from flat path list.

    Example:
        ["env/prod/backend/db", "env/prod/backend/api"]
        →  {"env": {"prod": {"backend": {"db": None, "api": None}}}}

    Leaf nodes (secrets) have value None; folders have dict children.
    """
    tree: dict = {}
    for path in paths:
        parts = path.split("/")
        node = tree
        for i, part in enumerate(parts):
            if i == len(parts) - 1:
                # Leaf node — it's a secret
                node[part] = None
            else:
                if part not in node or node[part] is None:
                    node[part] = {}
                node = node[part]
    return tree


def count_secrets_in_subtree(tree: dict) -> int:
    """Count total secrets (leaf nodes) in a subtree."""
    count = 0
    for key, subtree in tree.items():
        if subtree is None:
            count += 1
        else:
            count += count_secrets_in_subtree(subtree)
    return count


# =============================================================================
# FastAPI App
# =============================================================================


@asynccontextmanager
async def lifespan(the_app: FastAPI):
    """Start background sync on startup."""
    sync_task = asyncio.create_task(_sync_loop())
    # Pre-fetch teams on startup
    await _fetch_teams()
    logger.info("Vault clone started — sync loop running")
    yield
    sync_task.cancel()
    try:
        await sync_task
    except asyncio.CancelledError:
        pass
    logger.info("Vault clone shutdown")


app = FastAPI(
    title="Vault Clone",
    description="Redacted secret browser for OpenBao production",
    lifespan=lifespan,
)

templates = Jinja2Templates(directory="templates")

# Add custom Jinja2 filters/globals
templates.env.globals["now"] = lambda: datetime.now(timezone.utc)


# =============================================================================
# Auth Middleware — Require Google SSO on non-public routes
# =============================================================================


@app.middleware("http")
async def auth_middleware(request: Request, call_next):
    """Redirect to /auth/login if user is not authenticated (SSO enabled)."""
    path = request.url.path

    # Always allow public paths
    if any(path.startswith(prefix) for prefix in PUBLIC_PREFIXES):
        return await call_next(request)

    # If Google OAuth is not configured, skip auth (fallback to manual email)
    if not GOOGLE_CLIENT_ID:
        return await call_next(request)

    user = get_current_user(request)
    if not user:
        # For API endpoints, return 401 JSON instead of redirect
        if path.startswith("/api/"):
            return JSONResponse(status_code=401, content={"detail": "Not authenticated"})
        return RedirectResponse(url="/auth/login", status_code=302)

    # Attach user to request.state for downstream handlers
    request.state.user = user
    return await call_next(request)


# =============================================================================
# Auth Routes — Google OAuth2 SSO
# =============================================================================


@app.get("/auth/login", response_class=HTMLResponse)
async def auth_login(request: Request):
    """Show login page (or redirect to /browse if already logged in)."""
    user = get_current_user(request)
    if user:
        return RedirectResponse(url="/browse", status_code=302)
    error = request.query_params.get("error", "")
    return templates.TemplateResponse("login.html", {"request": request, "error": error})


@app.get("/auth/google")
async def auth_google():
    """Redirect to Google's OAuth2 consent screen."""
    params = urlencode({
        "client_id": GOOGLE_CLIENT_ID,
        "redirect_uri": GOOGLE_REDIRECT_URI,
        "response_type": "code",
        "scope": "openid email profile",
        "access_type": "offline",
        "prompt": "select_account",
    })
    return RedirectResponse(url=f"{GOOGLE_AUTH_URL}?{params}")


@app.get("/auth/google/callback")
async def auth_google_callback(request: Request, code: str = ""):
    """Exchange Google auth code for tokens, validate domain, create session."""
    if not code:
        return RedirectResponse(
            url="/auth/login?error=No+authorization+code+received", status_code=302
        )

    try:
        async with httpx.AsyncClient(timeout=10) as client:
            # Exchange code for tokens
            token_resp = await client.post(
                GOOGLE_TOKEN_URL,
                data={
                    "code": code,
                    "client_id": GOOGLE_CLIENT_ID,
                    "client_secret": GOOGLE_CLIENT_SECRET,
                    "redirect_uri": GOOGLE_REDIRECT_URI,
                    "grant_type": "authorization_code",
                },
            )
            if token_resp.status_code != 200:
                logger.error(f"Google token exchange failed: {token_resp.status_code}")
                return RedirectResponse(
                    url="/auth/login?error=Authentication+failed", status_code=302
                )

            tokens = token_resp.json()
            access_token = tokens.get("access_token")
            if not access_token:
                return RedirectResponse(
                    url="/auth/login?error=No+access+token", status_code=302
                )

            # Fetch user info
            userinfo_resp = await client.get(
                GOOGLE_USERINFO_URL,
                headers={"Authorization": f"Bearer {access_token}"},
            )
            if userinfo_resp.status_code != 200:
                return RedirectResponse(
                    url="/auth/login?error=Failed+to+get+user+info", status_code=302
                )

            userinfo = userinfo_resp.json()
    except Exception as e:
        logger.error(f"Google OAuth error: {e}")
        return RedirectResponse(
            url="/auth/login?error=Authentication+error", status_code=302
        )

    email = userinfo.get("email", "")
    name = userinfo.get("name", "")

    # Validate email domain
    if ALLOWED_EMAIL_DOMAIN and not email.endswith(f"@{ALLOWED_EMAIL_DOMAIN}"):
        logger.warning(f"Login rejected: {email} not in @{ALLOWED_EMAIL_DOMAIN}")
        return RedirectResponse(
            url=f"/auth/login?error=Only+@{ALLOWED_EMAIL_DOMAIN}+emails+are+allowed",
            status_code=302,
        )

    # Create signed session cookie and redirect to browse
    cookie_value = create_session_cookie(email, name)
    response = RedirectResponse(url="/browse", status_code=302)
    response.set_cookie(
        key=SESSION_COOKIE,
        value=cookie_value,
        max_age=SESSION_MAX_AGE,
        httponly=True,
        samesite="lax",
        secure=True,
    )
    logger.info(f"Login successful: {email}")
    return response


@app.get("/auth/logout")
async def auth_logout():
    """Clear session cookie and redirect to login."""
    response = RedirectResponse(url="/auth/login", status_code=302)
    response.delete_cookie(SESSION_COOKIE)
    return response


# =============================================================================
# Health Endpoints — NO sensitive data exposed
# =============================================================================


@app.get("/health")
async def health():
    """Liveness probe — always returns OK if app is running."""
    return {"status": "ok"}


@app.get("/health/ready")
async def readiness():
    """Readiness probe — returns OK only after first successful sync."""
    if cache.last_sync is None:
        raise HTTPException(status_code=503, detail="Not synced yet")
    if cache.sync_error:
        raise HTTPException(status_code=503, detail="Sync error")
    return {
        "status": "ok",
        "last_sync": cache.last_sync.isoformat(),
        "paths": cache.path_count,
        "keys": cache.key_count,
    }


# =============================================================================
# Browse Routes
# =============================================================================


@app.get("/", response_class=HTMLResponse)
async def root():
    """Redirect root to browse."""
    return RedirectResponse(url="/browse", status_code=302)


@app.get("/browse", response_class=HTMLResponse)
@app.get("/browse/{path:path}", response_class=HTMLResponse)
async def browse(request: Request, path: str = ""):
    """Browse vault paths — tree view or path detail."""
    search_query = request.query_params.get("q", "").strip()

    # If a specific path has data, show the detail view
    if path and cache.get_path(path):
        path_data = cache.get_path(path)
        # Build breadcrumbs
        parts = path.split("/")
        breadcrumbs = []
        for i, part in enumerate(parts):
            breadcrumbs.append(
                {"name": part, "path": "/".join(parts[: i + 1]), "is_last": i == len(parts) - 1}
            )

        # Pass through form submission feedback (from add-key POST redirect)
        submitted = request.query_params.get("submitted", "")
        error = request.query_params.get("error", "")

        teams = await _fetch_teams()
        return templates.TemplateResponse(
            "path_detail.html",
            {
                "request": request,
                "path": path,
                "path_data": path_data,
                "breadcrumbs": breadcrumbs,
                "cache": cache,
                "submitted": submitted,
                "error": error,
                "user": get_current_user(request),
                "teams": teams,
            },
        )

    # Otherwise show tree browser
    if search_query:
        matching_paths = cache.search_paths(search_query)
    else:
        matching_paths = cache.get_all_paths()

    # Filter to paths under the current prefix
    if path:
        prefix = path.rstrip("/") + "/"
        matching_paths = [p for p in matching_paths if p.startswith(prefix)]

    tree = build_tree(matching_paths)

    # Navigate into the tree to the current prefix
    current_tree = tree
    if path:
        for part in path.strip("/").split("/"):
            if part in current_tree and isinstance(current_tree[part], dict):
                current_tree = current_tree[part]
            else:
                current_tree = {}
                break

    # Build breadcrumbs for tree view
    breadcrumbs = []
    if path:
        parts = path.strip("/").split("/")
        for i, part in enumerate(parts):
            breadcrumbs.append(
                {"name": part, "path": "/".join(parts[: i + 1]), "is_last": i == len(parts) - 1}
            )

    # Get path data for items in tree (to show key count + updated_time)
    items = []
    secret_paths = []  # Collect secret paths for the Add Key dropdown
    for name, subtree in sorted(current_tree.items()):
        full_path = f"{path}/{name}".strip("/") if path else name
        if subtree is None:
            # Leaf node — it's a secret
            path_info = cache.get_path(full_path)
            items.append(
                {
                    "name": name,
                    "path": full_path,
                    "is_folder": False,
                    "key_count": path_info["key_count"] if path_info else 0,
                    "updated_time": path_info.get("updated_time", "") if path_info else "",
                }
            )
            secret_paths.append(full_path)
        else:
            # Folder
            items.append(
                {
                    "name": name,
                    "path": full_path,
                    "is_folder": True,
                    "secret_count": count_secrets_in_subtree(subtree),
                }
            )

    # Pass through form submission feedback (from add-key POST redirect)
    submitted = request.query_params.get("submitted", "")
    error = request.query_params.get("error", "")

    teams = await _fetch_teams()
    return templates.TemplateResponse(
        "browse.html",
        {
            "request": request,
            "path": path,
            "items": items,
            "breadcrumbs": breadcrumbs,
            "search_query": search_query,
            "cache": cache,
            "total_paths": cache.path_count,
            "total_keys": cache.key_count,
            "secret_paths": secret_paths,
            "submitted": submitted,
            "error": error,
            "user": get_current_user(request),
            "teams": teams,
        },
    )


# =============================================================================
# Add Key — Passthrough to Approval Handler (NEVER stores values)
# =============================================================================


@app.get("/add-path", response_class=HTMLResponse)
async def add_path_form(request: Request):
    """Render the Add Path form — for creating new vault paths."""
    prefill_prefix = request.query_params.get("prefix", "")
    # Add trailing slash to prefix if it exists and doesn't already end with one
    if prefill_prefix and not prefill_prefix.endswith("/"):
        prefill_prefix += "/"
    submitted = request.query_params.get("submitted", "")
    error = request.query_params.get("error", "")

    teams = await _fetch_teams()
    return templates.TemplateResponse(
        "add_path.html",
        {
            "request": request,
            "prefill_prefix": prefill_prefix,
            "submitted": submitted,
            "error": error,
            "cache": cache,
            "user": get_current_user(request),
            "teams": teams,
        },
    )


@app.post("/add-path")
async def add_path_submit(
    request: Request,
    vault_path: str = Form(...),
    key_names: list[str] = Form(...),
    key_values: list[str] = Form(...),
    requester_email: str = Form(""),
    team: str = Form(""),
):
    """Submit new path request — forwards to approval-handler (same as add-key)."""
    # Prefer session email (SSO); fall back to form field for non-SSO mode
    user = get_current_user(request)
    if user:
        requester_email = user["email"]
    if not requester_email:
        return RedirectResponse(
            url=f"/add-path?prefix={vault_path}&error=Email+is+required",
            status_code=303,
        )
    if len(key_names) != len(key_values):
        return RedirectResponse(
            url=f"/add-path?prefix={vault_path}&error=Key+and+value+counts+must+match",
            status_code=303,
        )
    if len(key_names) > 10:
        return RedirectResponse(
            url=f"/add-path?prefix={vault_path}&error=Maximum+10+keys+per+request",
            status_code=303,
        )

    pairs = [(k.strip(), v) for k, v in zip(key_names, key_values) if k.strip() and v]
    if not pairs:
        return RedirectResponse(
            url=f"/add-path?prefix={vault_path}&error=At+least+one+key-value+pair+is+required",
            status_code=303,
        )

    vault_keys = [k for k, _ in pairs]
    vault_values = [v for _, v in pairs]

    try:
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post(
                f"{APPROVAL_HANDLER_URL}/api/vault-request",
                json={
                    "requester_email": requester_email,
                    "vault_path": vault_path,
                    "vault_operation": "create-new-path",
                    "vault_keys": vault_keys,
                    "vault_values": vault_values,
                    "source": "vault-clone",
                    "key_exists": False,
                    "team": team,
                },
            )
            if resp.status_code == 200:
                logger.info(
                    f"New path request submitted: path={vault_path}, "
                    f"keys={vault_keys}, requester={requester_email}"
                )
                return RedirectResponse(
                    url=f"/add-path?prefix={vault_path}&submitted=true",
                    status_code=303,
                )
            else:
                error_detail = resp.text[:200]
                logger.error(f"Approval handler error: {resp.status_code} — {error_detail}")
                return RedirectResponse(
                    url=f"/add-path?prefix={vault_path}&error=Approval+handler+returned+{resp.status_code}",
                    status_code=303,
                )
    except httpx.ConnectError:
        logger.error("Cannot connect to approval-handler")
        return RedirectResponse(
            url=f"/add-path?prefix={vault_path}&error=Cannot+connect+to+approval+handler",
            status_code=303,
        )
    except Exception as e:
        logger.error(f"Error submitting path request: {e}")
        return RedirectResponse(
            url=f"/add-path?prefix={vault_path}&error=Internal+error",
            status_code=303,
        )


@app.get("/add-key")
async def add_key_form(request: Request):
    """Redirect to path detail or browse — standalone add-key page removed.

    Adding/editing keys is now done inline on the path detail page.
    """
    prefill_path = request.query_params.get("path", "")
    if prefill_path:
        return RedirectResponse(url=f"/browse/{prefill_path}", status_code=303)
    return RedirectResponse(url="/browse", status_code=303)


@app.post("/add-key")
async def add_key_submit(
    request: Request,
    vault_path: str = Form(...),
    key_names: list[str] = Form(default=[]),
    key_values: list[str] = Form(default=[]),
    delete_keys: list[str] = Form(default=[]),
    requester_email: str = Form(""),
    team: str = Form(""),
):
    """Submit key request(s) — forwards DIRECTLY to approval-handler.

    SECURITY: key_values are NEVER logged, cached, or stored in vault-clone.
    They are forwarded as-is to approval-handler and immediately discarded.
    Supports 1-10 key-value pairs in a single submission.
    Also supports delete-keys: list of key names to remove (sent as separate request).
    """
    # Prefer session email (SSO); fall back to form field for non-SSO mode
    user = get_current_user(request)
    if user:
        requester_email = user["email"]
    if not requester_email:
        return RedirectResponse(
            url=f"/browse/{vault_path}?error=Email+is+required",
            status_code=303,
        )

    # Debug: log raw form data received (values are NOT logged)
    logger.info(
        f"add_key_submit raw: path={vault_path}, "
        f"key_names_count={len(key_names)}, key_values_count={len(key_values)}, "
        f"key_names={key_names}, delete_keys={delete_keys}"
    )

    # --- Handle add/update keys ---
    has_add_update = False
    if key_names and key_values:
        if len(key_names) != len(key_values):
            return RedirectResponse(
                url=f"/browse/{vault_path}?error=Key+and+value+counts+must+match",
                status_code=303,
            )
        if len(key_names) > 10:
            return RedirectResponse(
                url=f"/browse/{vault_path}?error=Maximum+10+keys+per+request",
                status_code=303,
            )
        # Filter out empty pairs
        pairs = [(k.strip(), v) for k, v in zip(key_names, key_values) if k.strip() and v]
        if pairs:
            has_add_update = True
            vault_keys = [k for k, _ in pairs]
            vault_values_list = [v for _, v in pairs]

            existing = cache.get_path(vault_path)
            key_exists = existing and any(k in existing.get("keys", {}) for k in vault_keys)

            try:
                async with httpx.AsyncClient(timeout=30) as client:
                    resp = await client.post(
                        f"{APPROVAL_HANDLER_URL}/api/vault-request",
                        json={
                            "requester_email": requester_email,
                            "vault_path": vault_path,
                            "vault_operation": "add-or-update-key",
                            "vault_keys": vault_keys,
                            "vault_values": vault_values_list,
                            "source": "vault-clone",
                            "key_exists": key_exists,
                            "team": team,
                        },
                    )
                    if resp.status_code == 200:
                        logger.info(
                            f"Vault add/update request submitted: path={vault_path}, "
                            f"keys={vault_keys}, requester={requester_email}"
                        )
                    else:
                        error_detail = resp.text[:200]
                        logger.error(f"Approval handler error (add/update): {resp.status_code} — {error_detail}")
                        return RedirectResponse(
                            url=f"/browse/{vault_path}?error=Approval+handler+returned+{resp.status_code}",
                            status_code=303,
                        )
            except httpx.ConnectError:
                logger.error("Cannot connect to approval-handler")
                return RedirectResponse(
                    url=f"/browse/{vault_path}?error=Cannot+connect+to+approval+handler",
                    status_code=303,
                )
            except Exception as e:
                logger.error(f"Error submitting vault add/update request: {e}")
                return RedirectResponse(
                    url=f"/browse/{vault_path}?error=Internal+error",
                    status_code=303,
                )

    # --- Handle delete keys (separate request) ---
    has_delete = False
    filtered_deletes = [k.strip() for k in delete_keys if k.strip()]
    if filtered_deletes:
        if len(filtered_deletes) > 10:
            return RedirectResponse(
                url=f"/browse/{vault_path}?error=Maximum+10+keys+per+delete+request",
                status_code=303,
            )
        has_delete = True
        try:
            async with httpx.AsyncClient(timeout=30) as client:
                resp = await client.post(
                    f"{APPROVAL_HANDLER_URL}/api/vault-request",
                    json={
                        "requester_email": requester_email,
                        "vault_path": vault_path,
                        "vault_operation": "delete-keys",
                        "vault_keys": filtered_deletes,
                        "vault_values": [],
                        "source": "vault-clone",
                        "key_exists": True,
                        "team": team,
                    },
                )
                if resp.status_code == 200:
                    logger.info(
                        f"Vault delete-keys request submitted: path={vault_path}, "
                        f"delete_keys={filtered_deletes}, requester={requester_email}"
                    )
                else:
                    error_detail = resp.text[:200]
                    logger.error(f"Approval handler error (delete): {resp.status_code} — {error_detail}")
                    return RedirectResponse(
                        url=f"/browse/{vault_path}?error=Approval+handler+returned+{resp.status_code}",
                        status_code=303,
                    )
        except httpx.ConnectError:
            logger.error("Cannot connect to approval-handler")
            return RedirectResponse(
                url=f"/browse/{vault_path}?error=Cannot+connect+to+approval+handler",
                status_code=303,
            )
        except Exception as e:
            logger.error(f"Error submitting vault delete request: {e}")
            return RedirectResponse(
                url=f"/browse/{vault_path}?error=Internal+error",
                status_code=303,
            )

    if not has_add_update and not has_delete:
        return RedirectResponse(
            url=f"/browse/{vault_path}?error=No+changes+to+submit",
            status_code=303,
        )

    return RedirectResponse(
        url=f"/browse/{vault_path}?submitted=true",
        status_code=303,
    )


# =============================================================================
# API Endpoints — for programmatic access (no sensitive data)
# =============================================================================


@app.get("/api/paths")
async def api_list_paths(q: str = ""):
    """List all paths or search by query. Returns only path names, no values."""
    if q:
        return {"paths": cache.search_paths(q), "query": q}
    return {"paths": cache.get_all_paths()}


@app.get("/api/path/{path:path}")
async def api_path_detail(path: str):
    """Get redacted key details for a specific path. Values are always redacted."""
    data = cache.get_path(path)
    if not data:
        raise HTTPException(status_code=404, detail=f"Path '{path}' not found")
    return {"path": path, **data}
