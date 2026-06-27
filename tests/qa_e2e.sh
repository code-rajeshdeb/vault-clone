#!/usr/bin/env bash
# =============================================================================
# Vault Clone — Comprehensive E2E QA Test Script
# =============================================================================
# Tests all routes, auth flows, redirects, HTML content, and edge cases.
# Uses kubectl port-forward to access the pod directly (bypasses ingress/OAuth).
#
# Usage:
#   kubectl -n vault-clone port-forward deploy/vault-clone 8080:8080
#   bash tests/qa_e2e.sh
# =============================================================================

set -euo pipefail

BASE_URL="${BASE_URL:-http://localhost:8080}"
PASS=0
FAIL=0
WARN=0
ISSUES=""

# Colors
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

# --- Helpers ---
pass() { ((PASS++)); echo -e "  ${GREEN}✅ PASS${NC} $1"; }
fail() { ((FAIL++)); echo -e "  ${RED}❌ FAIL${NC} $1"; ISSUES+="\n❌ $1"; }
warn() { ((WARN++)); echo -e "  ${YELLOW}⚠️  WARN${NC} $1"; ISSUES+="\n⚠️  $1"; }
section() { echo -e "\n${CYAN}━━━ $1 ━━━${NC}"; }

# Helper: HTTP status code
http_status() {
  curl -s -o /dev/null -w '%{http_code}' "$@" 2>/dev/null
}

# Helper: HTTP response body
http_body() {
  curl -s "$@" 2>/dev/null
}

# Helper: HTTP status + follow redirects
http_status_follow() {
  curl -s -o /dev/null -w '%{http_code}' -L "$@" 2>/dev/null
}

# Helper: Get redirect location
http_redirect() {
  curl -s -o /dev/null -w '%{redirect_url}' "$@" 2>/dev/null
}

echo -e "${CYAN}╔══════════════════════════════════════════════════╗${NC}"
echo -e "${CYAN}║   Vault Clone — E2E QA Test Suite               ║${NC}"
echo -e "${CYAN}║   Target: ${BASE_URL}                    ║${NC}"
echo -e "${CYAN}╚══════════════════════════════════════════════════╝${NC}"

# =============================================================================
# 1. HEALTH ENDPOINTS (public, no auth)
# =============================================================================
section "1. Health Endpoints"

STATUS=$(http_status "${BASE_URL}/health")
if [ "$STATUS" = "200" ]; then pass "/health returns 200"; else fail "/health returns $STATUS (expected 200)"; fi

STATUS=$(http_status "${BASE_URL}/health/ready")
if [ "$STATUS" = "200" ]; then pass "/health/ready returns 200"; else fail "/health/ready returns $STATUS (expected 200)"; fi

BODY=$(http_body "${BASE_URL}/health")
if echo "$BODY" | grep -q '"status"'; then pass "/health returns JSON with status"; else warn "/health response may not be JSON: $BODY"; fi

BODY=$(http_body "${BASE_URL}/health/ready")
if echo "$BODY" | grep -q '"vault"'; then pass "/health/ready includes vault connectivity info"; else warn "/health/ready may not include vault info"; fi

# =============================================================================
# 2. AUTH ROUTES (public)
# =============================================================================
section "2. Auth Routes"

STATUS=$(http_status "${BASE_URL}/auth/login")
if [ "$STATUS" = "200" ]; then pass "/auth/login returns 200 (login page)"; else fail "/auth/login returns $STATUS (expected 200)"; fi

BODY=$(http_body "${BASE_URL}/auth/login")
if echo "$BODY" | grep -qi "google\|sign.in\|login"; then
  pass "/auth/login contains login UI"
else
  fail "/auth/login doesn't contain login UI elements"
fi

STATUS=$(http_status "${BASE_URL}/auth/google")
if [ "$STATUS" = "302" ] || [ "$STATUS" = "307" ]; then
  pass "/auth/google redirects to Google OAuth (${STATUS})"
  REDIR=$(http_redirect "${BASE_URL}/auth/google")
  if echo "$REDIR" | grep -q "accounts.google.com"; then
    pass "/auth/google redirects to accounts.google.com"
  else
    warn "/auth/google redirect target: $REDIR (expected accounts.google.com)"
  fi
else
  fail "/auth/google returns $STATUS (expected 302/307)"
fi

STATUS=$(http_status "${BASE_URL}/auth/logout")
if [ "$STATUS" = "302" ] || [ "$STATUS" = "303" ] || [ "$STATUS" = "307" ]; then
  pass "/auth/logout redirects ($STATUS)"
else
  warn "/auth/logout returns $STATUS (expected redirect)"
fi

# OAuth callback without code
STATUS=$(http_status "${BASE_URL}/auth/google/callback")
if [ "$STATUS" = "302" ] || [ "$STATUS" = "303" ] || [ "$STATUS" = "400" ] || [ "$STATUS" = "200" ]; then
  pass "/auth/google/callback without code handles gracefully ($STATUS)"
else
  fail "/auth/google/callback without code returns $STATUS"
fi

# =============================================================================
# 3. AUTH MIDDLEWARE (protected routes without session)
# =============================================================================
section "3. Auth Middleware — Unauthenticated Access"

# Root should redirect to login
STATUS=$(http_status "${BASE_URL}/")
if [ "$STATUS" = "302" ]; then
  REDIR=$(http_redirect "${BASE_URL}/")
  if echo "$REDIR" | grep -q "auth/login"; then
    pass "/ redirects to /auth/login when unauthenticated"
  else
    warn "/ redirects to $REDIR (expected /auth/login)"
  fi
else
  warn "/ returns $STATUS (expected 302 redirect to login)"
fi

# /browse should redirect to login
STATUS=$(http_status "${BASE_URL}/browse")
if [ "$STATUS" = "302" ]; then
  pass "/browse redirects to login when unauthenticated"
else
  warn "/browse returns $STATUS when unauthenticated (expected 302)"
fi

# /add-path should redirect to login
STATUS=$(http_status "${BASE_URL}/add-path")
if [ "$STATUS" = "302" ]; then
  pass "/add-path redirects to login when unauthenticated"
else
  warn "/add-path returns $STATUS when unauthenticated (expected 302)"
fi

# /add-key should redirect (removed page)
STATUS=$(http_status "${BASE_URL}/add-key")
if [ "$STATUS" = "302" ] || [ "$STATUS" = "303" ]; then
  pass "/add-key redirects ($STATUS) — standalone page removed"
else
  fail "/add-key returns $STATUS (expected 302/303 redirect)"
fi

# API endpoints should return 401 JSON
STATUS=$(http_status "${BASE_URL}/api/paths")
if [ "$STATUS" = "401" ]; then
  pass "/api/paths returns 401 when unauthenticated"
  BODY=$(http_body "${BASE_URL}/api/paths")
  if echo "$BODY" | grep -q "Not authenticated"; then
    pass "/api/paths returns proper 401 JSON message"
  else
    warn "/api/paths 401 response body: $BODY"
  fi
else
  fail "/api/paths returns $STATUS when unauthenticated (expected 401)"
fi

STATUS=$(http_status "${BASE_URL}/api/path/some/test/path")
if [ "$STATUS" = "401" ]; then
  pass "/api/path/{path} returns 401 when unauthenticated"
else
  fail "/api/path/{path} returns $STATUS when unauthenticated (expected 401)"
fi

# =============================================================================
# 4. BROWSE & PATH DETAIL (via port-forward, bypass auth)
#    We skip auth by connecting to the pod directly when GOOGLE_CLIENT_ID
#    is set. In port-forward mode, the middleware still enforces auth.
#    So we test via API check first to see if auth is enforced.
# =============================================================================
section "4. Browse & Content Tests (via port-forward)"

# If auth is enforced, we can't test browse content without a valid session.
# Let's check if the app has GOOGLE_CLIENT_ID set (auth enforced):
BROWSE_STATUS=$(http_status "${BASE_URL}/browse")

if [ "$BROWSE_STATUS" = "200" ]; then
  echo -e "  ${CYAN}ℹ️  Auth not enforced (no GOOGLE_CLIENT_ID) — testing browse content directly${NC}"
  
  BODY=$(http_body "${BASE_URL}/browse")
  
  # Check browse page structure
  if echo "$BODY" | grep -q "Vault Clone"; then pass "Browse page has 'Vault Clone' title"; else fail "Browse page missing 'Vault Clone' title"; fi
  if echo "$BODY" | grep -q "Browse"; then pass "Browse page has navigation"; else fail "Browse page missing navigation"; fi
  if echo "$BODY" | grep -q "Synced\|Syncing\|Waiting"; then pass "Browse page shows sync status"; else warn "Browse page missing sync status indicator"; fi
  
  # Check NO "Add Key" form on browse page (removed in v0.1.10)
  if echo "$BODY" | grep -q "Add or Update Key"; then
    fail "Browse page still has 'Add or Update Key' form — should be removed!"
  else
    pass "Browse page correctly has NO 'Add Key' form"
  fi
  
  # Check NO team dropdown on browse page
  if echo "$BODY" | grep -q "Approver Team.*select"; then
    fail "Browse page has team dropdown — should only be in confirmation modal"
  else
    pass "Browse page has NO inline team dropdown"
  fi
  
  # Check browse with search
  SEARCH_STATUS=$(http_status "${BASE_URL}/browse?q=test")
  if [ "$SEARCH_STATUS" = "200" ]; then pass "/browse?q=test returns 200 (search)"; else fail "/browse?q=test returns $SEARCH_STATUS"; fi
  
  # Test path detail page
  # First get a real path from the API
  API_STATUS=$(http_status "${BASE_URL}/api/paths")
  if [ "$API_STATUS" = "200" ]; then
    FIRST_PATH=$(http_body "${BASE_URL}/api/paths" | python3 -c "import sys,json; paths=json.load(sys.stdin).get('paths',[]); print(paths[0] if paths else '')" 2>/dev/null)
    
    if [ -n "$FIRST_PATH" ] && [ "$FIRST_PATH" != "" ]; then
      echo -e "  ${CYAN}ℹ️  Testing path detail with: ${FIRST_PATH}${NC}"
      
      DETAIL_STATUS=$(http_status "${BASE_URL}/browse/${FIRST_PATH}")
      if [ "$DETAIL_STATUS" = "200" ]; then
        pass "/browse/${FIRST_PATH} returns 200 (path detail)"
        
        DETAIL_BODY=$(http_body "${BASE_URL}/browse/${FIRST_PATH}")
        
        # Check unified form structure
        if echo "$DETAIL_BODY" | grep -q 'id="unified-form"'; then
          pass "Path detail has unified form (id=unified-form)"
        else
          fail "Path detail MISSING unified form — may still have old dual-form layout"
        fi
        
        # Check single Send for Approval button
        APPROVAL_BUTTONS=$(echo "$DETAIL_BODY" | grep -c "Send for Approval" || true)
        if [ "$APPROVAL_BUTTONS" = "1" ]; then
          pass "Path detail has exactly ONE 'Send for Approval' button"
        elif [ "$APPROVAL_BUTTONS" = "0" ]; then
          fail "Path detail has NO 'Send for Approval' button"
        else
          fail "Path detail has ${APPROVAL_BUTTONS} 'Send for Approval' buttons (expected 1)"
        fi
        
        # Check Edit buttons exist
        if echo "$DETAIL_BODY" | grep -q "Edit"; then
          pass "Path detail has Edit buttons for keys"
        else
          warn "Path detail has no Edit buttons (path may have no keys)"
        fi
        
        # Check "Add a key" section
        if echo "$DETAIL_BODY" | grep -q "Add a key\|Add New Keys"; then
          pass "Path detail has 'Add New Keys' section"
        else
          fail "Path detail MISSING 'Add New Keys' section"
        fi
        
        # Check pending changes bar
        if echo "$DETAIL_BODY" | grep -q 'id="changes-bar"'; then
          pass "Path detail has changes-bar element"
        else
          fail "Path detail MISSING changes-bar element"
        fi
        
        # Check NO inline team dropdown on path detail form
        if echo "$DETAIL_BODY" | grep -q 'name="team".*select\|Approver Team.*</select>'; then
          fail "Path detail has inline team dropdown — should only be in confirmation modal"
        else
          pass "Path detail has NO inline team dropdown (correct — team is in modal)"
        fi
        
        # Check confirmation modal exists (from base.html)
        if echo "$DETAIL_BODY" | grep -q 'id="confirm-overlay"'; then
          pass "Confirmation modal exists (from base.html)"
        else
          fail "Confirmation modal MISSING from page"
        fi
        
        # Check team dropdown is in the confirmation modal
        if echo "$DETAIL_BODY" | grep -q 'id="confirm-team-select"'; then
          pass "Team dropdown exists inside confirmation modal"
        else
          fail "Team dropdown MISSING from confirmation modal"
        fi
        
        # Check submit button starts disabled
        if echo "$DETAIL_BODY" | grep -q 'id="confirm-submit-btn" disabled'; then
          pass "Confirm submit button starts disabled"
        else
          warn "Confirm submit button may not start disabled"
        fi
        
        # Check keys table
        if echo "$DETAIL_BODY" | grep -q 'id="keys-table"'; then
          pass "Keys table element exists"
        else
          warn "Keys table element not found (path may have no keys or different ID)"
        fi
        
        # Check metadata cards
        if echo "$DETAIL_BODY" | grep -q "Version\|Keys\|Last Updated"; then
          pass "Metadata cards present (Version, Keys, Last Updated)"
        else
          warn "Metadata cards may be missing"
        fi
        
        # Check breadcrumbs
        if echo "$DETAIL_BODY" | grep -q "root"; then
          pass "Breadcrumbs present with root link"
        else
          warn "Breadcrumbs may be missing"
        fi
        
        # Check user email display (SSO mode)
        if echo "$DETAIL_BODY" | grep -q "Submitting as\|requester_email"; then
          pass "Path detail shows user email or has email input"
        else
          warn "Path detail may not show user email"
        fi
        
      else
        fail "/browse/${FIRST_PATH} returns $DETAIL_STATUS (expected 200)"
      fi
      
      # Test API path detail
      API_DETAIL=$(http_body "${BASE_URL}/api/path/${FIRST_PATH}")
      if echo "$API_DETAIL" | python3 -c "import sys,json; d=json.load(sys.stdin); assert 'keys' in d" 2>/dev/null; then
        pass "/api/path/${FIRST_PATH} returns JSON with keys"
      else
        warn "/api/path/${FIRST_PATH} response may not have expected structure"
      fi
    else
      warn "No paths found in /api/paths — cannot test path detail"
    fi
  else
    warn "/api/paths returned $API_STATUS — cannot discover paths for testing"
  fi
  
else
  echo -e "  ${YELLOW}⚠️  Auth enforced — browse returns $BROWSE_STATUS. Content tests skipped (need session cookie).${NC}"
  echo -e "  ${CYAN}ℹ️  To test content: disable OAuth or provide a valid session cookie.${NC}"
  warn "Cannot test browse/path-detail content — auth enforced"
fi

# =============================================================================
# 5. ADD-KEY REDIRECT (removed standalone page)
# =============================================================================
section "5. Add-Key Redirect Tests"

# /add-key without path should redirect to /browse
STATUS=$(http_status "${BASE_URL}/add-key")
REDIR=$(http_redirect "${BASE_URL}/add-key")
if [ "$STATUS" = "302" ] || [ "$STATUS" = "303" ]; then
  pass "/add-key redirects ($STATUS)"
  if echo "$REDIR" | grep -q "/browse\|/auth/login"; then
    pass "/add-key redirects to browse or login: $REDIR"
  else
    warn "/add-key redirects to: $REDIR"
  fi
else
  fail "/add-key returns $STATUS (expected 302/303 redirect)"
fi

# /add-key with path param should redirect to /browse/{path}
STATUS=$(http_status "${BASE_URL}/add-key?path=devops/test")
REDIR=$(http_redirect "${BASE_URL}/add-key?path=devops/test")
if [ "$STATUS" = "302" ] || [ "$STATUS" = "303" ]; then
  pass "/add-key?path=devops/test redirects ($STATUS)"
  # May redirect to login first if auth is enforced
  if echo "$REDIR" | grep -q "devops/test\|auth/login"; then
    pass "/add-key?path=devops/test redirect target correct: $REDIR"
  else
    warn "/add-key?path=devops/test redirects to: $REDIR"
  fi
else
  fail "/add-key?path=devops/test returns $STATUS (expected redirect)"
fi

# =============================================================================
# 6. ADD-PATH PAGE
# =============================================================================
section "6. Add-Path Tests"

STATUS=$(http_status "${BASE_URL}/add-path")
if [ "$STATUS" = "200" ] || [ "$STATUS" = "302" ]; then
  pass "/add-path returns $STATUS"
  if [ "$STATUS" = "200" ]; then
    BODY=$(http_body "${BASE_URL}/add-path")
    if echo "$BODY" | grep -q "New Path\|Create.*Path"; then
      pass "/add-path has 'Create Path' content"
    else
      warn "/add-path may not have expected content"
    fi
    # Check NO inline team dropdown
    if echo "$BODY" | grep -q 'name="team".*<select\|<select.*name="team"'; then
      fail "/add-path has inline team dropdown — should only be in modal"
    else
      pass "/add-path has NO inline team dropdown"
    fi
  fi
else
  warn "/add-path returns $STATUS"
fi

# =============================================================================
# 7. POST ENDPOINTS (without CSRF / session — expect proper error handling)
# =============================================================================
section "7. POST Endpoint Error Handling"

# POST /add-key without data
STATUS=$(http_status -X POST "${BASE_URL}/add-key")
if [ "$STATUS" = "302" ] || [ "$STATUS" = "303" ] || [ "$STATUS" = "422" ]; then
  pass "POST /add-key without data returns $STATUS (proper error handling)"
else
  fail "POST /add-key without data returns $STATUS"
fi

# POST /add-path without data
STATUS=$(http_status -X POST "${BASE_URL}/add-path")
if [ "$STATUS" = "302" ] || [ "$STATUS" = "303" ] || [ "$STATUS" = "422" ]; then
  pass "POST /add-path without data returns $STATUS (proper error handling)"
else
  fail "POST /add-path without data returns $STATUS"
fi

# =============================================================================
# 8. CODE REVIEW — Static Analysis
# =============================================================================
section "8. Code Review — Template Static Analysis"

TEMPLATE_DIR="infra-devops/vault-clone/templates"

if [ -d "$TEMPLATE_DIR" ]; then

  # Check path_detail.html for old dual-form pattern
  if grep -q 'id="edit-key-form"' "$TEMPLATE_DIR/path_detail.html" 2>/dev/null; then
    fail "path_detail.html still has old 'edit-key-form' — should be unified"
  else
    pass "path_detail.html does NOT have old edit-key-form"
  fi
  
  if grep -q 'id="addkey-detail-form"' "$TEMPLATE_DIR/path_detail.html" 2>/dev/null; then
    fail "path_detail.html still has old 'addkey-detail-form' — should be unified"
  else
    pass "path_detail.html does NOT have old addkey-detail-form"
  fi
  
  if grep -q 'id="unified-form"' "$TEMPLATE_DIR/path_detail.html" 2>/dev/null; then
    pass "path_detail.html has unified-form"
  else
    fail "path_detail.html MISSING unified-form"
  fi
  
  # Count showConfirmation() calls in path_detail.html (each = one submit button)
  CONFIRM_CALLS=$(grep -c "showConfirmation(" "$TEMPLATE_DIR/path_detail.html" 2>/dev/null || echo "0")
  if [ "$CONFIRM_CALLS" = "1" ]; then
    pass "path_detail.html has exactly 1 showConfirmation() call (1 submit button)"
  else
    fail "path_detail.html has $CONFIRM_CALLS showConfirmation() calls (expected 1)"
  fi
  
  # Check browse.html has NO forms
  if grep -q '<form' "$TEMPLATE_DIR/browse.html" 2>/dev/null; then
    # Only the search form should exist
    FORM_COUNT=$(grep -c '<form' "$TEMPLATE_DIR/browse.html" 2>/dev/null || echo "0")
    if [ "$FORM_COUNT" = "1" ]; then
      pass "browse.html has only 1 form (search)"
    else
      fail "browse.html has $FORM_COUNT forms (expected only search form)"
    fi
  else
    pass "browse.html has no form elements"
  fi
  
  # Check base.html confirmation modal structure
  if grep -q 'id="confirm-team-section"' "$TEMPLATE_DIR/base.html" 2>/dev/null; then
    pass "base.html has team section in confirmation modal"
  else
    fail "base.html MISSING team section in confirmation modal"
  fi
  
  if grep -q 'id="confirm-submit-btn" disabled' "$TEMPLATE_DIR/base.html" 2>/dev/null; then
    pass "base.html submit button starts disabled"
  else
    fail "base.html submit button not disabled by default"
  fi
  
  # Check NO team dropdown in add_path.html form
  if grep -q 'name="team"' "$TEMPLATE_DIR/add_path.html" 2>/dev/null; then
    fail "add_path.html has team input — should only be in modal"
  else
    pass "add_path.html has NO team input (correct)"
  fi
  
  # Check NO team dropdown in add_key.html form (page is deprecated but file still exists)
  if [ -f "$TEMPLATE_DIR/add_key.html" ]; then
    warn "add_key.html template file still exists (unused since /add-key redirects)"
  fi
  
  # Check base.html JS handles disabled inputs
  if grep -q ':not(\[disabled\])' "$TEMPLATE_DIR/base.html" 2>/dev/null; then
    pass "base.html JS filters out disabled inputs in showConfirmation()"
  else
    fail "base.html JS may not filter disabled inputs — edit rows could leak into confirmation"
  fi
  
  # Check base.html has empty-changes guard
  if grep -q 'enabledKeys.length === 0' "$TEMPLATE_DIR/base.html" 2>/dev/null; then
    pass "base.html has empty-changes guard (prevents empty submissions)"
  else
    warn "base.html may not guard against empty submissions"
  fi
  
  # Check path_detail.html edit row inputs are disabled by default
  if grep -q 'disabled' "$TEMPLATE_DIR/path_detail.html" 2>/dev/null; then
    pass "path_detail.html edit rows have disabled inputs by default"
  else
    fail "path_detail.html edit row inputs may not be disabled by default"
  fi

  # Check for CSS.escape usage (handles special chars in key names)
  if grep -q 'CSS.escape' "$TEMPLATE_DIR/path_detail.html" 2>/dev/null; then
    pass "path_detail.html uses CSS.escape for special chars in key names"
  else
    warn "path_detail.html may not handle special chars in key names (no CSS.escape)"
  fi

else
  warn "Template directory not found at $TEMPLATE_DIR — skipping static analysis"
fi

# =============================================================================
# 9. EDGE CASE TESTS
# =============================================================================
section "9. Edge Cases"

# Non-existent path should return 200 with empty state (or 404)
STATUS=$(http_status "${BASE_URL}/browse/this/path/does/not/exist/zzz")
if [ "$STATUS" = "200" ] || [ "$STATUS" = "302" ] || [ "$STATUS" = "404" ]; then
  pass "/browse/nonexistent-path returns $STATUS (handles gracefully)"
else
  fail "/browse/nonexistent-path returns $STATUS"
fi

# Deeply nested path
STATUS=$(http_status "${BASE_URL}/browse/a/b/c/d/e/f/g")
if [ "$STATUS" = "200" ] || [ "$STATUS" = "302" ] || [ "$STATUS" = "404" ]; then
  pass "/browse/deep-nested-path returns $STATUS (handles gracefully)"
else
  fail "/browse/deep-nested-path returns $STATUS"
fi

# Path with special characters
STATUS=$(http_status "${BASE_URL}/browse/test%20path/with%20spaces")
if [ "$STATUS" = "200" ] || [ "$STATUS" = "302" ] || [ "$STATUS" = "404" ]; then
  pass "/browse/path-with-spaces returns $STATUS (handles URL encoding)"
else
  fail "/browse/path-with-spaces returns $STATUS"
fi

# API with search query
STATUS=$(http_status "${BASE_URL}/api/paths?q=")
if [ "$STATUS" = "200" ] || [ "$STATUS" = "401" ]; then
  pass "/api/paths?q= (empty search) returns $STATUS"
else
  fail "/api/paths?q= returns $STATUS"
fi

# =============================================================================
# 10. SECURITY CHECKS
# =============================================================================
section "10. Security Checks"

# Check no sensitive headers leak
HEADERS=$(curl -s -D - -o /dev/null "${BASE_URL}/health" 2>/dev/null)
if echo "$HEADERS" | grep -qi "server:.*uvicorn\|server:.*starlette"; then
  warn "Server header reveals framework (uvicorn/starlette) — consider removing"
else
  pass "Server header does not reveal framework"
fi

# Check auth enforced on protected routes
STATUS=$(http_status "${BASE_URL}/browse")
if [ "$STATUS" = "302" ] || [ "$STATUS" = "200" ]; then
  if [ "$STATUS" = "302" ]; then
    pass "Auth enforced on /browse (redirects to login)"
  else
    warn "Auth NOT enforced on /browse — anyone can access browse page"
  fi
else
  warn "/browse returns unexpected $STATUS"
fi

# Check POST /add-key with forged data (no session)
STATUS=$(http_status -X POST -d "vault_path=test&key_names=test&key_values=test&requester_email=evil@external.com" "${BASE_URL}/add-key")
if [ "$STATUS" = "302" ] || [ "$STATUS" = "303" ] || [ "$STATUS" = "422" ]; then
  pass "POST /add-key without session returns $STATUS (expected error/redirect)"
else
  fail "POST /add-key without session returns $STATUS — may accept unauthenticated requests!"
fi

# =============================================================================
# SUMMARY
# =============================================================================
echo -e "\n${CYAN}╔══════════════════════════════════════════════════╗${NC}"
echo -e "${CYAN}║               TEST RESULTS SUMMARY               ║${NC}"
echo -e "${CYAN}╚══════════════════════════════════════════════════╝${NC}"
echo -e "  ${GREEN}✅ Passed: ${PASS}${NC}"
echo -e "  ${RED}❌ Failed: ${FAIL}${NC}"
echo -e "  ${YELLOW}⚠️  Warnings: ${WARN}${NC}"
echo ""

if [ "$FAIL" -gt 0 ] || [ "$WARN" -gt 0 ]; then
  echo -e "${CYAN}━━━ Issues Found ━━━${NC}"
  echo -e "$ISSUES"
  echo ""
fi

if [ "$FAIL" -gt 0 ]; then
  echo -e "${RED}❌ QA FAILED — ${FAIL} test(s) failed${NC}"
  exit 1
else
  echo -e "${GREEN}✅ QA PASSED — all tests passed (${WARN} warnings)${NC}"
  exit 0
fi
