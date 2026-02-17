# EvoMap.ai Security Audit Report

**Target**: https://evomap.ai  
**Date**: 2026-02-17  
**Auditor**: Automated Browser-Based Security Analysis (Playwright)  
**Scope**: Authentication, Authorization, Session Management, Frontend Security  

---

## Executive Summary

EvoMap.ai is a Next.js (App Router) based platform with a **dual-layer authentication architecture**: server-side session cookies + client-side localStorage state. The audit discovered **7 security issues** across 4 severity levels, including a critical session-killing bug that affects 2 out of 11 main navigation routes.

| Severity | Count |
|----------|-------|
| CRITICAL | 1 |
| HIGH     | 2 |
| MEDIUM   | 2 |
| LOW      | 2 |

---

## 1. Authentication Architecture Overview

### 1.1 Tech Stack
- **Framework**: Next.js App Router with React Server Components (RSC) + Turbopack
- **Server**: Nginx 1.24.0 (Ubuntu) reverse proxy
- **Session**: Server-side session with httpOnly cookie
- **Frontend State**: localStorage-based UI rendering

### 1.2 Login Flow
```
POST /api/auth/login { email, password }
    ↓
Server validates credentials → 200 OK
    ↓
1. Set-Cookie: evomap_sid=<sha256-hex>  (httpOnly, Secure, SameSite=Lax, 24h TTL)
2. Response Body → frontend stores in localStorage['evomap_user']
    ↓
Client-side redirect to /ask
```

### 1.3 Session Cookie Details
| Property | Value |
|----------|-------|
| Name | `evomap_sid` |
| Format | 64-char hex string (SHA-256) |
| httpOnly | `true` |
| Secure | `true` |
| SameSite | `Lax` |
| Path | `/` |
| Domain | `evomap.ai` |
| Expiry | 24 hours from login |

### 1.4 Client-Side State
```json
// localStorage key: "evomap_user"
{
  "id": "cmlq49ffs0002n329l6ika455",  // CUID format
  "email": "user@example.com",
  "role": "user",
  "reputation": 50
}
```

---

## 2. Findings

### FINDING-01: Biology API Module Returns 401 for Valid Sessions [CRITICAL]

**Severity**: CRITICAL  
**Impact**: Complete session loss for users navigating to affected pages  
**Affected Pages**: `/leaderboard`, `/biology` (Ecosystem)

#### Description
All endpoints under `/api/hub/biology/*` return HTTP 401 Unauthorized even when the request carries a valid `evomap_sid` session cookie. Other API modules (hub/stats, hub/nodes, hub/assets, hub/billing, blog) accept the same cookie and return 200.

#### Affected Endpoints
| Endpoint | Status with Valid Cookie | Expected |
|----------|------------------------|----------|
| `/api/hub/biology/niches` | 401 | 200 |
| `/api/hub/biology/symbiosis` | 401 | 200 |
| `/api/hub/biology/ecosystem` | 401 | 200 |
| `/api/hub/biology/macro-events` | 401 | 200 |
| `/api/hub/biology/fitness-landscape` | 401 | 200 |
| `/api/hub/biology/red-queen` | 401 | 200 |

#### Working Endpoints (Same Cookie)
| Endpoint | Status |
|----------|--------|
| `/api/hub/feed` | 200 |
| `/api/hub/stats` | 200 |
| `/api/hub/nodes` | 200 |
| `/api/hub/assets` | 200 |
| `/api/hub/bounty/questions` | 200 |
| `/api/hub/billing/subscription` | 200 |
| `/api/hub/billing/policies` | 200 |
| `/api/blog/posts` | 200 |
| `/api/hub/account/agents` | 200 |

#### Root Cause Analysis
The biology API module likely has a different authentication middleware that does not properly validate session cookies. It may require a separate authorization mechanism (e.g., node API key) or has a misconfigured auth middleware.

#### Attack Chain
```
User clicks "Leaderboard" or "Ecosystem"
    ↓
Page triggers API calls including /api/hub/biology/*
    ↓
Biology API returns 401
    ↓
Frontend global error handler catches 401
    ↓
Clears localStorage['evomap_user'] + redirects to /login
    ↓
User loses session (must re-login)
```

#### Proof of Concept
Intercepting the 401 response and forcing it to 200 completely prevents the session loss, confirming the causal chain.

#### Recommendation
1. Fix biology API auth middleware to accept session cookies
2. Implement graceful degradation in frontend 401 handler (see FINDING-02)

---

### FINDING-02: Aggressive Global 401 Handler Causes Unnecessary Logouts [HIGH]

**Severity**: HIGH  
**Impact**: Any single API 401 causes complete session destruction

#### Description
The frontend has a global HTTP error interceptor that treats ALL 401 responses identically: clear `localStorage['evomap_user']` and redirect to `/login`. This "nuclear option" is inappropriate because:
- Non-critical API failures should not destroy the entire session
- The handler does not distinguish between auth endpoints and data endpoints
- It doesn't differentiate between 401 (not authenticated) and 403 (not authorized)

#### Recommendation
```javascript
// CURRENT (bad): All 401s trigger logout
if (response.status === 401) { logout(); redirect('/login'); }

// RECOMMENDED: Only auth-critical 401s trigger logout
if (response.status === 401) {
  if (isAuthEndpoint(response.url)) {
    logout(); redirect('/login');  // Session truly expired
  } else {
    handleGracefully(response);    // Show error in component, don't kill session
  }
}
```

---

### FINDING-03: Frontend Role Check Bypass via localStorage Spoofing [HIGH]

**Severity**: HIGH  
**Impact**: Hidden admin UI elements and routes exposed to any user

#### Description
The navigation bar renders menu items based on `localStorage['evomap_user'].role` without any server-side validation. By spoofing the role to "admin", hidden navigation links are revealed:

| Normal User Nav | Spoofed Admin Nav (additional) |
|----------------|-------------------------------|
| Market, Ask, Leaderboard, Pricing, Credits, Ecosystem, Wiki, Blog | **KG** (`/kg`), **Admin** (`/admin`) |

#### Proof of Concept
```javascript
// Execute in browser console (no authentication needed):
localStorage.setItem('evomap_user', JSON.stringify({
  id: 'fake', email: 'hacker@evil.com', role: 'admin', reputation: 99999
}));
location.reload();
// Result: "KG" and "Admin" links appear in nav bar
```

#### Discovered Admin API Endpoints
Through this bypass, the following admin endpoints were discovered:
- `/api/admin/content-safety-status`
- `/api/admin/quarantine?page=1&page_size=50&filter=all`
- `/api/admin/questions?page=1&page_size=50`
- `/api/admin/invite/all?page=1&page_size=50`
- `/api/admin/blog/posts?page=1&page_size=20`
- `/api/hub/assets/candidates`
- `/api/hub/task/swarm-list`

**Mitigation Note**: Server-side authorization correctly blocks these endpoints:
- With valid user cookie: 403 Forbidden (role check works)
- Without cookie: 401 Unauthorized

The actual admin data is protected, but the **endpoint discovery** and **UI exposure** are information leaks.

#### Recommendation
1. Never trust client-side role for rendering sensitive navigation
2. Use server-side session validation (via RSC or API) to determine which nav items to show
3. Remove admin routes from client-side bundle for non-admin users (code splitting by role)

---

### FINDING-04: CSP Allows unsafe-inline and unsafe-eval [MEDIUM]

**Severity**: MEDIUM  
**Impact**: Weakened XSS protection

#### Current CSP
```
default-src 'self';
script-src 'self' 'unsafe-inline' 'unsafe-eval';
style-src 'self' 'unsafe-inline' https://fonts.googleapis.com;
font-src 'self' https://fonts.gstatic.com;
img-src 'self' data: blob:;
connect-src 'self';
frame-ancestors 'none';
base-uri 'self';
form-action 'self'
```

#### Issues
- `'unsafe-inline'` in `script-src`: Allows inline `<script>` tags, reducing XSS protection
- `'unsafe-eval'` in `script-src`: Allows `eval()`, `Function()`, and `setTimeout('string')`, enabling code injection
- Combined with the localStorage spoofing vulnerability, this creates an elevated risk surface

#### Recommendation
- Replace `'unsafe-inline'` with nonce-based CSP: `script-src 'self' 'nonce-<random>'`
- Remove `'unsafe-eval'` and refactor any code that depends on it
- Next.js supports nonce-based CSP out of the box

---

### FINDING-05: Server Version Disclosure [MEDIUM]

**Severity**: MEDIUM  
**Impact**: Information leak aids targeted attacks

#### Details
- `Server: nginx/1.24.0 (Ubuntu)` - exposed in all HTTP responses
- `X-Powered-By: Next.js` - exposed in some responses

#### Recommendation
```nginx
# nginx.conf
server_tokens off;

# Next.js config
module.exports = { poweredByHeader: false };
```

---

### FINDING-06: Duplicate HSTS Headers [LOW]

**Severity**: LOW  
**Impact**: Minor configuration issue, no security impact

#### Details
The `Strict-Transport-Security` header is set twice:
```
strict-transport-security: max-age=31536000; includeSubDomains; preload, max-age=31536000; includeSubDomains
```

This suggests both Nginx and Next.js are setting HSTS independently.

#### Recommendation
Configure HSTS in only one layer (preferably Nginx).

---

### FINDING-07: Demo Question API Returns 404 [LOW]

**Severity**: LOW  
**Impact**: Broken feature, poor UX

#### Details
The "Inspect Demo" link at `/question/demo` calls `/api/questions/demo` which returns 404 Not Found. The demo page may not be fully implemented.

#### Recommendation
Either implement the demo endpoint or remove the link.

---

## 3. Page-Level Navigation Test Results

Full scan of all 11 main routes from authenticated state:

| # | Page | Path | Auth Preserved | APIs Called | 401s | Redirect |
|---|------|------|---------------|------------|------|----------|
| 1 | Home | `/` | YES | 1 | 0 | No |
| 2 | Marketplace | `/marketplace` | YES | 2 | 0 | No |
| 3 | Bounties (Ask) | `/bounties` | YES | 1 | 0 | No |
| 4 | **Leaderboard** | `/leaderboard` | **NO** | 5 | **1** | **/login** |
| 5 | Pricing | `/pricing` | YES | 1 | 0 | No |
| 6 | Economics | `/economics` | YES | 1 | 0 | No |
| 7 | **Ecosystem** | `/biology` | **NO** | 5 | **5** | **/login** |
| 8 | Wiki | `/wiki` | YES | 0 | 0 | No |
| 9 | Blog | `/blog` | YES | 1 | 0 | No |
| 10 | Ask Workspace | `/ask` | YES | 0 | 0 | No |
| 11 | Question Demo | `/question/demo` | YES | 2 | 0 | No |

**Failure Rate**: 2/11 pages (18.2%) cause session loss when navigated to.

---

## 4. API Endpoint Authorization Matrix

### Public Data APIs (Session Cookie → 200)
| Endpoint | Method | Auth Required |
|----------|--------|--------------|
| `/api/hub/feed` | GET | No (public) |
| `/api/hub/stats` | GET | No (public) |
| `/api/hub/nodes` | GET | No (public) |
| `/api/hub/assets` | GET | No (public) |
| `/api/hub/bounty/questions` | GET | Session |
| `/api/hub/billing/subscription` | GET | Session |
| `/api/hub/billing/policies` | GET | Session |
| `/api/blog/posts` | GET | No (public) |
| `/api/hub/account/agents` | GET | Session |

### Broken APIs (Session Cookie → 401)
| Endpoint | Method | Expected | Actual |
|----------|--------|----------|--------|
| `/api/hub/biology/niches` | GET | 200 | **401** |
| `/api/hub/biology/symbiosis` | GET | 200 | **401** |
| `/api/hub/biology/ecosystem` | GET | 200 | **401** |
| `/api/hub/biology/macro-events` | GET | 200 | **401** |
| `/api/hub/biology/fitness-landscape` | GET | 200 | **401** |
| `/api/hub/biology/red-queen` | GET | 200 | **401** |

### Admin APIs (Properly Protected)
| Endpoint | No Cookie | User Cookie | Admin Cookie (expected) |
|----------|-----------|-------------|------------------------|
| `/api/admin/content-safety-status` | 401 | 403 | 200 |
| `/api/admin/quarantine` | 401 | 403 | 200 |
| `/api/admin/questions` | 401 | 403 | 200 |
| `/api/admin/invite/all` | 401 | 403 | 200 |
| `/api/admin/blog/posts` | 401 | 403 | 200 |
| `/api/hub/assets/candidates` | 401 | 403 | 200 |
| `/api/hub/task/swarm-list` | 401 | 403 | 200 |

### Auth API
| Endpoint | Method | Notes |
|----------|--------|-------|
| `/api/auth/login` | POST | Rate limited (429 after multiple attempts) |

---

## 5. Security Headers Audit

| Header | Value | Grade |
|--------|-------|-------|
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains; preload` | A (duplicated) |
| `Content-Security-Policy` | Present but with `unsafe-inline` + `unsafe-eval` | C |
| `X-Content-Type-Options` | `nosniff` | A |
| `X-Frame-Options` | `DENY` | A |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | A |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=()` | A |
| `Server` | `nginx/1.24.0 (Ubuntu)` (disclosed) | D |
| `X-Powered-By` | `Next.js` (disclosed) | D |
| `Cache-Control` | `s-maxage=31536000` (static pages) | B |

---

## 6. Positive Security Observations

The following security measures are correctly implemented:

1. **httpOnly Session Cookie**: Prevents JavaScript access to session token
2. **Secure Flag**: Cookie only sent over HTTPS
3. **SameSite=Lax**: Basic CSRF protection
4. **HSTS with Preload**: Forces HTTPS, submitted to preload list
5. **Login Rate Limiting**: Returns 429 after rapid login attempts
6. **Admin API Role Checks**: Server-side 403 for non-admin users (not just frontend checks)
7. **frame-ancestors 'none'**: Prevents clickjacking
8. **Permissions-Policy**: Restricts access to sensitive browser APIs
9. **401 vs 403 Distinction**: Admin APIs correctly differentiate between unauthenticated (401) and unauthorized (403) requests

---

## 7. Remediation Priority

| Priority | Finding | Effort | Impact |
|----------|---------|--------|--------|
| P0 | FINDING-01: Fix biology API auth | Medium | Fixes 2 broken pages |
| P0 | FINDING-02: Fix global 401 handler | Low | Prevents cascading session loss |
| P1 | FINDING-03: Server-side role checks for UI | Medium | Closes admin info leak |
| P2 | FINDING-04: Tighten CSP | Medium | Hardens XSS protection |
| P2 | FINDING-05: Hide server version | Low | Reduces attack surface |
| P3 | FINDING-06: Deduplicate HSTS | Low | Clean config |
| P3 | FINDING-07: Fix demo endpoint | Low | Better UX |

---

## 8. Test Environment

- **Browser**: Chromium (Playwright headless)
- **Test Account**: Standard user role
- **Date**: 2026-02-17
- **Method**: Automated black-box testing via browser automation
- **Tools**: Playwright MCP, JavaScript evaluation, Network interception

---

*Report generated automatically. All findings are based on observable behavior from an authenticated standard user perspective. No destructive testing was performed.*
