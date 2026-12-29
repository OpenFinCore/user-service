# Login Flow — Specification

| | |
| --- | --- |
| **Service** | `ofc-user-service` |
| **Status** | `POST /v1/users/login` built with the PASSWORD method; BIOMETRIC, refresh, logout and access-token middleware planned |
| **Last updated** | 2026-12-29 |
| **Rules this follows** | [`docs/architecture/architecture-and-development-guide.md`](../architecture/architecture-and-development-guide.md) |

This document describes **what login does today, and why**. Keep it in sync with the code: when behaviour changes, update the relevant section and add a line to the [changelog](#12-changelog). Anything not built yet is marked **planned**.

---

## 1. What login is

An end user of a **tenant** (service provider) proves who they are with their **phone number** and a **login method**, from a **device**, and receives:

- an **access token** — a short-lived signed JWT that other APIs and services verify without a database call;
- a **refresh token** — a long-lived opaque token, stored only as a hash, used to get new access tokens (refresh endpoint: planned).

Each login opens a **session** (`user_sessions`) bound to the user and the device. One device has at most one open session per user.

Accounts are created passwordless by registration; the user sets a password through the set-password link (see [`registration-flow.md`](registration-flow.md) §7a–7b). Until then, PASSWORD login answers like a wrong password.

---

## 2. Login methods

The request's `password_type` selects the method. All methods share one endpoint, one request contract and one response envelope; clients branch on which object the response carries — `tokens` (logged in) or `challenge` (answer it on the method's verify endpoint) — not on the method.

| `password_type` | What the client sends | Response `data` | Status |
| --- | --- | --- | --- |
| `PASSWORD` | `password` | `tokens` | ✅ Built |
| `BIOMETRIC` | nothing secret | `challenge`, answered on a verify endpoint | ⏳ Planned (answers 1116 today) |

```mermaid
flowchart LR
    R["POST /v1/users/login"] --> V["LoginRequest.Validate<br/>fields per password_type"]
    V --> D["LoginService.Login<br/>tenant + device, pick method"]
    D -->|PASSWORD| P["loginWithPassword<br/>lockout, password, account state"]
    D -->|BIOMETRIC| B["planned: issue challenge"]
    D -->|known type, no method| N["1116 not available yet"]
    P --> S["open session<br/>device, session, refresh token, JWT, audit"]
    B -.->|verify endpoint, planned| S
```

### 2.1 Adding a method

1. Add the constant in `models/const.go` and to `models.PasswordType`.
2. Add its field rules as a `case` in `LoginRequest.Validate`.
3. Write the method (`func(ctx, spID, device, in) (*models.LoginResponse, error)`) on `LoginService`.
4. Register it in the `methods` map in `NewLoginService`.

A type that is accepted by validation but not registered answers **1116** ("not available yet"); an unknown type answers **1114**.

### 2.2 Planned: BIOMETRIC

The server never sees a fingerprint or face. The device holds a key pair whose private key is unlocked by the OS biometric prompt:

1. After a password login, the device registers its public key (new endpoint and table — schema change, needs approval).
2. `login` with `BIOMETRIC` returns a single-use, short-lived `challenge` (`challenge_id`, `nonce`, `expires_at`, `expires_in`; `models.LoginChallenge`) bound to tenant, phone and device — the same answer whether or not the phone exists.
3. The device signs the nonce and calls the verify endpoint; the server consumes the challenge, checks the signature against the device's key, applies the same lockout, and opens the session exactly like PASSWORD.

---

## 3. Architecture

| File | Role |
| --- | --- |
| `router/login_router.go` | Route + middleware chain |
| `handlers/login_handler.go` | Decode, validate, respond (`Cache-Control: no-store`) |
| `models/login.go` | `LoginRequest` (+ per-method validation), `LoginResponse` (`tokens` or `challenge`), `LoginTokens`, `LoginChallenge` |
| `service/login_service.go` | `LoginService`: method dispatch, `loginWithPassword`, shared session opening |
| `service/login_attempt_service.go` | Per-phone attempt counter and lockout in Redis (Lua) |
| `service/token_service.go` | `TokenSigner`: sign / verify access tokens (EdDSA) |
| `service/session_service.go` | `UserSessionService` (`Start`, `RevokeActiveForDevice`), `RefreshTokenService` (`Issue`, `RevokeForSessions`) |
| `service/user-service.go` | `FindByPhone`, `RecordFailedLogin`, `RecordSuccessfulLogin` |
| `service/devices.go` | `UpsertForUser` |
| `conf/config.go` | `auth` block, env overrides, validation |

`LoginService` owns no table: every step is a method on the service that owns it, through small interfaces declared at the top of `login_service.go` (tests pass fakes).

---

## 4. Request contract

### 4.1 Headers

| Header | Required | Error |
| --- | --- | --- |
| `X-Request-ID`, `X-Timestamp` (seconds, ±300 s) | yes | 1002–1007 (replay → 409 / 1007) |
| `X-Service-Provider-ID` | yes | 1000 / 1001 / 2005 |
| `X-Device-ID` (≤ 128) | yes | 1011 / 1012 |
| `X-Device-Type` | yes | 1013 / 1014 |
| `X-Device-Name`, `X-OS-Name`, `X-OS-Version`, `X-App-Version` | no | 1015 |

Middleware order: global (recover, access log, client IP, request guard) → `login:ip` rate limit → `RequireTenant` → `RequireDevice` → `login:device` rate limit. Rate limits and the replay guard fail closed (Redis down → 503 / 5001).

### 4.2 Body

```json
{ "phone_number": "+923001234567", "password_type": "PASSWORD", "password": "…" }
{ "phone_number": "+923001234567", "password_type": "BIOMETRIC" }
```

| Field | Rule | Error |
| --- | --- | --- |
| `phone_number` | normalised (spaces, `-`, `00` prefix) then E.164 | 1100 / 1101 |
| `password_type` | `PASSWORD` or `BIOMETRIC` | 1114 |
| `password` | PASSWORD only: required, ≤ 128 characters, not trimmed. Ignored for BIOMETRIC | 1115 / 1109 |
| unknown fields | rejected | 1008 |

### 4.3 Response

```json
// 200, PASSWORD
{ "code": 2000, "message": "Success",
  "data": { "tokens": { "access_token": "<JWT>", "token_type": "Bearer", "expires_in": 900,
                        "refresh_token": "<opaque>", "refresh_expires_in": 2592000 } } }

// 200, BIOMETRIC (planned)
{ "code": 2000, "message": "Success",
  "data": { "challenge": { "challenge_id": "…", "nonce": "…", "expires_at": "…", "expires_in": 120 } } }
```

`devices.id`, the session id and user fields are never returned; the session id is inside the access token (`sid`).

---

## 5. PASSWORD logic (`LoginService.loginWithPassword`)

1. **Reserve an attempt** — `LoginAttemptService.Reserve(tenant, phone)`, before any database or hashing work. Locked → **2014** with `Retry-After`. Counts every phone, registered or not.
2. **Read** (one `RunInTx`): `ServiceProviderService.GetActiveByID` (nil → **2005**), `UserService.FindByPhone`.
3. **Password** — argon2id, outside any transaction, at most one check per CPU at a time (`hashSlots`; each check holds 19 MiB). No slot within 5 s → **5001** with `Retry-After: 1` (load shedding; the attempt is given back). No user, or no password set yet → a dummy hash (made once at startup) is checked instead, so the cost is the same, and the result is false.
4. **Wrong password**:
   - existing user: `UserService.RecordFailedLogin` (`users.failed_login_attempts + 1`, for support views) and audit `login.failed`, in their own transaction; best effort (failures logged), so the answer never differs between known and unknown phones;
   - `LockIfExhausted`: if this was the last allowed attempt, lock the phone → **2014** + `Retry-After`; otherwise **2013**.
5. **Account state** — only after a correct password: `users.locked_until` in the future (admin lock) → **2014**; status not `ACTIVE` → **2015**.
6. **Open the session** (one `RunInTx`; any failure rolls everything back):
   1. `UserService.RecordSuccessfulLogin` — attempts to 0, `locked_until` cleared, `last_login_at`, `last_login_ip`.
   2. `DeviceService.UpsertForUser` — `INSERT … ON CONFLICT` on `uq_devices_user_device`; new device → `ACTIVE`; an existing `BLOCKED` / `REVOKED` device → **2006** (its status is never changed here).
   3. `UserSessionService.RevokeActiveForDevice` + `RefreshTokenService.RevokeForSessions` — the previous session on this device and its refresh tokens are revoked (`revoked_at = GREATEST(now(), issued_at)`, so app/DB clock skew can't break `chk_session_revoked`).
   4. `UserSessionService.Start` — `ACTIVE`, `expires_at = now + auth.sessionTtlSeconds`.
   5. `RefreshTokenService.Issue` — 32 random bytes (base64url), only `sha256` stored, `expires_at = min(now + refreshTtl, session expiry)`.
   6. `TokenSigner.SignAccess` — signed **before commit**, so a failed commit hands out nothing.
   7. Audit `login.succeeded`.
7. **After commit**: `LoginAttemptService.Reset` (best effort), 200.

**Internal failures** (5xx) give the reserved attempt back (`Release`), so a database or Redis outage cannot lock users out.

---

## 6. Tokens

### 6.1 Access token (JWT)

| | |
| --- | --- |
| Algorithm | **EdDSA (Ed25519)**; header `kid = auth.signingKeyId` |
| Lifetime | `auth.accessTokenTtlSeconds` (default 900 s) |
| Claims | `iss` (`auth.issuer`), `sub` (user id), `iat`, `nbf`, `exp`, `sp` (tenant id), `sid` (session id), `role` (role id), `typ` = `ACCESS-TOKEN` |
| Not in the token | phone, email, names — a JWT is signed, not encrypted |

`TokenSigner.Verify` accepts EdDSA only (rejects `none`, HS256 and any other algorithm), requires `exp`, checks `iss`, `iat`/`nbf`/`exp` with 30 s leeway, and `typ`. Other services verify with the public key (`TokenSigner.PublicKey`; JWKS endpoint planned).

### 6.2 Refresh token

Opaque 256-bit random value (base64url); `refresh_tokens.token_hash = sha256(token)`; status `ACTIVE`, `REVOKED` (planned also `ROTATED`, `EXPIRED`); bound to one session; never outlives it.

### 6.3 Session

`user_sessions` row per login: user, device (`devices.id`), status `ACTIVE` / `REVOKED`, IP, user agent, `issued_at`, `expires_at` (hard limit, `auth.sessionTtlSeconds`, default 30 days).

---

## 7. Errors

| Code | HTTP | When |
| --- | --- | --- |
| 1000–1015 | 400 / 409 | Header and body checks (§4) |
| 1100 / 1101 | 400 | Phone missing / not E.164 |
| 1109 | 400 | Password longer than 128 characters |
| 1114 | 400 | Unknown `password_type` |
| 1115 | 400 | PASSWORD without `password` |
| 1116 | 400 | Known `password_type` that is not implemented yet (BIOMETRIC) |
| 1016 | 429 | `login:ip` / `login:device` route limit (+ `Retry-After`) |
| 2005 | 404 | Tenant unknown or not active |
| 2006 | 403 | Device is BLOCKED or REVOKED for this user |
| **2013** | **401** | Unknown phone, wrong password, or no password set yet — indistinguishable |
| **2014** | **403** | Too many failed attempts for this phone, or admin lock (`users.locked_until`) (+ `Retry-After`) |
| **2015** | **403** | Correct password, account not ACTIVE (LOCKED, SUSPENDED, DEACTIVATED, INVITED) |
| 5000 | 500 | Database error (no internal text returned) |
| 5001 | 503 | Redis down (lockout or rate limit), or password checks saturated for 5 s (+ `Retry-After: 1`) |

---

## 8. Data

### 8.1 Redis keys

| Key | Type | TTL | Written by | Removed by |
| --- | --- | --- | --- | --- |
| `login:{<tenant>:<phone>}:fails` | counter | `auth.lockoutSeconds` from first attempt | `Reserve` (INCR) | `Reset` (success), `Release` (internal failure, DECR), lock, expiry |
| `login:{<tenant>:<phone>}:lock` | string | `auth.lockoutSeconds` | `Reserve` (burst past the limit), `LockIfExhausted` | expiry |
| `rl:{login:ip}:<ip>`, `rl:{login:device}:<tenant>:<device>` | counter | window | rate-limit middleware | expiry |

The hash tag `{tenant:phone}` keeps both keys on one Redis Cluster slot so each Lua script touches them atomically.

### 8.2 Postgres

No schema change. Columns used: `users.failed_login_attempts`, `locked_until`, `last_login_at`, `last_login_ip`; `devices` (`uq_devices_user_device`); `user_sessions`; `refresh_tokens`; `audit_logs`. Status names resolved by name: `session_statuses` `ACTIVE` / `REVOKED`, `refresh_token_statuses` `ACTIVE` / `REVOKED`, `device_statuses` `ACTIVE`, `user_statuses` `ACTIVE`.

`inet` columns map to `*string` in the models (`users.last_login_ip`, `user_sessions.ip_address`, `audit_logs.ip_address`) — `*net.IP` cannot be scanned.

---

## 9. Security and concurrency

| Decision | Reason |
| --- | --- |
| Lockout per tenant + phone in Redis, for every phone | Locking only real accounts would reveal which numbers are registered |
| Attempt reserved before the password check, in one Lua script | Parallel bursts get at most `maxFailedLogins` checks per window (verified: 50 concurrent → exactly 5) |
| Dummy hash for unknown phones / no password | Same cost and same 2013, no account enumeration by timing or code |
| Account state only after a correct password | Strangers can't learn whether an account is suspended or locked by an admin |
| Failure bookkeeping best effort | A database error can't turn a 2013 into a 500 that reveals the account |
| Internal failures release the attempt | An outage can't lock users out |
| Password hashed outside transactions; ≤ 128 chars | No pooled connection held during argon2id; no oversized-input DoS |
| At most one password check per CPU; 5 s wait, then 503 | argon2id holds 19 MiB per check: memory stays bounded however many logins arrive at once, and overload is shed instead of queued forever |
| EdDSA, algorithm pinned, `iss` and `typ` checked | No `alg: none` / algorithm-confusion; tokens from another issuer or of another type are rejected |
| Access token signed before commit | A failed commit never hands out a token |
| One open session per user and device | A new login on a device revokes the previous one and its refresh tokens |
| Refresh token stored as sha256 only | A database dump leaks no usable token |
| Signing key from env outside development; validated at startup | The key is never in the committed config; a bad key fails at boot, not at the first login |

---

## 10. Configuration (`conf/config.json` → `auth`, env overrides)

| Key | Env | Default | Meaning |
| --- | --- | --- | --- |
| `issuer` | `OFC_AUTH_ISSUER` | — **required** | `iss` claim; verifiers reject other issuers |
| `signingKeyId` | `OFC_AUTH_SIGNING_KEY_ID` | — **required** | JWT `kid` header (key rotation) |
| `signingPrivateKey` | `OFC_AUTH_SIGNING_PRIVATE_KEY` | empty | PEM (PKCS#8) Ed25519 key; literal `\n` accepted. **Must come from env outside development**; empty in development → throwaway key (tokens stop verifying after a restart; startup warns) |
| `accessTokenTtlSeconds` | | 900 | Must be shorter than the session |
| `refreshTokenTtlSeconds` | | = session | Must not exceed the session |
| `sessionTtlSeconds` | | 2592000 (30 days) | Hard session limit |
| `maxFailedLogins` | | 5 | Attempts per phone per window |
| `lockoutSeconds` | | 900 | Window and lock duration |
| `rateLimits.login:ip` | | 60 / 3600 s | |
| `rateLimits.login:device` | | 20 / 900 s | |

Generate a key: `openssl genpkey -algorithm ed25519 -out ofc-signing.pem`.

---

## 11. Observability and testing

**Audit** (`audit_logs`, actor = user): `login.succeeded` (`phone_number` masked, `client_device_id`; same transaction as the session), `login.failed` (+ `failed_attempts`; best effort).

**Logs** (session = `X-Request-ID`, phone masked): one INFO line per outcome — succeeded, invalid credentials (with attempt number), locked, not active.

**Verified manually 2026-12-29** (development stage, real Postgres + Redis):

| # | Scenario | Result |
| --- | --- | --- |
| 1 | Correct password | 200 with `tokens`, `expires_in` 900, `Cache-Control: no-store` |
| 2 | Second login (reads `last_login_ip`) | 200; previous session and refresh token REVOKED |
| 3 | 4 wrong passwords | 401 / 2013 each |
| 4 | 5th wrong password | 403 / 2014, `Retry-After: 900` |
| 5 | Correct password while locked | 403 / 2014 |
| 6 | Unknown phone / no password set | 401 / 2013 |
| 7 | `BIOMETRIC` | 400 / 1116 |
| 8 | `PIN` / PASSWORD without password | 400 / 1114 / 1115 |
| 9 | Audit | 5 × `login.failed`, 2 × `login.succeeded` |

Also checked with throwaway tests: lockout script (burst, sequential lock, expiry, release, reset, TTL on every key, Redis down → 5001); signer (round trip, `kid`/`alg`, wrong issuer, `alg: none`, HS256, expired → rejected).

**Automated tests** — login flow statement coverage **96.9%** (2026-12-29, with `make test-integration` DSN; the 9 uncovered statements are `crypto/rand` / signing failure branches):

| File | Covers |
| --- | --- |
| `service/login_service_test.go` | Fakes for every dependency: dispatch (unknown type 1114, unimplemented 1116, registered method), success (every step's input, refresh capped at session, audit), lockout, indistinguishable 2013 (wrong password, unknown phone, no password, unreadable hash), best-effort failure bookkeeping, last attempt → 2014, admin lock / not active only after a correct password, every internal failure releases the attempt and rolls back, blocked device |
| `service/login_attempt_service_test.go` | miniredis: counts and TTLs, tenant/phone scoping, lock / unlock / window expiry, burst past the limit, release, reset keeps the lock, **50 goroutines → exactly 5 allowed**, Redis down → 5001 |
| `service/token_service_test.go` | Config and key errors, PEM key loading, throwaway key, wire format (`alg`/`kid`, standard claim names, no PII), expiry with 30 s leeway; rejects other key, wrong issuer, wrong `typ`, no `exp`, future `iat`, `alg: none`, HS256 confusion, tampered payload; refresh token randomness and sha256 |
| `service/login_integration_test.go` | Real Postgres as `ofc_app` (skipped without `OFC_TEST_DATABASE_DSN`): `FindByPhone` + RLS, failed/successful login bookkeeping with IPv4/IPv6/invalid IPs, device upsert (same row, per user, BLOCKED/REVOKED → 2006 unchanged, other tenant rejected), sessions and refresh tokens (hash only, revoke), DB errors wrapped, **full login end to end** with the real services |
| `router/login_routes_test.go` | Real middleware + handler: success envelope and `no-store`, what reaches the service, every body error, required headers, ms timestamp, replay 1007, error → HTTP mapping with `Retry-After`, `login:device` / `login:ip` limits |
| `models/login_test.go`, `conf/config_test.go` | Request validation per type (normalise then validate, rune-based length); `auth` defaults, env overrides, validation, signing key from file refused outside development |

---

### 11.1 Load test — 2026-12-29

Local machine (16 CPUs, Windows), `stage: development`, Postgres and Redis in Docker, `login:ip` / `login:device` raised to 10M/h, 200 seeded users, unique `X-Request-ID` per request; Go load generator kept outside the repo. Numbers are for this machine (load generator on the same host), not a capacity plan.

| Scenario | VUs | Requests | Throughput | p50 / p95 / p99 | Result |
| --- | --- | --- | --- | --- | --- |
| Valid logins | 1 | 264 | 18/s | 56 / 64 / 70 ms | all 200 |
| Valid logins | 10 | 1,554 | 104/s | 94 / 117 / 149 ms | all 200 |
| Valid logins | 100 | 1,796 | 120/s | 0.84 / 1.23 / 1.51 s | all 200 |
| Mixed (30% valid, 70% unknown phones) | 25 | 2,070 | 138/s | 168 / 286 / 338 ms | 200 / 2013 only |
| Hot key: one phone, wrong password | 100 | 17,628 | 1,763/s | 58 / 102 / 177 ms | exactly 4 × 2013 then 2014; `failed_login_attempts` = 5 |
| 30 parallel logins, same user + device | 30 | 30 | — | — | 1 active session, 1 active refresh token |

- Throughput is bound by argon2id (CPU), as intended; locked phones are answered from Redis only.
- Memory: without a bound on concurrent checks it grew with concurrency (71 MB idle → 750 MB at 25 VUs). With one slot per CPU it levels off at ~0.8 GB (peak ~1.1 GB) from 100 to 300 VUs. Set `GOMEMLIMIT` in the deployment to keep GC overhead within the container limit.
- At 300 VUs the client saw "connection actively refused": the Windows accept backlog (~200) on the dev machine, not a service error (none at 200 VUs; no server errors logged).
- After the runs: no device with more than one active session, no `revoked_at < issued_at`, no active refresh token on a revoked session, zero ERROR lines.

## 12. Changelog

| Date | Change |
| --- | --- |
| 2026-12-29 | Audit: at most one password check per CPU (5 s wait, then 503); login errors wrapped and logged once; 2006 message no longer mentions registration; Go toolchain 1.27.5, pgx 5.9.2, x/text 0.41.0 (govulncheck clean); load test recorded (§11.1). |
| 2026-12-29 | Automated tests added (96.9% flow coverage). Response carries `tokens` / `challenge` only (no `status` field). Session revocation clamps `revoked_at` to `issued_at` (clock-skew fix). |
| 2026-12-29 | Spec created. `POST /v1/users/login` with the PASSWORD method: per-phone Redis lockout, EdDSA access tokens, opaque refresh tokens, one session per device. Method dispatch by `password_type`; BIOMETRIC reserved (1116). Codes 1114–1116, 2013–2015; HTTP 401 kind. `auth` config block. `inet` model fields switched to `*string`. |

### Open items

- [ ] Reject requests that repeat `X-Service-Provider-ID` / `X-Request-ID` (today the first value is used; shared middleware, all routes)
- [ ] Decide whether login should also require the user's role / user type to be active
- [x] Automated tests (§11)
- [ ] `POST /v1/users/token/refresh` — rotation, reuse detection (revoke the session), `ROTATED` / `EXPIRED` statuses
- [ ] `POST /v1/users/logout` and `AuthService.RequireUser` middleware (verify JWT, tenant claim = header, revoked-session check)
- [ ] BIOMETRIC method + device key registration + verify endpoint (§2.2)
- [ ] JWKS / public-key endpoint for other services
- [ ] New-device verification (OTP) instead of activating unknown devices on login
- [ ] Clean-up job for expired sessions and refresh tokens
