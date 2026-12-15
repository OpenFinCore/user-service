# Registration Flow — Specification

| | |
| --- | --- |
| **Service** | `ofc-user-service` |
| **Status** | Steps 1–2 built and verified end to end; step 3 (`register-complete`) planned |
| **Last updated** | 2026-12-09 |
| **Rules this follows** | [`docs/architecture/architecture-and-development-guide.md`](../architecture/architecture-and-development-guide.md) |

This document describes **what the registration flow does today, and why**. It is written for someone new to the codebase. Keep it in sync with the code: when behaviour changes, update the relevant section and add a line to the [changelog](#14-changelog). Anything not built yet is marked **planned**.

---

## 1. What registration is

An end user signs up to a **tenant** (a *service provider*, e.g. a bank or wallet using OpenFinCore) with their **phone number**, from a **device**. Registration proves the person controls that phone number before a user account is created.

It is a three-step flow:

| Step | Endpoint | Result | Status |
| --- | --- | --- | --- |
| 1 | `POST /v1/users/register-request` | Device saved as *pending*; a one-time passcode (OTP) is sent to the phone | ✅ Built |
| 2 | `POST /v1/users/register-confirm` | OTP checked; a short-lived, single-use **registration token** is returned | ✅ Built |
| 3 | `POST /v1/users/register-complete` | Token consumed; user created; device linked and activated; JWTs issued | ⏳ Planned |

```mermaid
sequenceDiagram
    autonumber
    participant App as Client app
    participant API as user-service
    participant PG as Postgres
    participant R as Redis
    participant SMS as SMS provider

    App->>API: POST register-request {phone} + device headers
    API->>R: Reserve phone slot (cooldown + hourly cap)
    API->>PG: tenant ACTIVE? phone free? upsert PENDING device
    API->>R: store HMAC(code) against devices.id (TTL 5 min)
    API->>PG: audit registration.otp_requested
    API->>SMS: send code (development: returned in body instead)
    API-->>App: 201 {expires_at, resend_after_seconds}

    App->>API: POST register-confirm {phone, otp} + same device headers
    Note over API,PG: one transaction
    API->>PG: find PENDING device by client_device_id
    API->>R: Lua (atomic): compare HMAC, count attempts; on match delete code AND store sha256(token) (TTL 15 min)
    API->>PG: audit registration.otp_verified, COMMIT
    API-->>App: 200 {token, expires_at}

    Note over App,API: Step 3 (planned): register-complete consumes the token
```

---

## 2. Glossary

| Term | Meaning |
| --- | --- |
| **Tenant** / service provider | The organisation the user registers with. Sent as `X-Service-Provider-ID`. Every table row and Redis key is scoped by it. |
| **Client device ID** | The app's own identifier for the device, sent as `X-Device-ID` (any string up to 128 chars). Stored in `devices.client_device_id`. **Client-controlled — never trusted as a key on its own.** |
| **Device record ID** | `devices.id`, a UUID the **server** generates. Used in Redis OTP keys and foreign keys. **Never returned to the client.** |
| **Pending device** | A `devices` row with `user_id IS NULL` and status `PENDING_VERIFICATION`, created by step 1 before the user exists. |
| **OTP** | Numeric one-time passcode (6 digits by default). Stored only as an HMAC. |
| **Registration token** | Random 256-bit value returned by step 2. Proves "this phone was verified on this device for this tenant". Stored only as a SHA-256 hash. |
| **Purpose** | OTP namespace (`REGISTRATION`; later `LOGIN`, `PASSWORD_RESET`, …) so codes for different flows never collide. |

> **Why two device IDs?** The client chooses `X-Device-ID`, so it can be anything and is not unique across tenants. The server's `devices.id` is what everything internal points at. Lookups go *client ID → row* (filtered by tenant and `user_id IS NULL`); after that, only `devices.id` is used.

---

## 3. Architecture

### 3.1 Components involved

```mermaid
flowchart TB
    RT["router/registration_routes.go<br/>route + middleware chain"]
    H["handlers/registration_handler.go<br/>decode, normalise, validate, respond"]
    RS["service/registration_service.go<br/>RegistrationService (domain: orchestrates)"]
    SP["ServiceProviderService<br/>GetActiveByID"]
    US["UserService<br/>PhoneExists"]
    DS["DeviceService (service/devices.go)<br/>RegisterPending, GetPending"]
    OS["OTPService (service/otp_service.go)<br/>Reserve, IssueReserved, RevokeQuietly, Verify"]
    AS["AuditLogService<br/>RecordEvent"]
    SMS["SMSSender"]
    PG[("Postgres<br/>RLS per tenant")]
    RD[("Redis<br/>Lua scripts")]

    RT --> H --> RS
    RS --> SP & US & DS & AS --> PG
    RS --> OS --> RD
    RS --> SMS
```

- `RegistrationService` owns **no table**. It calls the service that owns each piece of work (architecture guide §3.7) through small interfaces declared at the top of `registration_service.go`, so tests can pass fakes.
- **Postgres** holds durable state: tenants, users, devices, audit logs. Tenant isolation is enforced by row-level security (RLS); tenant-scoped queries run inside `repository.RunInTx`, which sets `app.current_service_provider_id` for the transaction.
- **Redis** holds short-lived state: OTP codes, cooldowns, hourly counters, registration tokens, rate-limit counters, replay-guard keys. Every check-and-set is one Lua script, so it is atomic across concurrent requests and service instances.

### 3.2 Files

| File | Role in registration |
| --- | --- |
| `router/registration_routes.go` | Mounts both routes with their middleware chain |
| `handlers/registration_handler.go` | `RequestOTP`, `ConfirmRegistration` handlers |
| `models/otp.go` | `RequestOTPRequest`, `ConfirmOTPRequest` (+ validation), response DTOs |
| `models/device.go` | `Device` model, `DeviceHeaders` (+ `ValidateDevice`) |
| `models/errors.go` | Response-code catalog |
| `service/registration_service.go` | `RequestOTP`, `ConfirmRegistration` (the business flow) |
| `service/otp_service.go` | OTP and token storage in Redis (Lua scripts) |
| `service/devices.go` | `RegisterPending` (atomic upsert), `GetPending` |
| `service/middleware.go`, `service/ratelimit.go` | Request guard, tenant/device extraction, rate limits |
| `repository/postgres/indexes.go`, `migrations.go` | `uq_devices_pending_device` index, column migrations |
| `conf/config.json`, `conf/config.go` | OTP policy, rate limits, token TTL |

---

## 4. Common request contract (both endpoints)

### 4.1 Headers

| Header | Required | Rule | Error |
| --- | --- | --- | --- |
| `X-Request-ID` | yes | 1–64 chars `A-Z a-z 0-9 . _ -`; unique per request | 1002 / 1003 |
| `X-Timestamp` | yes | Unix time in **seconds** (not ms), within ±300 s of server time | 1004 / 1005 / 1006 |
| `X-Service-Provider-ID` | yes | UUID of an ACTIVE tenant | 1000 / 1001 / 2005 |
| `X-Device-ID` | yes | ≤ 128 chars. **Must be the same value on request and confirm** | 1011 / 1012 |
| `X-Device-Type` | yes | `MOBILE_IOS`, `MOBILE_ANDROID`, `WEB`, `DESKTOP`, `API_CLIENT` | 1013 / 1014 |
| `X-Device-Name` | no | ≤ 150 chars | 1015 |
| `X-OS-Name` | no | ≤ 64 chars | 1015 |
| `X-OS-Version`, `X-App-Version` | no | ≤ 32 chars each | 1015 |
| `Content-Type` | yes | `application/json`; body ≤ 16 KiB; unknown fields rejected | 1008 / 1009 |

A repeated (`X-Request-ID`, `X-Timestamp`) pair is rejected with **409 / 1007** (replay guard, Redis key `reqguard:{<id>}:<ts>`).

### 4.2 Middleware order

Each route runs, in order:

1. **Global** (`auth.Common`): panic recovery → access log → client IP → request guard.
2. `RateLimit("<route>:ip", ByClientIP)` — cheap rejection before any other work.
3. `RequireTenant` — parses `X-Service-Provider-ID` onto the context.
4. `RequireDevice` — parses and validates the device headers onto the context.
5. `RateLimit("<route>:device", ByDevice)` — keyed `tenant:client_device_id`.

Rate limits and the replay guard **fail closed**: if Redis is down the request gets 503 / 5001, never an unlimited pass.

### 4.3 Response envelope

```json
{ "code": 2000, "message": "Success", "data": { ... } }
{ "code": 2007, "message": "Invalid or expired OTP", "data": null }
```

HTTP status comes from the code's *kind*: VALIDATION 400, FORBIDDEN 403, NOT_FOUND 404, CONFLICT 409, RATE_LIMITED 429 (+ `Retry-After` where known), UNAVAILABLE 503, INTERNAL 500. Internal error text never reaches the client. Responses carrying secrets set `Cache-Control: no-store`.

---

## 5. Step 1 — `POST /v1/users/register-request`

### 5.1 Request / response

```http
POST /v1/users/register-request
X-Request-ID: 6f1c...           X-Timestamp: 1765270000
X-Service-Provider-ID: d0d0d0d0-0000-4000-8000-000000000001
X-Device-ID: my-phone-123       X-Device-Type: MOBILE_ANDROID

{ "phone_number": "+923001234567" }
```

```json
201 Created
{ "code": 2000, "message": "Success",
  "data": { "expires_at": "2026-12-09T09:22:06Z", "resend_after_seconds": 60, "otp": "819500" } }
```

`otp` is present **only when `stage` is `development`**. In every other stage the code goes by SMS and never appears in a response or log.

### 5.2 Logic (`RegistrationService.RequestOTP`)

The handler trims/normalises the phone (strips spaces, dashes, brackets; `00` → `+`) and validates E.164 before calling the service.

1. **Reserve the phone's OTP slot in Redis** (`OTPService.Reserve`, Lua). Atomically: reject with 2002 if the resend cooldown (60 s) is running, 2003 if the hourly cap (5/hour) is reached; otherwise start the cooldown and increment the hourly counter. This happens **before any database work**, so a burst of requests for one phone costs one Postgres transaction, not N.
2. **In one transaction (RLS applied)**:
   1. `ServiceProviderService.GetActiveByID` → 2005 if missing or not ACTIVE.
   2. `UserService.PhoneExists` → 2001 if the phone already belongs to a user of this tenant.
   3. `DeviceService.RegisterPending` → one atomic `INSERT … ON CONFLICT (service_provider_id, client_device_id) WHERE user_id IS NULL DO UPDATE … WHERE status = PENDING_VERIFICATION RETURNING id`. A new device gets a row; a returning pending device gets its details refreshed and **keeps the same `devices.id`**. A pending row that was BLOCKED/REVOKED returns no id → 2006.
3. **Issue the code** (`OTPService.IssueReserved`): random digits from `crypto/rand`; store `HMAC-SHA256(secret, purpose|tenant|phone|devices.id|code)` with `attempts=0`, TTL 5 min. A previous code for that device is replaced (attempts reset).
4. **Audit** `registration.otp_requested` (phone masked, `client_device_id`, resource = device).
5. **Deliver**: development → return the code; otherwise send SMS. SMS failure → 503 / 2004.

**Undo rules** — what happens to the reserved slot when a later step fails:

| Failure | Slot | Why |
| --- | --- | --- |
| Business rejection (2001, 2005, 2006) | **Kept** (cooldown runs) | Slows phone/tenant probing |
| Internal error (DB down, Redis store fails, audit fails) | **Released** (`RevokeQuietly`) | User did nothing wrong; may retry at once |
| SMS delivery fails | **Released** | Same |

### 5.3 Outcomes

| Outcome | HTTP | Code |
| --- | --- | --- |
| Code issued | 201 | 2000 |
| Header / body / phone validation failures | 400 | 1000–1015, 1100, 1101 |
| Replayed request | 409 | 1007 |
| Too many requests from IP / device (`Retry-After`) | 429 | 1016 |
| Unknown or inactive tenant | 404 | 2005 |
| Phone already registered | 409 | 2001 |
| Resend cooldown / hourly cap (`Retry-After`) | 429 | 2002 / 2003 |
| Device blocked or revoked | 403 | 2006 |
| SMS delivery failed | 503 | 2004 |
| Redis unavailable | 503 | 5001 |

---

## 6. Step 2 — `POST /v1/users/register-confirm`

### 6.1 Request / response

Same headers as step 1 — **`X-Device-ID` must match** the one used to request the code.

```json
{ "phone_number": "+923001234567", "otp": "819500" }
```

```json
200 OK
{ "code": 2000, "message": "Success",
  "data": { "token": "9Dw-UyTpPZVttLtidjLp8UmeCAPqvCdv1xLNVLiJuHk", "expires_at": "2026-12-09T09:32:10Z" } }
```

### 6.2 Logic (`RegistrationService.ConfirmRegistration`)

The handler normalises the phone and validates: phone E.164 (1100/1101), OTP present (1102), exactly `otp.length` ASCII digits (1103).

Steps 1–4 run in **one Postgres transaction** (RLS applied): 5 round trips. The Redis call inside it is one fast script, so holding the connection for it is cheap.

1. **Find the pending device**: `DeviceService.GetPending(tenant, client_device_id)` filters `service_provider_id`, `client_device_id`, `user_id IS NULL` and status `PENDING_VERIFICATION` (served by `uq_devices_pending_device`).
   - Not found, **or found but BLOCKED/REVOKED** → **2007**, nothing written. Same answer as a wrong code, so the endpoint reveals neither which devices exist nor their status.
2. **Verify the code and issue the token in one Lua script** (`OTPService.Verify`). The token (32 random bytes, base64url) is generated before the script runs; the script touches two keys that share the phone's hash tag:
   `KEYS[1] = otp:{REGISTRATION:<tenant>:<phone>}:device:<devices.id>:code`, `KEYS[2] = otp:{REGISTRATION:<tenant>:<phone>}:verified:<sha256(token)>`.

   | Script result | Meaning | Redis effect | API |
   | --- | --- | --- | --- |
   | 0 | HMAC matches | code key **deleted** and token record `{purpose, sp_id, recipient, device_id}` **written with TTL** — atomically | continue |
   | 1 | no code (expired, never issued, already used, wrong phone, wrong device) | none | 400 / 2007 |
   | 2 | wrong code, attempts left | `attempts += 1` | 400 / 2007 |
   | 3 | wrong code reached `max_attempts` (5), or already exhausted | code key **deleted** | 429 / 2008 |

   Because consuming the code and storing the token are one atomic step, a code can never be used up without its token existing, and **of N concurrent correct submissions exactly one succeeds**. The raw token is never stored or logged; `expires_at` is computed before the script runs, so it is never later than the real expiry.
3. **Failed attempt** (2007/2008 from step 2): audit `registration.otp_failed` with `reason` = the code; the transaction commits that row and the client gets the error. If the audit write itself fails it is logged and the client still gets the same error.
4. **Success**: audit `registration.otp_verified`, commit, return the token.
   If the audit write **or the commit** fails, the token key is deleted (`OTPService.RevokeVerifiedQuietly`) — the client never received it — and the client gets 500 / 5000. The code is already consumed, so the user requests a new one.

**Deliberately not done here:** the device stays `PENDING_VERIFICATION` and no user is created. Changing state at confirm would leave half-registered rows if the user never finishes; step 3 does it atomically with user creation.

The phone's cooldown and hourly counter are **not** cleared on success — they still protect the number from SMS flooding.

### 6.3 Outcomes

| Outcome | HTTP | Code |
| --- | --- | --- |
| Verified, token returned | 200 | 2000 |
| OTP missing / not exactly N digits | 400 | 1102 / 1103 |
| Unknown/blocked/revoked device, wrong/expired/used code, wrong phone | 400 | 2007 |
| 5th wrong code (code destroyed; request a new one) | 429 | 2008 |
| Audit or commit failure after the code matched (token revoked) | 500 | 5000 |
| Header, replay, IP/device rate-limit failures | as §4 | |

### 6.4 Brute-force budget

Per phone: ≤ 5 codes/hour × ≤ 5 attempts/code = **≤ 25 guesses/hour** against a 10⁶ space (≈ 0.0025 %). Additionally capped by `register-confirm:device` (10 / 30 min) and `register-confirm:ip` (60 / hour).

---

## 7. Step 3 — `POST /v1/users/register`

Same headers as steps 1–2; `X-Device-ID` must be the device that confirmed the code. Rate limits `register:ip` (60 / 1 h) and `register:device` (10 / 30 min).

```json
// request
{ "token": "<from register-confirm>", "phone_number": "+923001234567",
  "email": "a@example.com", "password": "8-128 chars",
  "username": "optional", "first_name": "optional", "last_name": "optional",
  "profile_url": "optional https URL", "country_code": "optional ISO alpha-2, e.g. PK" }

// 201
{ "code": 2000, "message": "Success", "data": { "user_id": "…" } }
```

### 7.1 Logic (`RegistrationService.Register`)

1. Handler normalises (trim, phone canonicalised, country upper-cased) then validates shapes → 1100/1101/1104–1111.
2. Redis `HGETALL` of `otp:{REGISTRATION:<tenant>:<phone>}:verified:<sha256(token)>` (`OTPService.GetVerified`); missing or purpose/tenant/phone mismatch → **2009**. Not consumed yet.
3. Password hashed with argon2id (`utils.HashPassword`, PHC format) **outside** the transaction.
4. One `RunInTx`:
   - `ServiceProviderService.GetActiveByID` → nil = 2005 (tenant suspended after confirm).
   - `DeviceService.GetPending` must return the device stored on the token → else 2009.
   - `RoleService.GetActiveTenantRole(CUSTOMER)`, `UserTypeService.GetActiveTenantType(CUSTOMER)` — missing = tenant set-up error → 500. `UserStatusService` ACTIVE, `TwoFactorStatusService` DISABLED, optional `CountryService.GetActiveByAlpha2` → unknown = 1111.
   - `UserService.CreateUser` with `phone_verified_at = now`. Unique-index violations map to **2001** phone, **2010** email, **2011** username.
   - `DeviceService.ActivateForUser`: pending → ACTIVE, `user_id` set; no row updated → 2009.
   - Audit `registration.completed` (resource `user`, actor = new user).
   - `OTPService.ConsumeVerified` (atomic `DEL`) as the last step; 0 deleted → 2009 → rollback.
5. Commit → 201 `user_id`.

**Why consume last:** a rejection (email taken, bad country, …) rolls back without burning the token, so the client can fix the input and retry within the token TTL. Concurrent completions with one token: the unique phone index serialises the inserts and `DEL` lets exactly one commit. If the commit itself fails after the `DEL`, the token is lost and the user must verify again (rare; logged).

**Tenant set-up:** every tenant needs an active `CUSTOMER` role and `CUSTOMER` user type (`models.RoleCustomer`, `models.UserTypeCustomer`). Development creates them for the dev tenant at startup; tenant onboarding must create them for real tenants.

Not yet: issuing access/refresh tokens (needs the auth/session design).

---

## 8. Data

### 8.1 Postgres — `devices` (fields used by registration)

| Column | Type | Notes |
| --- | --- | --- |
| `id` | uuid PK | Server-generated; the internal device identity |
| `service_provider_id` | uuid | Tenant; RLS key |
| `user_id` | uuid NULL | NULL while pending; set by step 3 |
| `client_device_id` | varchar(128) | From `X-Device-ID` (renamed from `device_uuid`, migrated automatically) |
| `device_type`, `device_name`, `os_name`, `os_version`, `app_version` | | From device headers |
| `ip_address` | inet | Canonical client IP (IPv6 zone stripped); NULL if unparsable |
| `user_agent` | text | Trimmed to 512 chars |
| `status_id` | smallint | Resolved by name, never hard-coded: `PENDING_VERIFICATION`, `ACTIVE`, `BLOCKED`, `REVOKED` |
| `last_seen_at` | timestamptz | Refreshed on every request-OTP |

Indexes that matter:

- `uq_devices_pending_device` — `UNIQUE (service_provider_id, client_device_id) WHERE user_id IS NULL`: one pending row per tenant+client device; the conflict target of the upsert.
- `uq_devices_user_device` — one row per user + client device once linked.

### 8.2 Redis keys

`{…}` is a hash tag: all keys for one phone live on the same Redis Cluster slot so the Lua scripts can touch them together.

| Key | Type | TTL | Written by | Removed by |
| --- | --- | --- | --- | --- |
| `otp:{REGISTRATION:<tenant>:<phone>}:device:<devices.id>:code` | hash `code_hash, attempts, max_attempts, created_at` | 5 min | IssueReserved | Verify (match or lockout), Revoke, expiry |
| `otp:{REGISTRATION:<tenant>:<phone>}:cooldown` | string | 60 s | Reserve | Revoke, expiry |
| `otp:{REGISTRATION:<tenant>:<phone>}:hourly` | counter | 1 h from first code | Reserve (INCR) | Revoke (DECR), expiry |
| `otp:{REGISTRATION:<tenant>:<phone>}:verified:<sha256(token)>` | hash `purpose, sp_id, recipient, device_id` | 15 min | Verify (success, same script that consumes the code) | step 3 (planned), `RevokeVerifiedQuietly`, expiry |
| `rl:{<route>:<ip\|device>}:<key>` | counter | window | rate-limit middleware | expiry |
| `reqguard:{<request-id>}:<timestamp>` | string | 2 × replay window | request guard | expiry |

---

## 9. Security decisions

| Decision | Reason |
| --- | --- |
| OTP stored as HMAC bound to purpose, tenant, phone and device | A plain hash of 6 digits is reversed instantly; binding stops a code being replayed in another flow, tenant or device |
| Registration token stored as SHA-256 only | A Redis dump does not leak usable tokens |
| Unknown, blocked or revoked device and wrong code all return 2007 | No device enumeration or status disclosure via confirm |
| Code deleted on success and on lockout, inside Lua; token written in the same script | Single use; no race between check and delete; a code is never consumed without its token |
| Token revoked if the request fails after verification | No live token the client never received |
| Limits reserved before DB work | Bursts cannot exhaust the Postgres pool |
| Rate limits and replay guard fail closed | Redis outage never means "unlimited" |
| Plain OTP only in `development` | Never in responses/logs elsewhere; `otp`, `token`, `code_hash`, … are in `logger.secretKeys` |
| Phone masked (`+92******4567`) in logs and audit | PII minimisation |
| Client IP from trusted proxies only | `X-Forwarded-For` is not trusted unless the peer is in `http.trustedProxies` |

Known trade-off: step 1 answers 2001 for a registered phone, which reveals that a number has an account. The per-phone cooldown (kept on business rejections) and IP/device limits slow probing.

---

## 10. Concurrency guarantees

All verified against real Postgres and Redis.

| Scenario | Guarantee | Mechanism |
| --- | --- | --- |
| Many register-requests for one phone at once | Exactly one passes; the rest get 2002 | `reserveScript` (Lua) |
| Many register-requests from one device at once | One pending row, never duplicates | `INSERT … ON CONFLICT` on the partial unique index |
| Many confirms with the correct code at once | Exactly one 200; the rest 2007 | `verifyScript` compares, deletes and writes the token atomically |
| Wrong-code guesses in parallel | Attempts counted exactly; exactly one 2008 | `HINCRBY` inside the same script |
| Token written | Never without TTL; never without the code being consumed | HSET + PEXPIRE inside `verifyScript` |
| Several service instances | Same guarantees | All state in Redis/Postgres, none in process memory (except cached status IDs) |

---

## 11. Configuration (`conf/config.json`, overridable by `OFC_*` env vars)

| Key | Default | Meaning |
| --- | --- | --- |
| `otp.length` | 6 | Digits per code (also enforced by confirm validation) |
| `otp.ttlSeconds` | 300 | Code lifetime |
| `otp.resendCooldownSeconds` | 60 | Min gap between codes per phone |
| `otp.maxRequestsPerHour` | 5 | Codes per phone per hour |
| `otp.maxVerifyAttempts` | 5 | Wrong guesses per code before it is destroyed |
| `otp.verifiedRegisterationTokenTtlSeconds` | 900 | Registration token lifetime |
| `otp.hashSecret` | dev value | HMAC key; **`OFC_OTP_HASH_SECRET` (≥ 32 chars) required outside development** |
| `rateLimits.register-request:ip` | 60 / 3600 s | |
| `rateLimits.register-request:device` | 10 / 3600 s | |
| `rateLimits.register-confirm:ip` | 60 / 3600 s | |
| `rateLimits.register-confirm:device` | 10 / 1800 s | |
| `request.replayWindowSeconds` | 300 | `X-Timestamp` tolerance |
| `stage` | `production` if unset | `development` returns the OTP in the body and auto-creates the dev tenant |

Every rate-limit name used by a route **must** exist in `service.DefaultRateLimits`, or the service panics at startup.

---

## 12. Observability

**Audit events** (`audit_logs`, append-only, tenant-scoped):

| Action | When | Payload |
| --- | --- | --- |
| `registration.otp_requested` | Code issued | `phone_number` (masked), `channel`, `client_device_id` |
| `registration.otp_failed` | Confirm rejected with 2007/2008 after a pending device was found (same transaction) | + `reason` (code) |
| `registration.otp_verified` | Confirm succeeded | `phone_number` (masked), `client_device_id` |

**Logs** — every line carries the request's `X-Request-ID` as its session:

- Client outcomes (rejected confirm, code issued/sent, verified) → one INFO line each, phone masked.
- Internal errors are wrapped with context (`registration: loading device: …`) and logged **once** by `WriteError`, which returns 5000 to the client.

---

## 13. Testing

### 13.1 Automated

| Area | File | Covers |
| --- | --- | --- |
| `OTPService.Verify` / `RevokeVerifiedQuietly` | `service/otp_verify_test.go` | Token stored hashed with fields + TTL; code consumed; wrong code counts; lockout at 5; exhausted code; expiry of code and token; single use; scoping by purpose/tenant/phone/device; hash-tag sharing; 50 concurrent correct → 1 winner; 50 concurrent wrong → 1 lockout; Redis down; unexpected script status (miniredis runs the Lua) |
| `RegistrationService.ConfirmRegistration` | `service/registration_confirm_test.go` | Success (token, audit, commit, verifies against `devices.id`); missing tenant/device; no pending device; lookup error; 2007/2008 audited and committed; rejected answer kept when audit or commit fails; Verify internal error; token revoked when audit or commit fails after success |
| `DeviceService.GetPending` (integration) | `service/devices_integration_test.go` | Real SQL + RLS: finds pending device; unknown; BLOCKED/REVOKED not found; other tenant can't see it; DB errors wrapped. **Skipped unless `OFC_TEST_DATABASE_DSN` is set**; each test rolls back its transaction |
| Route + handler | `router/registration_confirm_routes_test.go` | 200 envelope, `Cache-Control`, input/context passed to service; phone normalisation; OTP and phone validation tables; bad bodies; every header rejection; replay 409; error → HTTP mapping without leaking internals; per-device rate limit (and its independence from register-request); GET rejected |
| `ConfirmOTPRequest.Validate` | `models/otp_test.go` | Every OTP/phone rule, other OTP lengths, non-ASCII digits |

Coverage of the confirm path (handler, DTO validation, domain service, `GetPending`, `Verify` and helpers) is **99 % of statements (97/98)** with the integration tests enabled. The one uncovered statement is the `crypto/rand.Read` error check in `Verify`, unreachable since Go 1.24 (`Read` never returns an error).

```bash
go test -race ./...                                    # unit tests (CI)
OFC_TEST_DATABASE_DSN="host=127.0.0.1 port=5432 user=ofc_app password=dev_ofc_app_123 dbname=ofc_user_service sslmode=disable" \
  go test ./service -run GetPending -v                 # + Postgres integration
go test ./... -coverpkg=./service,./handlers,./models,./utils -coverprofile=cover.out && go tool cover -func=cover.out
```

### 13.2 Manual end-to-end (development stage)

```bash
BASE=http://localhost:8080/v1/users
TENANT=d0d0d0d0-0000-4000-8000-000000000001
H() { echo -H "Content-Type: application/json" -H "X-Request-ID: $(uuidgen)" -H "X-Timestamp: $(date +%s)" \
           -H "X-Service-Provider-ID: $TENANT" -H "X-Device-ID: my-phone-1" -H "X-Device-Type: MOBILE_ANDROID"; }

curl -s -X POST $BASE/register-request $(H) -d '{"phone_number":"+923001234567"}'
curl -s -X POST $BASE/register-confirm $(H) -d '{"phone_number":"+923001234567","otp":"<otp from above>"}'
```

### 13.3 Verified scenarios (2026-12-09)

| # | Scenario | Result |
| --- | --- | --- |
| 1 | Request a code | 201, no `device_id` in response |
| 2 | OTP with letters / too short | 400 / 1103 |
| 3 | Unknown `X-Device-ID` | 400 / 2007 |
| 4 | Right code, other phone | 400 / 2007 |
| 5 | Wrong code | 400 / 2007 |
| 6 | Right code | 200 + token |
| 7 | Same code again | 400 / 2007 |
| 8 | 5 wrong codes | 4 × 2007, then 429 / 2008 |
| 9 | Right code after lockout | 400 / 2007 |
| 10 | 10 concurrent correct confirms | exactly one 200 |
| 11 | Re-request from a device that already verified | 201 |
| 12 | Redis after success | code key gone; cooldown/hourly kept; token stored hashed, TTL ≈ 900 s |

### 13.4 Load and concurrency test (2026-12-09)

Setup: one service instance, Postgres and Redis in Docker Desktop on the same Windows machine (16 cores), rate limits and the hourly OTP cap raised so they don't throttle the test; each loop uses a fresh phone and `X-Device-ID`. These numbers are a **local baseline**, not production capacity. Run after the single-transaction / atomic-token changes.

| Scenario | Result |
| --- | --- |
| 200 / 300 concurrent confirms, same correct code | exactly **1** × 200, the rest 2007 |
| 200 concurrent wrong codes, one phone/device (×2 runs) | exactly **1** × 2008, 199 × 2007; correct code afterwards → 2007 |
| Device rate limit (real config), 12 confirms from one device | requests 11–12 → 429 / 1016 |
| Blocked device, correct code | 2007; code untouched |
| Audit insert denied: wrong code / correct code | 2007 (error logged) / 500 with token revoked (0 token keys left) |
| 50 VUs, 30 s, request → confirm | 17,808 requests (~590 req/s), **0 errors**; confirm p50 66 ms / p95 153 ms / p99 226 ms |
| 100 VUs, 30 s, 30 % also send a wrong code first (2 runs) | ~760–795 req/s, ~330–346 full registrations/s, **0 unexpected codes**; confirm p50 89–93 ms / p95 176–193 ms / p99 ≈ 215 ms (was 126 / 213 / 299 ms with two transactions) |

Bottleneck: Postgres commit flushes (`WALWrite` / `WalSync` waits) on Docker Desktop's disk; the service used ~2.6 cores and Redis ~45 % of one core. A successful confirm costs 5 Postgres round trips (one transaction) and 1 Redis call. Bursts of > ~250 simultaneous *new* TCP connections are refused by the Windows listen backlog — an artefact of the desktop OS, not the service.

---

## 14. Changelog

| Date | Change |
| --- | --- |
| 2026-12-09 | Confirm unit + route + integration tests added (99 % statement coverage of the confirm path). |
| 2026-12-09 | Confirm hardened: code consumption and token write are one Lua script; token key moved under the phone's hash tag (`otp:{…}:verified:<sha256>`); device lookup + audit in one transaction; token revoked if audit/commit fails; blocked/revoked devices answer 2007; `expires_at` never later than the real expiry. |
| 2026-12-09 | Spec created. Steps 1–2 built: `register-request`, `register-confirm`. `devices.device_uuid` renamed to `client_device_id` (varchar); `devices.id` no longer returned to clients; OTP held against `devices.id`; confirm rate limits added; IP canonicalised before insert. |

- 2026-12-12 — `POST /v1/users/register` (step 3): creates the user, activates the device, consumes the token; codes 1104–1111, 2009–2011.

### Open items

- [ ] Step 3 `register-complete` (see §7)
- [ ] Real `SMSSender` provider (non-development stages return 503 / 2004 until wired)
- [ ] `AuditLog.IPAddress` is `*net.IP`; switch to `*string` before anything reads audit rows (scan fails on `inet`)
- [ ] Architecture guide §6/§11 still list success as `0` and tenant-not-found as `2000`; code uses `2000` success and `2005` tenant-not-found
