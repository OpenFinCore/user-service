# CLAUDE.md — ofc-user-service

Go user/identity service for OpenFinCore: multi-tenant (one tenant = one *service provider*), Postgres with row-level security, Redis for short-lived state. Plain `net/http` ServeMux, GORM, go-redis v9 + Lua.

## Read first

| Doc | Use it for |
| --- | --- |
| `docs/architecture/architecture-and-development-guide.md` | **The rules.** Layers, where code goes, MUST/MUST NOT, PR checklist (§13) |
| `docs/specifications/registration-flow.md` | What registration does today: endpoints, logic, Redis keys, errors, edge cases |
| `docs/specifications/login-flow.md` | What login does today: login methods, lockout, tokens, sessions, errors, config |
| `docs/user_service_schema.sql` | Schema reference (keep in sync with `models/`) |

When the architecture guide and this file disagree, the guide wins for code structure; this file wins for workflow.

## Working agreement with the owner

- **The owner writes feature code and tests.** Default to explaining steps and giving snippets with file/line locations. Only edit feature code or tests when explicitly told to ("do it", "fix it", "add …"). If told "don't add tests", don't.
- Reuse before adding: find the owning service's method (guide §3.7); refactor small things rather than writing parallel code.
- **Ask before** changing schema (models, migrations, indexes, seeds, `user_service_schema.sql`) or adding a top-level package.
- Never commit, push or open a PR unless asked. Never commit to `main` or `dev` directly.

## Commands

```bash
go build ./...
go vet ./...
gofmt -l .                       # must print nothing
go test -race ./...              # CI runs with -race and coverage
go test -race ./service -run TestOTPService   # one area
golangci-lint run --timeout=5m   # CI uses v2.1.6
govulncheck ./...
go mod tidy && git diff --exit-code go.mod go.sum
```

- `go.mod` has `replace github.com/OpenFinCore/permissions-package => ../permissions` — the sibling repo must be checked out next to this one.
- Run locally: Postgres + Redis running, `stage: "development"` in `conf/config.json`, then `go run .` (port `:8080`; override with `OFC_HTTP_ADDR=:8081`). Development stage returns the OTP in the response and creates the dev tenant `d0d0d0d0-0000-4000-8000-000000000001`.
- Startup auto-migrates (as `adminUser`) and runs as the RLS-bound app role `ofc_app`. **After a migration that renames/drops a column, restart every running instance** — old binaries will fail queries.
- To inspect tenant rows as `ofc_app`, first `SELECT set_config('app.current_service_provider_id', '<tenant>', false);` — RLS hides everything otherwise. The `postgres` role sees all rows.

## Branch and PR workflow

1. Branch from `dev`: `<github-user>/<feature>` (e.g. `alihassan/registeration-confirm`).
2. Make the change following the guide; keep commits focused, message style `feat: …`, `fix: …`, `refactor: …`, `docs: …`.
3. Before opening the PR, all of these must pass locally (they are what CI runs on PRs to `dev`): build, `gofmt -l .` empty, `go vet`, `go test -race ./...`, `golangci-lint`, `govulncheck`, `go mod tidy` clean.
4. Update docs in the same PR (see "Docs" below).
5. Open the PR **into `dev`** (`main` is production). Description:
   - **What / why** — one paragraph.
   - **API changes** — routes, request/response fields, new response codes.
   - **Data changes** — migrations, indexes, Redis keys, config keys (with defaults).
   - **How it was tested** — unit tests added, manual curl results, concurrency checks.
   - **Risks / rollout** — needs restart? config override? backward compatible?
6. Tick the PR checklist in guide §13. Don't leave stray files staged (e.g. scratch `.md` notes).

## Tests — what every change needs

| Change | Test |
| --- | --- |
| Domain service method | `service/<domain>_service_test.go` with fakes for each dependency interface: success, every validation failure, every `AppError` branch, every undo/rollback path |
| Redis logic / Lua | `miniredis` (it executes Lua): TTLs, counters, deletes, limits, plus a concurrent test with goroutines |
| New route | `router/<group>_routes_test.go` through the real `AuthService` with a fake domain service: status, response code, headers, envelope. Requests need valid `X-Request-ID` + `X-Timestamp` (seconds) |
| Middleware | `service/middleware_test.go`: each rejection, duplicates, fail-closed on Redis down |
| New response code | Add to the catalog test in `service/errors_test.go` |
| RLS / constraint-sensitive SQL | Integration test against real Postgres as a non-superuser role (or manual verification documented in the PR) |

Adding a method to a dependency interface (e.g. `registrationDevices`) breaks the fakes in `service/registration_service_test.go` — update them in the same change.

## Edge-case checklist (apply to every endpoint)

- **Input:** missing/empty field, wrong type, unknown JSON field, body > 16 KiB, whitespace/formatting in phone (normalise *then* validate), wrong length, non-ASCII digits.
- **Headers:** each required header missing/invalid; `X-Timestamp` in ms instead of s; outside ±300 s; replayed request id.
- **Tenant:** unknown, inactive, valid tenant but row belongs to another tenant (RLS must hide it).
- **State:** resource missing, in the wrong status (BLOCKED/REVOKED), already used, expired (TTL just passed), repeated call (idempotency).
- **Enumeration:** "not found" and "wrong secret" must be indistinguishable where existence is sensitive.
- **Failures mid-flow:** what happens to Redis state if Postgres fails after a Redis write, or the audit write fails, or SMS fails? Release or keep — decide and document.
- **Infra down:** Redis down → 503 / 5001 (fail closed). Postgres down → 500 / 5000, no internal text leaked.
- **Limits:** cooldowns, caps, attempt counters, `Retry-After` present on 429 where the wait is known.

## Concurrency rules

- Any check-then-act on Redis is **one Lua script** (see `service/otp_service.go`). Never GET then SET from Go.
- Multi-key Redis writes that must stay together use `TxPipelined` (e.g. HSET + PEXPIRE so no key exists without a TTL).
- Keys for one entity share a hash tag `{…}` (Redis Cluster slot).
- Postgres races are solved with constraints + `INSERT … ON CONFLICT`, not read-then-insert.
- Tenant-scoped DB work runs in `repository.RunInTx` (sets RLS tenant). Keep slow/external work (SMS, HTTP calls, hashing) **outside** transactions.
- Reserve cheap Redis limits **before** DB work so bursts don't exhaust the connection pool.
- Prove it: a test that fires N goroutines and asserts exactly one winner, run with `-race`; and manually, N parallel curls with distinct `X-Request-ID`s.

## Load testing

There is no load-test harness in the repo yet. When asked to load test:

- Use **k6** (preferred) or `hey`/`vegeta`, scripts under `loadtest/` (ask before adding the folder).
- Every request needs a **unique `X-Request-ID`** and a current `X-Timestamp` (seconds) or the replay guard rejects it.
- Rate limits will dominate results: run against a dedicated environment with `OFC_*`/config overrides raising `rateLimits` and `otp.maxRequestsPerHour`, and vary phone numbers and `X-Device-ID` per virtual user.
- Use `stage: development` (or a stub `SMSSender`) — never send real SMS under load.
- Scenarios: (1) request-only ramp, (2) request→confirm pairs, (3) hot-key: many VUs on one phone/device (must yield exactly one success per window), (4) Redis/Postgres degraded.
- Watch: p50/p95/p99 latency, error-code distribution, Postgres pool saturation (`maxOpenConns` 50) and `statement_timeout`, Redis CPU/latency, log volume.
- **Never** point load tests at anything named `prod`/`production`.
- Record results (date, commit, config, numbers) in the PR or in the feature's spec.

## Docs — keep them current

Update in the same PR when behaviour changes:

- `docs/specifications/<feature>.md` — endpoints, logic steps, error table, Redis keys, config, edge cases, changelog line. The spec reflects **what is built**; mark planned parts as planned.
- `docs/architecture/architecture-and-development-guide.md` — response-code table (§6) and status list (§14).
- `docs/user_service_schema.sql` — any schema/index change.
- New feature area → new file in `docs/specifications/`, same structure as `registration-flow.md`.

## Gotchas (learned the hard way)

- Every rate-limit name used in a route must exist in `service.DefaultRateLimits` (and optionally `config.json` `rateLimits`), or startup **panics**.
- `logger.LogError(session, val)` — session first. `LogInfo(msg, session)` — message first.
- Never hard-code status IDs; use `<Status>Service.IDByName(ctx, models.<Const>)`.
- Reads of tenant tables outside `RunInTx` return nothing (RLS), not an error.
- Postgres `inet` columns map to `*string` in models (`*net.IP` fails to scan). Canonicalise with `utils.IPString`.
- Two device IDs: `devices.id` (server UUID, internal, used in Redis keys) vs `devices.client_device_id` (`X-Device-ID`, client string). Never return `devices.id` to clients.
- Domain services return `AppError` for client outcomes and **wrapped** errors (`fmt.Errorf("area: doing x: %w", err)`) for internal ones; don't log and return the same error — `WriteError` logs internal errors once.
- Never `return nil, err` where `err` might be nil (e.g. a `default:` switch branch) — callers dereference the result.
- Secrets (`otp`, `token`, `password`, `code_hash`, …) must be listed in `logger.secretKeys`; mask phones with `utils.MaskPhone`.
