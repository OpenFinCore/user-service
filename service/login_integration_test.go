package service

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	c "ofc-user-service/context"
	"ofc-user-service/models"
	"ofc-user-service/repository"
	"ofc-user-service/utils"
)

// Integration tests for the SQL behind login: failed / successful login
// bookkeeping (inet column), the device upsert and its unique index,
// sessions and refresh tokens, row-level security, and one full login
// with the real services. Same setup as registration_integration_test.go:
// skipped unless OFC_TEST_DATABASE_DSN is set; every test runs in a
// rolled-back transaction as the RLS-bound app role.

type loginIntegrationEnv struct {
	*integrationEnv
	sessions *UserSessionService
	refresh  *RefreshTokenService
}

func newLoginIntegrationEnv(t *testing.T) *loginIntegrationEnv {
	t.Helper()
	e := newIntegrationEnv(t)
	return &loginIntegrationEnv{
		integrationEnv: e,
		sessions:       NewUserSessionService(e.store, NewSessionStatusService(e.store)),
		refresh:        NewRefreshTokenService(e.store, NewRefreshTokenStatusService(e.store)),
	}
}

// statusName returns the name of the status a row points to.
func statusName(t *testing.T, ctx c.Context, store repository.Store, table, statusTable string, id uuid.UUID) string {
	t.Helper()
	var name string
	if err := repository.DBFrom(ctx, store).Raw(
		`SELECT s.name FROM `+table+` r JOIN `+statusTable+` s ON s.id = r.status_id WHERE r.id = ?`, id,
	).Scan(&name).Error; err != nil {
		t.Fatal(err)
	}
	return name
}

func loginDeviceInfo(clientID string) models.Device {
	return models.Device{ClientDeviceID: clientID, DeviceType: "MOBILE_ANDROID", OSName: strPtr("Android"), IPAddress: strPtr("203.0.113.7")}
}

// ---- users -----------------------------------------------------------------

func TestIntegration_FindByPhone(t *testing.T) {
	e := newLoginIntegrationEnv(t)
	e.tx(t, func(ctx c.Context) {
		u := e.createTestUser(t, ctx)
		got, err := e.users.FindByPhone(ctx, e.tenant, *u.PhoneNumber)
		if err != nil || got == nil || got.ID != u.ID {
			t.Fatalf("want user %s, got %+v %v", u.ID, got, err)
		}
		if got, err := e.users.FindByPhone(ctx, e.tenant, "+923000000000"); err != nil || got != nil {
			t.Fatalf("unknown phone: want nil, got %+v %v", got, err)
		}
		if got, err := e.users.FindByPhone(ctx, uuid.New(), *u.PhoneNumber); err != nil || got != nil {
			t.Fatalf("another tenant must not find the user: %+v %v", got, err)
		}
	})
}

func TestIntegration_LoginBookkeeping(t *testing.T) {
	e := newLoginIntegrationEnv(t)
	e.tx(t, func(ctx c.Context) {
		u := e.createTestUser(t, ctx)
		for want := 1; want <= 3; want++ {
			n, err := e.users.RecordFailedLogin(ctx, u.ID)
			if err != nil || n != want {
				t.Fatalf("failed login %d: got %d %v", want, n, err)
			}
		}
		if n, err := e.users.RecordFailedLogin(ctx, uuid.New()); err != nil || n != 0 {
			t.Fatalf("unknown user: want 0, got %d %v", n, err)
		}

		// Set an admin lock so the reset is visible.
		if err := repository.DBFrom(ctx, e.store).Exec(`UPDATE users SET locked_until = now() + interval '1 hour' WHERE id = ?`, u.ID).Error; err != nil {
			t.Fatal(err)
		}
		for _, ip := range []string{"203.0.113.7", "2001:db8::1", "::1"} {
			if err := e.users.RecordSuccessfulLogin(ctx, u.ID, ip); err != nil {
				t.Fatalf("ip %s: %v", ip, err)
			}
			got, err := e.users.FindByPhone(ctx, e.tenant, *u.PhoneNumber)
			if err != nil {
				t.Fatalf("reading back (inet must scan into *string): %v", err)
			}
			if got.FailedLoginAttempts != 0 || got.LockedUntil != nil || got.LastLoginAt == nil ||
				got.LastLoginIP == nil || *got.LastLoginIP != ip {
				t.Fatalf("after success with %s: attempts=%d locked=%v at=%v ip=%v", ip, got.FailedLoginAttempts, got.LockedUntil, got.LastLoginAt, got.LastLoginIP)
			}
		}
		// No or invalid IP: stored as NULL, not an error.
		if err := e.users.RecordSuccessfulLogin(ctx, u.ID, "not-an-ip"); err != nil {
			t.Fatal(err)
		}
		if got, _ := e.users.FindByPhone(ctx, e.tenant, *u.PhoneNumber); got.LastLoginIP != nil {
			t.Fatalf("invalid IP must be stored as NULL, got %q", *got.LastLoginIP)
		}
	})
}

// ---- devices -----------------------------------------------------------------

func TestIntegration_UpsertForUser(t *testing.T) {
	e := newLoginIntegrationEnv(t)
	e.tx(t, func(ctx c.Context) {
		u := e.createTestUser(t, ctx)
		clientID := "it-login-" + uuid.NewString()

		first, err := e.devices.UpsertForUser(ctx, e.tenant, u.ID, loginDeviceInfo(clientID))
		if err != nil {
			t.Fatal(err)
		}
		if first.ID == uuid.Nil || first.UserID == nil || *first.UserID != u.ID || first.LastSeenAt == nil {
			t.Fatalf("device %+v", first)
		}
		if got := statusName(t, ctx, e.store, "devices", "device_statuses", first.ID); got != models.DeviceStatusActive {
			t.Fatalf("new device status %s", got)
		}

		// Same user + device again: same row, details refreshed.
		info := loginDeviceInfo(clientID)
		info.AppVersion = strPtr("2.0")
		second, err := e.devices.UpsertForUser(ctx, e.tenant, u.ID, info)
		if err != nil || second.ID != first.ID {
			t.Fatalf("want the same row %s, got %+v %v", first.ID, second, err)
		}
		var app string
		repository.DBFrom(ctx, e.store).Raw(`SELECT app_version FROM devices WHERE id = ?`, first.ID).Scan(&app)
		if app != "2.0" {
			t.Fatalf("details not refreshed, app_version=%q", app)
		}

		// Another user on the same physical device gets their own row.
		other := e.createTestUser(t, ctx)
		theirs, err := e.devices.UpsertForUser(ctx, e.tenant, other.ID, loginDeviceInfo(clientID))
		if err != nil || theirs.ID == first.ID {
			t.Fatalf("want a separate row per user, got %+v %v", theirs, err)
		}
	})
}

func TestIntegration_UpsertForUserRejectsBlockedDevice(t *testing.T) {
	e := newLoginIntegrationEnv(t)
	for _, status := range []string{"BLOCKED", "REVOKED"} {
		t.Run(status, func(t *testing.T) {
			e.tx(t, func(ctx c.Context) {
				u := e.createTestUser(t, ctx)
				clientID := "it-login-" + uuid.NewString()
				d, err := e.devices.UpsertForUser(ctx, e.tenant, u.ID, loginDeviceInfo(clientID))
				if err != nil {
					t.Fatal(err)
				}
				if err := repository.DBFrom(ctx, e.store).Exec(
					`UPDATE devices SET status_id = (SELECT id FROM device_statuses WHERE name = ?) WHERE id = ?`, status, d.ID,
				).Error; err != nil {
					t.Fatal(err)
				}
				_, err = e.devices.UpsertForUser(ctx, e.tenant, u.ID, loginDeviceInfo(clientID))
				wantAppError(t, err, models.CodeDeviceNotAllowed)
				if got := statusName(t, ctx, e.store, "devices", "device_statuses", d.ID); got != status {
					t.Fatalf("login must never change a %s device, now %s", status, got)
				}
			})
		})
	}
}

func TestIntegration_UpsertForUserRequiresDeviceFields(t *testing.T) {
	e := newLoginIntegrationEnv(t)
	e.tx(t, func(ctx c.Context) {
		if _, err := e.devices.UpsertForUser(ctx, e.tenant, uuid.New(), models.Device{DeviceType: "WEB"}); err != models.ErrClientDeviceIDRequired {
			t.Fatalf("want ErrClientDeviceIDRequired, got %v", err)
		}
		if _, err := e.devices.UpsertForUser(ctx, e.tenant, uuid.New(), models.Device{ClientDeviceID: "x"}); err != models.ErrDeviceTypeRequired {
			t.Fatalf("want ErrDeviceTypeRequired, got %v", err)
		}
	})
}

// ---- sessions and refresh tokens --------------------------------------------

func TestIntegration_SessionsAndRefreshTokens(t *testing.T) {
	e := newLoginIntegrationEnv(t)
	e.tx(t, func(ctx c.Context) {
		u := e.createTestUser(t, ctx)
		d, err := e.devices.UpsertForUser(ctx, e.tenant, u.ID, loginDeviceInfo("it-login-"+uuid.NewString()))
		if err != nil {
			t.Fatal(err)
		}
		expires := time.Now().Add(time.Hour).UTC().Truncate(time.Microsecond)

		s1, err := e.sessions.Start(ctx, StartSessionInput{TenantID: e.tenant, UserID: u.ID, DeviceID: d.ID, IPAddress: "::1", UserAgent: "  ua  ", ExpiresAt: expires})
		if err != nil {
			t.Fatal(err)
		}
		if s1.ID == uuid.Nil || s1.IPAddress == nil || *s1.IPAddress != "::1" || s1.UserAgent == nil || *s1.UserAgent != "ua" {
			t.Fatalf("session %+v", s1)
		}
		if got := statusName(t, ctx, e.store, "user_sessions", "session_statuses", s1.ID); got != models.SessionStatusActive {
			t.Fatalf("session status %s", got)
		}

		rt, err := e.refresh.Issue(ctx, e.tenant, s1.ID, expires)
		if err != nil {
			t.Fatal(err)
		}
		var row struct {
			ID        uuid.UUID
			TokenHash string
		}
		repository.DBFrom(ctx, e.store).Raw(`SELECT id, token_hash FROM refresh_tokens WHERE session_id = ?`, s1.ID).Scan(&row)
		if row.TokenHash != hashOpaqueToken(rt.Token) || row.TokenHash == rt.Token {
			t.Fatalf("only the sha256 of the token may be stored, got %q", row.TokenHash)
		}
		if got := statusName(t, ctx, e.store, "refresh_tokens", "refresh_token_statuses", row.ID); got != models.RefreshTokenStatusActive {
			t.Fatalf("refresh token status %s", got)
		}

		// Revoke: the device's open session, then its refresh tokens.
		revoked, err := e.sessions.RevokeActiveForDevice(ctx, u.ID, d.ID)
		if err != nil || len(revoked) != 1 || revoked[0] != s1.ID {
			t.Fatalf("want [%s], got %v %v", s1.ID, revoked, err)
		}
		if err := e.refresh.RevokeForSessions(ctx, revoked); err != nil {
			t.Fatal(err)
		}
		if got := statusName(t, ctx, e.store, "user_sessions", "session_statuses", s1.ID); got != models.SessionStatusRevoked {
			t.Fatalf("session status after revoke %s", got)
		}
		// Revoked in the transaction that created it (now() is earlier than
		// the app-clock issued_at): revoked_at is clamped to issued_at.
		var ok bool
		repository.DBFrom(ctx, e.store).Raw(`SELECT revoked_at >= issued_at FROM user_sessions WHERE id = ?`, s1.ID).Scan(&ok)
		if !ok {
			t.Fatal("revoked_at must not be earlier than issued_at")
		}
		if got := statusName(t, ctx, e.store, "refresh_tokens", "refresh_token_statuses", row.ID); got != models.RefreshTokenStatusRevoked {
			t.Fatalf("refresh token status after revoke %s", got)
		}

		// Nothing open any more: revoking again is a no-op.
		if again, err := e.sessions.RevokeActiveForDevice(ctx, u.ID, d.ID); err != nil || len(again) != 0 {
			t.Fatalf("second revoke: %v %v", again, err)
		}
		if err := e.refresh.RevokeForSessions(ctx, nil); err != nil {
			t.Fatalf("empty revoke must be a no-op: %v", err)
		}
	})
}

// ---- full login with the real services --------------------------------------

func TestIntegration_LoginEndToEnd(t *testing.T) {
	e := newLoginIntegrationEnv(t)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	signer, err := NewTokenSigner(signerConfig(""))
	if err != nil {
		t.Fatal(err)
	}
	svc := NewLoginService(e.store,
		NewServiceProviderService(e.store, NewServiceProviderStatusService(e.store)),
		e.users, e.statuses, e.devices, e.sessions, e.refresh, signer,
		NewLoginAttemptService(rdb, 5, 15*time.Minute), NewAuditLogService(e.store),
		LoginPolicy{SessionTTL: 24 * time.Hour, RefreshTokenTTL: 24 * time.Hour})

	e.tx(t, func(ctx c.Context) {
		u := e.newTestUser(t, ctx)
		hash, err := utils.HashPassword(loginPassword)
		if err != nil {
			t.Fatal(err)
		}
		u.PasswordHash = hash
		if err := e.users.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		device := models.DeviceHeaders{ClientDeviceID: "it-login-" + uuid.NewString(), DeviceType: "MOBILE_ANDROID"}
		lctx := ctx.WithDeviceMetaData(device).WithServiceProviderID(e.tenant)
		in := LoginInput{PhoneNumber: *u.PhoneNumber, Password: loginPassword, PasswordType: models.PasswordTypePassword, IPAddress: "203.0.113.9", UserAgent: "it"}

		// Wrong password: 2013, counted on the user row and audited.
		bad := in
		bad.Password = "Wrong#Pass1"
		_, err = svc.Login(lctx, bad)
		wantAppError(t, err, models.CodeInvalidCredentials)
		got, _ := e.users.FindByPhone(ctx, e.tenant, *u.PhoneNumber)
		if got.FailedLoginAttempts != 1 {
			t.Fatalf("failed_login_attempts = %d", got.FailedLoginAttempts)
		}

		// Correct password: tokens; the access token verifies and names the session.
		res, err := svc.Login(lctx, in)
		if err != nil {
			t.Fatal(err)
		}
		claims, err := signer.Verify(res.Tokens.AccessToken)
		if err != nil {
			t.Fatalf("issued access token must verify: %v", err)
		}
		if claims.Subject != u.ID.String() || claims.TenantID != e.tenant.String() || claims.RoleID != u.RoleID.String() {
			t.Fatalf("claims %+v", claims)
		}
		sid := uuid.MustParse(claims.SessionID)
		if got := statusName(t, ctx, e.store, "user_sessions", "session_statuses", sid); got != models.SessionStatusActive {
			t.Fatalf("session %s is %s", sid, got)
		}
		var rtCount int64
		repository.DBFrom(ctx, e.store).Raw(`SELECT count(*) FROM refresh_tokens WHERE session_id = ? AND token_hash = ?`, sid, hashOpaqueToken(res.Tokens.RefreshToken)).Scan(&rtCount)
		if rtCount != 1 {
			t.Fatal("refresh token row not found for the session")
		}
		got, _ = e.users.FindByPhone(ctx, e.tenant, *u.PhoneNumber)
		if got.FailedLoginAttempts != 0 || got.LastLoginIP == nil || *got.LastLoginIP != "203.0.113.9" {
			t.Fatalf("after login: attempts=%d ip=%v", got.FailedLoginAttempts, got.LastLoginIP)
		}

		// Second login on the same device replaces the first session.
		res2, err := svc.Login(lctx, in)
		if err != nil {
			t.Fatal(err)
		}
		claims2, _ := signer.Verify(res2.Tokens.AccessToken)
		if claims2.SessionID == claims.SessionID {
			t.Fatal("a new session is expected")
		}
		if got := statusName(t, ctx, e.store, "user_sessions", "session_statuses", sid); got != models.SessionStatusRevoked {
			t.Fatalf("previous session must be revoked, is %s", got)
		}

		var audits []string
		repository.DBFrom(ctx, e.store).Raw(`SELECT action FROM audit_logs WHERE resource_id = ? ORDER BY created_at`, u.ID).Scan(&audits)
		if len(audits) != 3 || audits[0] != "login.failed" || audits[1] != "login.succeeded" || audits[2] != "login.succeeded" {
			t.Fatalf("audit trail %v", audits)
		}
	})
}

// ---- database errors ---------------------------------------------------------

// Every login SQL method wraps database errors (no AppError, no panic):
// here the connection is closed before any call.
func TestIntegration_LoginSQLErrorsAreWrapped(t *testing.T) {
	_, store, tenant := integrationDevices(t)
	sqlDB, err := store.DB().DB()
	if err != nil {
		t.Fatal(err)
	}
	_ = sqlDB.Close()

	ctx := c.NewContext(context.Background()).WithServiceProviderID(tenant)
	users := NewUserService(store)
	devices := NewDeviceService(store, NewDeviceStatusService(store))
	sessions := NewUserSessionService(store, NewSessionStatusService(store))
	refresh := NewRefreshTokenService(store, NewRefreshTokenStatusService(store))
	id := uuid.New()

	calls := map[string]func() error{
		"FindByPhone":           func() error { _, err := users.FindByPhone(ctx, tenant, "+923001234567"); return err },
		"RecordFailedLogin":     func() error { _, err := users.RecordFailedLogin(ctx, id); return err },
		"RecordSuccessfulLogin": func() error { return users.RecordSuccessfulLogin(ctx, id, "::1") },
		"UpsertForUser":         func() error { _, err := devices.UpsertForUser(ctx, tenant, id, loginDeviceInfo("x")); return err },
		"Start": func() error {
			_, err := sessions.Start(ctx, StartSessionInput{TenantID: tenant, UserID: id, DeviceID: id})
			return err
		},
		"RevokeActiveForDevice": func() error { _, err := sessions.RevokeActiveForDevice(ctx, id, id); return err },
		"Issue":                 func() error { _, err := refresh.Issue(ctx, tenant, id, time.Now().Add(time.Hour)); return err },
		"RevokeForSessions":     func() error { return refresh.RevokeForSessions(ctx, []uuid.UUID{id}) },
	}
	for name, call := range calls {
		if err := call(); err == nil || isAppError(err) {
			t.Errorf("%s: want a wrapped internal error, got %v", name, err)
		}
	}
}

// Writes that reference rows that don't exist (or belong to another
// tenant) fail on the foreign keys / RLS instead of creating orphans.
func TestIntegration_LoginWritesRejectUnknownReferences(t *testing.T) {
	e := newLoginIntegrationEnv(t)
	t.Run("session for unknown user and device", func(t *testing.T) {
		e.tx(t, func(ctx c.Context) {
			_, err := e.sessions.Start(ctx, StartSessionInput{TenantID: e.tenant, UserID: uuid.New(), DeviceID: uuid.New(), ExpiresAt: time.Now().Add(time.Hour)})
			if err == nil || isAppError(err) {
				t.Fatalf("want a wrapped error, got %v", err)
			}
		})
	})
	t.Run("refresh token for unknown session", func(t *testing.T) {
		e.tx(t, func(ctx c.Context) {
			_, err := e.refresh.Issue(ctx, e.tenant, uuid.New(), time.Now().Add(time.Hour))
			if err == nil || isAppError(err) {
				t.Fatalf("want a wrapped error, got %v", err)
			}
		})
	})
	t.Run("device for another tenant", func(t *testing.T) {
		e.tx(t, func(ctx c.Context) {
			u := e.createTestUser(t, ctx)
			_, err := e.devices.UpsertForUser(ctx, uuid.New(), u.ID, loginDeviceInfo("it-login-"+uuid.NewString()))
			if err == nil || isAppError(err) {
				t.Fatalf("RLS must reject another tenant's row, got %v", err)
			}
		})
	})
}
