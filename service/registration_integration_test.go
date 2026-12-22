package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	c "ofc-user-service/context"
	"ofc-user-service/models"
	"ofc-user-service/repository"
)

// Integration tests for the SQL behind registration and passwords: user
// creation and its unique indexes, device activation, the set-password
// token table and the tenant lookups. Same setup as
// devices_integration_test.go: skipped unless OFC_TEST_DATABASE_DSN is set,
// every test runs in a rolled-back transaction as the RLS-bound app role.
// The tenant (default: the development tenant) must have its CUSTOMER role
// and user type (created by the development startup).

type integrationEnv struct {
	store     repository.Store
	tenant    uuid.UUID
	devices   *DeviceService
	users     *UserService
	roles     *RoleService
	userTypes *UserTypeService
	countries *CountryService
	statuses  *UserStatusService
	twoFactor *TwoFactorStatusService
	tokens    *PasswordResetTokenService
}

func newIntegrationEnv(t *testing.T) *integrationEnv {
	t.Helper()
	devices, store, tenant := integrationDevices(t)
	return &integrationEnv{
		store:     store,
		tenant:    tenant,
		devices:   devices,
		users:     NewUserService(store),
		roles:     NewRoleService(store),
		userTypes: NewUserTypeService(store, NewUserTypeStatusService(store)),
		countries: NewCountryService(store),
		statuses:  NewUserStatusService(store),
		twoFactor: NewTwoFactorStatusService(store),
		tokens:    NewPasswordResetTokenService(store, NewPasswordResetTokenStatusService(store)),
	}
}

func uniquePhone() string { return fmt.Sprintf("+9230%08d", time.Now().UnixNano()%100000000) }

// newTestUser builds a valid ACTIVE end user of the tenant (not inserted).
func (e *integrationEnv) newTestUser(t *testing.T, ctx c.Context) *models.User {
	t.Helper()
	role, err := e.roles.GetActiveTenantRole(ctx, e.tenant, models.RoleCustomer)
	if err != nil || role == nil {
		t.Skipf("tenant %s has no %s role (start the service once in development): %v", e.tenant, models.RoleCustomer, err)
	}
	userType, err := e.userTypes.GetActiveTenantType(ctx, e.tenant, models.UserTypeCustomer)
	if err != nil || userType == nil {
		t.Skipf("tenant %s has no %s user type: %v", e.tenant, models.UserTypeCustomer, err)
	}
	statusID, err := e.statuses.IDByName(ctx, models.UserStatusActive)
	if err != nil {
		t.Fatal(err)
	}
	twoFactorID, err := e.twoFactor.IDByName(ctx, models.TwoFactorStatusDisabled)
	if err != nil {
		t.Fatal(err)
	}
	phone, n := uniquePhone(), uuid.NewString()[:8]
	username := "it_" + n
	return &models.User{
		ServiceProviderID: e.tenant, RoleID: role.ID, UserTypeID: &userType.ID,
		Email: "it-" + n + "@example.com", PhoneNumber: &phone, Username: &username,
		StatusID: statusID, TwoFactorStatusID: twoFactorID,
	}
}

func (e *integrationEnv) createTestUser(t *testing.T, ctx c.Context) *models.User {
	t.Helper()
	u := e.newTestUser(t, ctx)
	if err := e.users.CreateUser(ctx, u); err != nil {
		t.Fatalf("creating user: %v", err)
	}
	return u
}

func (e *integrationEnv) tx(t *testing.T, fn func(ctx c.Context)) {
	t.Helper()
	inRolledBackTx(t, e.store, e.tenant, fn)
}

// ---- tenant lookups -------------------------------------------------------

func TestIntegration_TenantLookups(t *testing.T) {
	e := newIntegrationEnv(t)
	e.tx(t, func(ctx c.Context) {
		if role, err := e.roles.GetActiveTenantRole(ctx, e.tenant, "NO_SUCH_ROLE"); err != nil || role != nil {
			t.Fatalf("unknown role: want nil, got %+v %v", role, err)
		}
		if ut, err := e.userTypes.GetActiveTenantType(ctx, e.tenant, "NO_SUCH_TYPE"); err != nil || ut != nil {
			t.Fatalf("unknown user type: want nil, got %+v %v", ut, err)
		}
		if role, err := e.roles.GetActiveTenantRole(ctx, uuid.New(), models.RoleCustomer); err != nil || role != nil {
			t.Fatalf("another tenant's role must not be found, got %+v %v", role, err)
		}
		pk, err := e.countries.GetActiveByAlpha2(ctx, "PK")
		if err != nil || pk == nil || pk.IsoAlpha2 != "PK" {
			t.Fatalf("want PK, got %+v %v", pk, err)
		}
		if xx, err := e.countries.GetActiveByAlpha2(ctx, "XX"); err != nil || xx != nil {
			t.Fatalf("unknown country: want nil, got %+v %v", xx, err)
		}
	})
}

// ---- users ----------------------------------------------------------------

func TestIntegration_CreateFindAndSetPassword(t *testing.T) {
	e := newIntegrationEnv(t)
	e.tx(t, func(ctx c.Context) {
		u := e.createTestUser(t, ctx)
		if u.ID == uuid.Nil {
			t.Fatal("the database must assign an id")
		}

		if taken, err := e.users.PhoneExists(ctx, e.tenant, *u.PhoneNumber); err != nil || !taken {
			t.Fatalf("PhoneExists: %v %v", taken, err)
		}
		found, err := e.users.FindByPhone(ctx, e.tenant, *u.PhoneNumber)
		if err != nil || found == nil || found.ID != u.ID {
			t.Fatalf("FindByPhone: %+v %v", found, err)
		}
		if none, err := e.users.FindByPhone(ctx, e.tenant, "+923000000001"); err != nil || none != nil {
			t.Fatalf("unknown phone: want nil, got %+v %v", none, err)
		}

		ok, err := e.users.SetPassword(ctx, u.ID, "$argon2id$hash", "argon2id")
		if err != nil || !ok {
			t.Fatalf("SetPassword: %v %v", ok, err)
		}
		after, _ := e.users.FindByPhone(ctx, e.tenant, *u.PhoneNumber)
		if after.PasswordHash != "$argon2id$hash" || after.PasswordUpdatedAt == nil {
			t.Fatalf("password not stored: %+v", after)
		}
		if ok, err := e.users.SetPassword(ctx, uuid.New(), "x", "argon2id"); err != nil || ok {
			t.Fatalf("unknown user: want false, got %v %v", ok, err)
		}
	})
}

func TestIntegration_CreateUserConflicts(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(first, second *models.User)
		want   models.ResponseCode
	}{
		{"phone", func(a, b *models.User) { b.PhoneNumber = a.PhoneNumber }, models.CodePhoneAlreadyRegistered},
		{"email, case-insensitive", func(a, b *models.User) { b.Email = strings.ToUpper(a.Email) }, models.CodeEmailAlreadyRegistered},
		{"username, case-insensitive", func(a, b *models.User) { u := strings.ToUpper(*a.Username); b.Username = &u }, models.CodeUsernameTaken},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newIntegrationEnv(t)
			e.tx(t, func(ctx c.Context) {
				first := e.createTestUser(t, ctx)
				second := e.newTestUser(t, ctx)
				tc.mutate(first, second)
				wantAppError(t, e.users.CreateUser(ctx, second), tc.want)
			})
		})
	}
}

func TestIntegration_CreateUserOtherFailureIsInternal(t *testing.T) {
	e := newIntegrationEnv(t)
	e.tx(t, func(ctx c.Context) {
		u := e.newTestUser(t, ctx)
		u.RoleID = uuid.New() // violates the same-tenant role foreign key
		err := e.users.CreateUser(ctx, u)
		if err == nil || isAppError(err) {
			t.Fatalf("want internal error, got %v", err)
		}
	})
}

// ---- devices --------------------------------------------------------------

func TestIntegration_ActivateForUser(t *testing.T) {
	e := newIntegrationEnv(t)
	e.tx(t, func(ctx c.Context) {
		d := registerTestDevice(t, ctx, e.devices, e.tenant)
		u := e.createTestUser(t, ctx)

		ok, err := e.devices.ActivateForUser(ctx, d.ID, u.ID)
		if err != nil || !ok {
			t.Fatalf("ActivateForUser: %v %v", ok, err)
		}
		var row struct {
			UserID *uuid.UUID
			Status string
		}
		if err := repository.DBFrom(ctx, e.store).Raw(
			`SELECT d.user_id, s.name AS status FROM devices d JOIN device_statuses s ON s.id = d.status_id WHERE d.id = ?`, d.ID,
		).Scan(&row).Error; err != nil {
			t.Fatal(err)
		}
		if row.UserID == nil || *row.UserID != u.ID || row.Status != models.DeviceStatusActive {
			t.Fatalf("device not linked and active: %+v", row)
		}

		if ok, err := e.devices.ActivateForUser(ctx, d.ID, u.ID); err != nil || ok {
			t.Fatalf("an already linked device must not activate again: %v %v", ok, err)
		}
		if p, err := e.devices.GetPending(ctx, e.tenant, d.ClientDeviceID); err != nil || p != nil {
			t.Fatalf("an activated device is no longer pending: %+v %v", p, err)
		}
	})
}

// ---- set-password tokens --------------------------------------------------

type tokenRow struct {
	TokenHash   string
	Status      string
	UsedAt      *time.Time
	RequestedIP *string
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

func (e *integrationEnv) tokenRows(t *testing.T, ctx c.Context, userID uuid.UUID) []tokenRow {
	t.Helper()
	var rows []tokenRow
	if err := repository.DBFrom(ctx, e.store).Raw(`
		SELECT t.token_hash, s.name AS status, t.used_at, host(t.requested_ip) AS requested_ip, t.created_at, t.expires_at
		FROM password_reset_tokens t JOIN password_reset_token_statuses s ON s.id = t.status_id
		WHERE t.user_id = ? ORDER BY t.created_at, t.id`, userID).Scan(&rows).Error; err != nil {
		t.Fatal(err)
	}
	return rows
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestIntegration_PasswordTokenIssueStoresOnlyHash(t *testing.T) {
	e := newIntegrationEnv(t)
	e.tx(t, func(ctx c.Context) {
		u := e.createTestUser(t, ctx)
		issued, err := e.tokens.Issue(ctx, e.tenant, u.ID, "10.1.2.3", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if len(issued.Token) != 43 || time.Until(issued.ExpiresAt) < 59*time.Minute {
			t.Fatalf("unexpected token %+v", issued)
		}
		rows := e.tokenRows(t, ctx, u.ID)
		if len(rows) != 1 {
			t.Fatalf("want 1 row, got %d", len(rows))
		}
		r := rows[0]
		if r.TokenHash != sha256Hex(issued.Token) || strings.Contains(r.TokenHash, issued.Token) {
			t.Fatal("only sha256(token) may be stored")
		}
		if r.Status != models.PasswordTokenStatusPending || r.UsedAt != nil || r.RequestedIP == nil || *r.RequestedIP != "10.1.2.3" {
			t.Fatalf("unexpected row %+v", r)
		}
	})
}

func TestIntegration_PasswordTokenNewLinkSupersedesOld(t *testing.T) {
	e := newIntegrationEnv(t)
	e.tx(t, func(ctx c.Context) {
		u := e.createTestUser(t, ctx)
		old, err := e.tokens.Issue(ctx, e.tenant, u.ID, "", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		fresh, err := e.tokens.Issue(ctx, e.tenant, u.ID, "", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		rows := e.tokenRows(t, ctx, u.ID)
		if rows[0].Status != models.PasswordTokenStatusExpired || rows[1].Status != models.PasswordTokenStatusPending {
			t.Fatalf("the older link must be expired: %+v", rows)
		}
		if id, err := e.tokens.Consume(ctx, old.Token); err != nil || id != nil {
			t.Fatalf("a superseded link must not work: %v %v", id, err)
		}
		if id, err := e.tokens.Consume(ctx, fresh.Token); err != nil || id == nil || *id != u.ID {
			t.Fatalf("the newest link must work: %v %v", id, err)
		}
	})
}

func TestIntegration_PasswordTokenConsumeIsSingleUse(t *testing.T) {
	e := newIntegrationEnv(t)
	e.tx(t, func(ctx c.Context) {
		u := e.createTestUser(t, ctx)
		issued, _ := e.tokens.Issue(ctx, e.tenant, u.ID, "", time.Hour)

		id, err := e.tokens.Consume(ctx, issued.Token)
		if err != nil || id == nil || *id != u.ID {
			t.Fatalf("first use: %v %v", id, err)
		}
		r := e.tokenRows(t, ctx, u.ID)[0]
		if r.Status != models.PasswordTokenStatusUsed || r.UsedAt == nil {
			t.Fatalf("want USED with used_at, got %+v", r)
		}
		if id, err := e.tokens.Consume(ctx, issued.Token); err != nil || id != nil {
			t.Fatalf("second use must fail: %v %v", id, err)
		}
		if id, err := e.tokens.Consume(ctx, "never-issued"); err != nil || id != nil {
			t.Fatalf("unknown token: %v %v", id, err)
		}
	})
}

func TestIntegration_PasswordTokenExpired(t *testing.T) {
	e := newIntegrationEnv(t)
	e.tx(t, func(ctx c.Context) {
		u := e.createTestUser(t, ctx)
		issued, _ := e.tokens.Issue(ctx, e.tenant, u.ID, "", time.Hour)
		if err := repository.DBFrom(ctx, e.store).Exec(
			`UPDATE password_reset_tokens SET created_at = now() - interval '2 hours', expires_at = now() - interval '1 hour' WHERE user_id = ?`, u.ID,
		).Error; err != nil {
			t.Fatal(err)
		}
		if id, err := e.tokens.Consume(ctx, issued.Token); err != nil || id != nil {
			t.Fatalf("an expired link must not work: %v %v", id, err)
		}
	})
}

func TestIntegration_PasswordTokenConsumeExpiresOtherPending(t *testing.T) {
	e := newIntegrationEnv(t)
	e.tx(t, func(ctx c.Context) {
		u := e.createTestUser(t, ctx)
		issued, _ := e.tokens.Issue(ctx, e.tenant, u.ID, "", time.Hour)
		pendingID, err := e.tokens.statuses.IDByName(ctx, models.PasswordTokenStatusPending)
		if err != nil {
			t.Fatal(err)
		}
		// A second pending link, e.g. one an admin issued at the same time.
		now := time.Now().UTC()
		if err := e.tokens.Create(ctx, &models.PasswordResetToken{
			ServiceProviderID: e.tenant, UserID: u.ID, TokenHash: sha256Hex("other"), StatusID: pendingID,
			CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		}); err != nil {
			t.Fatal(err)
		}

		if id, err := e.tokens.Consume(ctx, issued.Token); err != nil || id == nil {
			t.Fatalf("consume: %v %v", id, err)
		}
		for _, r := range e.tokenRows(t, ctx, u.ID) {
			if r.Status == models.PasswordTokenStatusPending {
				t.Fatalf("no link may stay pending after a password is set: %+v", r)
			}
		}
		if id, _ := e.tokens.Consume(ctx, "other"); id != nil {
			t.Fatal("the other link must be expired")
		}
	})
}

// Another tenant can't use the link: RLS hides the row.
func TestIntegration_PasswordTokenOtherTenant(t *testing.T) {
	e := newIntegrationEnv(t)
	e.tx(t, func(ctx c.Context) {
		u := e.createTestUser(t, ctx)
		issued, _ := e.tokens.Issue(ctx, e.tenant, u.ID, "", time.Hour)
		if err := repository.DBFrom(ctx, e.store).Exec(
			`SELECT set_config('app.current_service_provider_id', ?, true)`, uuid.NewString(),
		).Error; err != nil {
			t.Fatal(err)
		}
		if id, err := e.tokens.Consume(ctx, issued.Token); err != nil || id != nil {
			t.Fatalf("another tenant must not use the link: %v %v", id, err)
		}
	})
}

// ---- development tenant defaults -----------------------------------------

func TestIntegration_EnsureDevTenantDefaultsIsIdempotent(t *testing.T) {
	e := newIntegrationEnv(t)
	// The rows exist already: nothing is created, nothing panics.
	ensureDevTenantDefaults(e.store, e.roles, e.userTypes, e.tenant)
	e.tx(t, func(ctx c.Context) {
		if role, _ := e.roles.GetActiveTenantRole(ctx, e.tenant, models.RoleCustomer); role == nil {
			t.Fatal("CUSTOMER role must exist")
		}
		if ut, _ := e.userTypes.GetActiveTenantType(ctx, e.tenant, models.UserTypeCustomer); ut == nil {
			t.Fatal("CUSTOMER user type must exist")
		}
	})
}

// ---- database failures ----------------------------------------------------

// A lost database surfaces as wrapped internal errors, never as "not found".
func TestIntegration_DatabaseErrors(t *testing.T) {
	ctx := c.NewContext(context.Background()).WithSession("integration")
	id := uuid.New()
	cases := map[string]func(e *integrationEnv) error{
		"FindByPhone": func(e *integrationEnv) error {
			_, err := e.users.FindByPhone(ctx, e.tenant, "+923001234567")
			return err
		},
		"CreateUser": func(e *integrationEnv) error {
			return e.users.CreateUser(ctx, &models.User{ServiceProviderID: e.tenant})
		},
		"SetPassword":     func(e *integrationEnv) error { _, err := e.users.SetPassword(ctx, id, "x", "argon2id"); return err },
		"ActivateForUser": func(e *integrationEnv) error { _, err := e.devices.ActivateForUser(ctx, id, id); return err },
		"GetActiveTenantType": func(e *integrationEnv) error {
			_, err := e.userTypes.GetActiveTenantType(ctx, e.tenant, "X")
			return err
		},
		"Issue":   func(e *integrationEnv) error { _, err := e.tokens.Issue(ctx, e.tenant, id, "", time.Hour); return err },
		"Consume": func(e *integrationEnv) error { _, err := e.tokens.Consume(ctx, "t"); return err },
	}
	for name, call := range cases {
		t.Run(name, func(t *testing.T) {
			e := newIntegrationEnv(t)
			closeDB(t, e.store)
			if err := call(e); err == nil || isAppError(err) {
				t.Fatalf("want internal error, got %v", err)
			}
		})
	}
}

// With statuses cached, the failure is in the statement itself.
func TestIntegration_DatabaseErrorsAfterStatusLookup(t *testing.T) {
	ctx := c.NewContext(context.Background()).WithSession("integration")
	id := uuid.New()
	cases := map[string]func(e *integrationEnv) error{
		"ActivateForUser": func(e *integrationEnv) error { _, err := e.devices.ActivateForUser(ctx, id, id); return err },
		"Issue":           func(e *integrationEnv) error { _, err := e.tokens.Issue(ctx, e.tenant, id, "", time.Hour); return err },
		"Consume":         func(e *integrationEnv) error { _, err := e.tokens.Consume(ctx, "t"); return err },
		"GetActiveTenantType": func(e *integrationEnv) error {
			_, err := e.userTypes.GetActiveTenantType(ctx, e.tenant, "X")
			return err
		},
	}
	for name, call := range cases {
		t.Run(name, func(t *testing.T) {
			e := newIntegrationEnv(t)
			for _, n := range []string{models.DeviceStatusPendingVerification, models.DeviceStatusActive} {
				if _, err := e.devices.statuses.IDByName(ctx, n); err != nil {
					t.Fatal(err)
				}
			}
			for _, n := range []string{models.PasswordTokenStatusPending, models.PasswordTokenStatusUsed, models.PasswordTokenStatusExpired} {
				if _, err := e.tokens.statuses.IDByName(ctx, n); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := e.userTypes.statuses.IDByName(ctx, models.UserTypeStatusActive); err != nil {
				t.Fatal(err)
			}
			closeDB(t, e.store)
			if err := call(e); err == nil || isAppError(err) {
				t.Fatalf("want internal error, got %v", err)
			}
		})
	}
}
