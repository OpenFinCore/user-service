package service

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	gormpg "gorm.io/driver/postgres"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"

	c "ofc-user-service/context"
	"ofc-user-service/models"
	"ofc-user-service/repository"
	"ofc-user-service/repository/postgres"
)

// Integration tests for DeviceService.GetPending: real SQL, the partial
// unique index and row-level security. They need a migrated database and
// connect as the RLS-bound app role, so they are skipped unless
// OFC_TEST_DATABASE_DSN is set, e.g.
//
//	OFC_TEST_DATABASE_DSN="host=127.0.0.1 port=5432 user=ofc_app password=dev_ofc_app_123 dbname=ofc_user_service sslmode=disable"
//
// OFC_TEST_TENANT_ID selects an existing tenant (default: the development
// tenant). Every test runs in a transaction that is rolled back, so nothing
// is left behind.

var errRollback = errors.New("rollback test transaction")

func integrationDevices(t *testing.T) (*DeviceService, repository.Store, uuid.UUID) {
	t.Helper()
	dsn := os.Getenv("OFC_TEST_DATABASE_DSN")
	if dsn == "" {
		t.Skip("set OFC_TEST_DATABASE_DSN to run database integration tests")
	}
	db, err := gorm.Open(gormpg.Open(dsn), &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
	if err != nil {
		t.Fatalf("connecting: %v", err)
	}
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	tenant := uuid.MustParse("d0d0d0d0-0000-4000-8000-000000000001")
	if v := os.Getenv("OFC_TEST_TENANT_ID"); v != "" {
		tenant = uuid.MustParse(v)
	}
	store := postgres.NewStore(db)
	return NewDeviceService(store, NewDeviceStatusService(store)), store, tenant
}

// inRolledBackTx runs fn in a transaction scoped to tenant and rolls it back.
func inRolledBackTx(t *testing.T, store repository.Store, tenant uuid.UUID, fn func(ctx c.Context)) {
	t.Helper()
	ctx := c.NewContext(context.Background()).WithServiceProviderID(tenant).WithSession("integration")
	err := repository.RunInTx(ctx, store, func(ctx c.Context) error {
		fn(ctx)
		return errRollback
	})
	if !errors.Is(err, errRollback) {
		t.Fatalf("transaction: %v", err)
	}
}

func registerTestDevice(t *testing.T, ctx c.Context, s *DeviceService, tenant uuid.UUID) *models.Device {
	t.Helper()
	d, err := s.RegisterPending(ctx, tenant, models.Device{ClientDeviceID: "it-" + uuid.NewString(), DeviceType: "MOBILE_ANDROID"})
	if err != nil {
		t.Fatalf("registering device: %v", err)
	}
	return d
}

func TestGetPending_FindsPendingDevice(t *testing.T) {
	s, store, tenant := integrationDevices(t)
	inRolledBackTx(t, store, tenant, func(ctx c.Context) {
		want := registerTestDevice(t, ctx, s, tenant)

		got, err := s.GetPending(ctx, tenant, want.ClientDeviceID)
		if err != nil {
			t.Fatal(err)
		}
		if got == nil || got.ID != want.ID || got.UserID != nil || got.ServiceProviderID != tenant {
			t.Fatalf("want pending device %s, got %+v", want.ID, got)
		}
	})
}

func TestGetPending_UnknownClientDeviceID(t *testing.T) {
	s, store, tenant := integrationDevices(t)
	inRolledBackTx(t, store, tenant, func(ctx c.Context) {
		got, err := s.GetPending(ctx, tenant, "it-does-not-exist-"+uuid.NewString())
		if err != nil || got != nil {
			t.Fatalf("want nil, nil; got %+v, %v", got, err)
		}
	})
}

func TestGetPending_BlockedOrRevokedDeviceIsNotFound(t *testing.T) {
	for _, status := range []string{"BLOCKED", "REVOKED"} {
		t.Run(status, func(t *testing.T) {
			s, store, tenant := integrationDevices(t)
			inRolledBackTx(t, store, tenant, func(ctx c.Context) {
				d := registerTestDevice(t, ctx, s, tenant)
				if err := repository.DBFrom(ctx, store).Exec(
					`UPDATE devices SET status_id = (SELECT id FROM device_statuses WHERE name = ?) WHERE id = ?`, status, d.ID,
				).Error; err != nil {
					t.Fatal(err)
				}

				got, err := s.GetPending(ctx, tenant, d.ClientDeviceID)
				if err != nil || got != nil {
					t.Fatalf("a %s device must not be found, got %+v, %v", status, got, err)
				}
			})
		})
	}
}

// Another tenant can't see the device: both the explicit filter and RLS
// (the transaction is scoped to the other tenant) hide it.
func TestGetPending_OtherTenantCannotSeeDevice(t *testing.T) {
	s, store, tenant := integrationDevices(t)
	inRolledBackTx(t, store, tenant, func(ctx c.Context) {
		d := registerTestDevice(t, ctx, s, tenant)
		other := uuid.New()

		// Same transaction, so the row exists; switch the RLS tenant.
		if err := repository.DBFrom(ctx, store).Exec(
			`SELECT set_config('app.current_service_provider_id', ?, true)`, other.String(),
		).Error; err != nil {
			t.Fatal(err)
		}
		got, err := s.GetPending(ctx, other, d.ClientDeviceID)
		if err != nil || got != nil {
			t.Fatalf("another tenant must not see the device, got %+v, %v", got, err)
		}
	})
}

// Database failures surface as wrapped internal errors, never as "not
// found". Covers both the status lookup and the device query.
func TestGetPending_DatabaseErrors(t *testing.T) {
	ctx := c.NewContext(context.Background()).WithSession("integration")

	t.Run("status lookup fails", func(t *testing.T) {
		s, store, tenant := integrationDevices(t)
		closeDB(t, store)
		_, err := s.GetPending(ctx, tenant, "any")
		if err == nil || !strings.Contains(err.Error(), "device: resolving status") {
			t.Fatalf("want a wrapped status error, got %v", err)
		}
	})

	t.Run("device query fails", func(t *testing.T) {
		s, store, tenant := integrationDevices(t)
		// Warm the status cache, then lose the database.
		if _, err := s.statuses.IDByName(ctx, models.DeviceStatusPendingVerification); err != nil {
			t.Fatal(err)
		}
		closeDB(t, store)
		_, err := s.GetPending(ctx, tenant, "any")
		if err == nil || !strings.Contains(err.Error(), "device: loading pending device") {
			t.Fatalf("want a wrapped query error, got %v", err)
		}
	})
}

func closeDB(t *testing.T, store repository.Store) {
	t.Helper()
	sqlDB, err := store.DB().DB()
	if err != nil {
		t.Fatal(err)
	}
	_ = sqlDB.Close()
}
