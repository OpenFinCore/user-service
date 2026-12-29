package service

import (
	"fmt"
	"time"

	"github.com/google/uuid"

	c "ofc-user-service/context"
	"ofc-user-service/models"
	"ofc-user-service/repository"
)

type DeviceService struct {
	*CRUDService[models.Device]
	statuses *DeviceStatusService
}

func NewDeviceService(store repository.Store, statuses *DeviceStatusService) *DeviceService {
	return &DeviceService{CRUDService: NewCRUDService[models.Device](store), statuses: statuses}
}

// GetPending returns the tenant's PENDING_VERIFICATION device (no user yet)
// with this client device id, or nil if there is none. A blocked or revoked
// device is also nil: callers answer it like an unknown device, so the
// response doesn't reveal which devices exist or their status. Must run
// inside RunInTx: devices is tenant-scoped by row-level security. Served by
// the partial unique index uq_devices_pending_device.
func (s *DeviceService) GetPending(ctx c.Context, spID uuid.UUID, clientDeviceID string) (*models.Device, error) {
	pendingID, err := s.statuses.IDByName(ctx, models.DeviceStatusPendingVerification)
	if err != nil {
		return nil, fmt.Errorf("device: resolving status: %w", err)
	}
	device, err := s.Get(ctx, repository.QueryOptions{Filters: []repository.Filter{
		repository.Eq("service_provider_id", spID),
		repository.Eq("client_device_id", clientDeviceID),
		repository.IsNull("user_id"),
		repository.Eq("status_id", pendingID),
	}})
	if err != nil {
		return nil, fmt.Errorf("device: loading pending device: %w", err)
	}
	return device, nil
}

func (s *DeviceService) ActivateForUser(ctx c.Context, deviceID, userID uuid.UUID) (bool, error) {
	pendingID, err := s.statuses.IDByName(ctx, models.DeviceStatusPendingVerification)
	if err != nil {
		return false, fmt.Errorf("device: resolving status: %w", err)
	}
	activeID, err := s.statuses.IDByName(ctx, models.DeviceStatusActive)
	if err != nil {
		return false, fmt.Errorf("device: resolving status: %w", err)
	}
	n, err := s.Update(ctx, repository.QueryOptions{Filters: []repository.Filter{
		repository.Eq("id", deviceID),
		repository.IsNull("user_id"),
		repository.Eq("status_id", pendingID),
	}}, map[string]interface{}{
		"user_id":      userID,
		"status_id":    activeID,
		"last_seen_at": time.Now().UTC(),
	})
	if err != nil {
		return false, fmt.Errorf("device: activating: %w", err)
	}
	return n == 1, nil
}

// upsertPendingDeviceSQL inserts a pending device or refreshes the existing
// pending row for the same tenant + device uuid, in one atomic statement.
// The conflict target is the partial unique index uq_devices_pending_device
// (service_provider_id, client_device_id) WHERE user_id IS NULL, so concurrent
// requests from one device can never create duplicate rows. A pending row
// in any other status (BLOCKED, REVOKED) is left alone and no id is
// returned: such a device must not be revived by asking for a new code.
const upsertPendingDeviceSQL = `
INSERT INTO devices (
    service_provider_id, user_id, client_device_id, device_name, device_type,
    os_name, os_version, app_version, ip_address, user_agent,
    is_trusted, status_id, last_seen_at
) VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?::inet, ?, FALSE, ?, ?)
ON CONFLICT (service_provider_id, client_device_id) WHERE user_id IS NULL
DO UPDATE SET
    device_name  = EXCLUDED.device_name,
    device_type  = EXCLUDED.device_type,
    os_name      = EXCLUDED.os_name,
    os_version   = EXCLUDED.os_version,
    app_version  = EXCLUDED.app_version,
    ip_address   = EXCLUDED.ip_address,
    user_agent   = EXCLUDED.user_agent,
    last_seen_at = EXCLUDED.last_seen_at
WHERE devices.status_id = EXCLUDED.status_id
RETURNING id`

// RegisterPending registers the device a not-yet-existing user is signing
// up from: a devices row with no user and the PENDING_VERIFICATION status.
// A pending row for the same tenant + device uuid is reused (refreshed with
// the latest details) so repeated OTP requests don't pile up rows. Must run
// inside RunInTx: devices is tenant-scoped by row-level security.
//
// It returns CodeDeviceNotAllowed when the device's pending row exists but
// is no longer PENDING_VERIFICATION (blocked or revoked).
func (s *DeviceService) RegisterPending(ctx c.Context, spID uuid.UUID, info models.Device) (*models.Device, error) {
	if info.ClientDeviceID == "" {
		return nil, models.ErrClientDeviceIDRequired
	}
	if info.DeviceType == "" {
		return nil, models.ErrDeviceTypeRequired
	}
	pendingID, err := s.statuses.IDByName(ctx, models.DeviceStatusPendingVerification)
	if err != nil {
		return nil, fmt.Errorf("device: resolving status: %w", err)
	}

	now := time.Now().UTC()

	var ids []uuid.UUID
	err = repository.DBFrom(ctx, s.store).Raw(upsertPendingDeviceSQL,
		spID, info.ClientDeviceID, info.DeviceName, info.DeviceType,
		info.OSName, info.OSVersion, info.AppVersion, info.IPAddress, info.UserAgent,
		pendingID, now,
	).Scan(&ids).Error
	if err != nil {
		return nil, fmt.Errorf("device: registering pending device: %w", err)
	}
	if len(ids) == 0 {
		return nil, models.NewAppError(models.CodeDeviceNotAllowed)
	}

	info.ID = ids[0]
	info.ServiceProviderID = spID
	info.UserID = nil
	info.StatusID = pendingID
	info.LastSeenAt = &now
	return &info, nil
}

const upsertUserDeviceSQL = `
INSERT INTO devices (
    service_provider_id, user_id, client_device_id, device_name, device_type,
    os_name, os_version, app_version, ip_address, user_agent,
    is_trusted, status_id, last_seen_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?::inet, ?, FALSE, ?, ?)
ON CONFLICT (service_provider_id, user_id, client_device_id)
DO UPDATE SET
    device_name  = EXCLUDED.device_name,
    device_type  = EXCLUDED.device_type,
    os_name      = EXCLUDED.os_name,
    os_version   = EXCLUDED.os_version,
    app_version  = EXCLUDED.app_version,
    ip_address   = EXCLUDED.ip_address,
    user_agent   = EXCLUDED.user_agent,
    last_seen_at = EXCLUDED.last_seen_at,
    updated_at   = now()
RETURNING id, status_id`

func (s *DeviceService) UpsertForUser(ctx c.Context, spID, userID uuid.UUID, info models.Device) (*models.Device, error) {
	if info.ClientDeviceID == "" {
		return nil, models.ErrClientDeviceIDRequired
	}
	if info.DeviceType == "" {
		return nil, models.ErrDeviceTypeRequired
	}
	activeID, err := s.statuses.IDByName(ctx, models.DeviceStatusActive)
	if err != nil {
		return nil, fmt.Errorf("device: resolving status: %w", err)
	}
	now := time.Now().UTC()
	var rows []struct {
		ID       uuid.UUID
		StatusID int16
	}
	if err := repository.DBFrom(ctx, s.store).Raw(upsertUserDeviceSQL,
		spID, userID, info.ClientDeviceID, info.DeviceName, info.DeviceType,
		info.OSName, info.OSVersion, info.AppVersion, info.IPAddress, info.UserAgent,
		activeID, now,
	).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("device: upserting user device: %w", err)
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("device: upserting user device: no row returned")
	}
	if rows[0].StatusID != activeID {
		return nil, models.NewAppError(models.CodeDeviceNotAllowed)
	}
	info.ID = rows[0].ID
	info.ServiceProviderID = spID
	info.UserID = &userID
	info.StatusID = activeID
	info.LastSeenAt = &now
	return &info, nil
}
