package models

import (
	"net"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"ofc-user-service/utils"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// User (table: users).
//
// (service_provider_id, id) carries a composite unique index
// (uq_users_tenant_id) so tenant-scoped children (devices, sessions,
// refresh tokens, password reset tokens) can FK against it per-tenant.
type User struct {
	ID                uuid.UUID        `gorm:"column:id;type:uuid;primaryKey;default:gen_random_uuid();uniqueIndex:uq_users_tenant_id,priority:2" json:"id"`
	ServiceProviderID uuid.UUID        `gorm:"column:service_provider_id;type:uuid;not null;uniqueIndex:uq_users_tenant_id,priority:1" json:"service_provider_id"`
	ServiceProvider   *ServiceProvider `gorm:"foreignKey:ServiceProviderID;references:ID;constraint:OnDelete:CASCADE" json:"service_provider,omitempty"`

	UserTypeID *uuid.UUID `gorm:"column:user_type_id;type:uuid" json:"user_type_id,omitempty"`
	UserType   *UserType  `gorm:"foreignKey:UserTypeID;references:ID;constraint:OnDelete:SET NULL" json:"user_type,omitempty"`

	RoleID uuid.UUID `gorm:"column:role_id;type:uuid;not null" json:"role_id"`
	Role   *Role     `gorm:"foreignKey:RoleID;references:ID;constraint:OnDelete:RESTRICT" json:"role,omitempty"`

	Username    *string `gorm:"column:username;size:50;check:chk_username_not_blank,username IS NULL OR btrim(username) <> ''" json:"username,omitempty"`
	Email       string  `gorm:"column:email;type:citext;not null" json:"email"`
	PhoneNumber *string `gorm:"column:phone_number;size:32" json:"phone_number,omitempty"`
	FirstName   *string `gorm:"column:first_name;size:100" json:"first_name,omitempty"`
	LastName    *string `gorm:"column:last_name;size:100" json:"last_name,omitempty"`
	ProfileURL  *string `gorm:"column:profile_url;size:500" json:"profile_url,omitempty"`

	CountryID *uuid.UUID `gorm:"column:country_id;type:uuid" json:"country_id,omitempty"`
	Country   *Country   `gorm:"foreignKey:CountryID;references:ID;constraint:OnDelete:RESTRICT" json:"country,omitempty"`

	PasswordHash      string     `gorm:"column:password_hash;not null" json:"-"`
	PasswordAlgo      string     `gorm:"column:password_algo;size:32;not null;default:argon2id;check:chk_password_algo,password_algo IN ('argon2id','bcrypt')" json:"password_algo"`
	PasswordUpdatedAt *time.Time `gorm:"column:password_updated_at" json:"password_updated_at,omitempty"`
	PasswordExpiresAt *time.Time `gorm:"column:password_expires_at" json:"password_expires_at,omitempty"`

	EmailVerifiedAt *time.Time `gorm:"column:email_verified_at" json:"email_verified_at,omitempty"`
	PhoneVerifiedAt *time.Time `gorm:"column:phone_verified_at" json:"phone_verified_at,omitempty"`

	TwoFactorStatusID        int16            `gorm:"column:two_factor_status_id;not null" json:"two_factor_status_id"`
	TwoFactorStatus          *TwoFactorStatus `gorm:"foreignKey:TwoFactorStatusID;references:ID;constraint:OnDelete:RESTRICT" json:"two_factor_status,omitempty"`
	TwoFactorSecretEncrypted *string          `gorm:"column:two_factor_secret_encrypted" json:"-"`

	StatusID int16       `gorm:"column:status_id;not null" json:"status_id"`
	Status   *UserStatus `gorm:"foreignKey:StatusID;references:ID;constraint:OnDelete:RESTRICT" json:"status,omitempty"`

	FailedLoginAttempts int16      `gorm:"column:failed_login_attempts;not null;default:0;check:chk_failed_login_attempts,failed_login_attempts >= 0" json:"failed_login_attempts"`
	LockedUntil         *time.Time `gorm:"column:locked_until" json:"locked_until,omitempty"`
	LastLoginAt         *time.Time `gorm:"column:last_login_at" json:"last_login_at,omitempty"`
	LastLoginIP         *net.IP    `gorm:"column:last_login_ip;type:inet" json:"last_login_ip,omitempty"`

	CreatedBy *uuid.UUID `gorm:"column:created_by;type:uuid" json:"created_by,omitempty"`

	CreatedAt time.Time      `gorm:"column:created_at;not null;default:now()" json:"created_at"`
	UpdatedAt time.Time      `gorm:"column:updated_at;not null;default:now()" json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"column:deleted_at;index" json:"deleted_at,omitempty"`

	Devices             []Device             `gorm:"foreignKey:UserID;references:ID" json:"devices,omitempty"`
	Sessions            []UserSession        `gorm:"foreignKey:UserID;references:ID" json:"sessions,omitempty"`
	PasswordResetTokens []PasswordResetToken `gorm:"foreignKey:UserID;references:ID" json:"password_reset_tokens,omitempty"`
}

func (User) TableName() string { return "users" }

type InputUserRequest struct {
	Token       string  `json:"token"`
	PhoneNumber string  `json:"phone_number"`
	Email       string  `json:"email"`
	Username    *string `json:"username,omitempty"`
	FirstName   *string `json:"first_name,omitempty"`
	LastName    *string `json:"last_name,omitempty"`
	ProfileURL  *string `json:"profile_url,omitempty"`
}

var (
	validUsername = regexp.MustCompile(`^[A-Za-z0-9._-]{3,50}$`)
)

func (r *InputUserRequest) Normalize() {
	r.Token = strings.TrimSpace(r.Token)
	r.PhoneNumber = utils.NormalizePhone(r.PhoneNumber)
	r.Email = strings.TrimSpace(r.Email)
	r.Username = trimOptional(r.Username)
	r.FirstName = trimOptional(r.FirstName)
	r.LastName = trimOptional(r.LastName)
	r.ProfileURL = trimOptional(r.ProfileURL)
	if r.Username == nil && r.FirstName != nil && r.LastName != nil {
		username := GenerateUsername(*r.FirstName, *r.LastName)
		r.Username = &username
	}
}

func GenerateUsername(firstName, lastName string) string {
	username := strings.ToLower(strings.TrimSpace(firstName)) + "_" + strings.ToLower(strings.TrimSpace(lastName)+"_"+uuid.New().String())
	return username
}

func (r *InputUserRequest) Validate() error {
	switch {
	case r.Token == "":
		return NewAppError(CodeRegistrationTokenRequired)
	case r.PhoneNumber == "":
		return NewAppError(CodePhoneNumberRequired)
	case !utils.IsValidPhoneNumberFormat(r.PhoneNumber):
		return NewAppError(CodePhoneNumberInvalid)
	case !validEmail(r.Email):
		return NewAppError(CodeInvalidEmail)
	case r.Username != nil && !validUsername.MatchString(*r.Username):
		return NewAppError(CodeInvalidUsername)
	case r.FirstName != nil && utf8.RuneCountInString(*r.FirstName) > 100:
		return NewAppError(CodeInvalidFirstName)
	case r.LastName != nil && utf8.RuneCountInString(*r.LastName) > 100:
		return NewAppError(CodeInvalidLastName)
	case r.ProfileURL != nil && !validProfileURL(*r.ProfileURL):
		return NewAppError(CodeInvalidProfileURL)
	case r.Username == nil || len(*r.Username) == 0:
		return NewAppError(CodeUsernameRequired)
	case r.FirstName == nil || len(*r.FirstName) == 0:
		return NewAppError(CodeInvalidFirstName)
	case r.LastName == nil || len(*r.LastName) == 0:
		return NewAppError(CodeInvalidLastName)
	}
	return nil
}

func (r *InputUserRequest) NewUser() *User {
	phone := r.PhoneNumber
	return &User{
		Username:    r.Username,
		Email:       r.Email,
		PhoneNumber: &phone,
		FirstName:   r.FirstName,
		LastName:    r.LastName,
		ProfileURL:  r.ProfileURL,
	}
}

type RegisterUserResponse struct {
	UserID uuid.UUID `json:"user_id"`
}

func trimOptional(s *string) *string {
	if s == nil {
		return nil
	}
	t := strings.TrimSpace(*s)
	if t == "" {
		return nil
	}
	return &t
}

func validEmail(email string) bool {
	if email == "" || len(email) > 254 {
		return false
	}
	addr, err := mail.ParseAddress(email)
	return err == nil && addr.Address == email
}

func validProfileURL(raw string) bool {
	if len(raw) > 500 {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}
