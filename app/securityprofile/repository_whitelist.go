package securityprofile

import (
	"ai-dekawaf/constant"
	"ai-dekawaf/model"
	"ai-dekawaf/request"
	"context"
	"database/sql/driver"
	"errors"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// WhitelistRepository stores the Whitelist IP data of security profiles.
type WhitelistRepository interface {
	// ListLearningProfiles returns the active profiles in their learning period.
	ListLearningProfiles() ([]model.SecurityProfile, error)
	// UpdateWhitelistFields writes whitelist columns of a profile; Save leaves
	// them out.
	UpdateWhitelistFields(id string, fields map[string]interface{}) error
	// ClaimProfile sets an active profile to pending, so no other operation
	// runs on it. It reports false when the profile was not active.
	ClaimProfile(id string) (bool, error)
	SetStatus(id string, status model.SecurityProfileStatus) error

	// LearnWhitelistIPs adds the IPs that are not on the whitelist yet, and
	// were never removed from it, and returns how many were added.
	LearnWhitelistIPs(profileID string, ips []string) (int64, error)
	CountWhitelistIPs(profileID string) (int64, error)
	ListWhitelistAddresses(profileID string) ([]string, error)
	PageWhitelistIPs(profileID string, req request.PageWhitelistIP) ([]model.WhitelistIP, int64, error)
	GetWhitelistIP(profileID, id string) (model.WhitelistIP, error)
	// AddWhitelistIP adds an IP, or restores it when it was removed. It
	// returns constant.ErrWhitelistIPExists when the IP is whitelisted.
	AddWhitelistIP(ip model.WhitelistIP) (added model.WhitelistIP, restored bool, err error)
	// UndoAddWhitelistIP reverts AddWhitelistIP when F5 could not be updated.
	UndoAddWhitelistIP(ip model.WhitelistIP, restored bool) error
	DeleteWhitelistIP(id string) error
	RestoreWhitelistIP(id string) error

	// RunExclusive runs fn only when no other instance of the service holds
	// the lock with this key, and reports whether fn ran.
	RunExclusive(ctx context.Context, key int64, fn func()) (bool, error)
}

func (r *repository) ListLearningProfiles() ([]model.SecurityProfile, error) {
	var profiles []model.SecurityProfile
	err := r.db.
		Where("whitelist_state = ? AND status = ?", model.WhitelistStateLearning, model.SecurityProfileStatusActive).
		Order("created_at").
		Find(&profiles).Error
	return profiles, err
}

func (r *repository) UpdateWhitelistFields(id string, fields map[string]interface{}) error {
	return r.db.Model(&model.SecurityProfile{}).Where("id = ?", id).Updates(fields).Error
}

func (r *repository) ClaimProfile(id string) (bool, error) {
	res := r.db.Model(&model.SecurityProfile{}).
		Where("id = ? AND status = ?", id, model.SecurityProfileStatusActive).
		Updates(map[string]interface{}{"status": model.SecurityProfileStatusPending, "updated_at": time.Now()})
	return res.RowsAffected == 1, res.Error
}

func (r *repository) SetStatus(id string, status model.SecurityProfileStatus) error {
	return r.db.Model(&model.SecurityProfile{}).Where("id = ?", id).
		Updates(map[string]interface{}{"status": status, "updated_at": time.Now()}).Error
}

func (r *repository) LearnWhitelistIPs(profileID string, ips []string) (int64, error) {
	if len(ips) == 0 {
		return 0, nil
	}
	rows := make([]model.WhitelistIP, 0, len(ips))
	for _, ip := range ips {
		rows = append(rows, model.WhitelistIP{
			SecurityProfileID: profileID,
			IPAddress:         ip,
			Source:            model.WhitelistIPSourceLearning,
		})
	}
	res := r.db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "security_profile_id"}, {Name: "ip_address"}},
		DoNothing: true,
	}).Create(&rows)
	return res.RowsAffected, res.Error
}

func (r *repository) CountWhitelistIPs(profileID string) (int64, error) {
	var count int64
	err := r.db.Model(&model.WhitelistIP{}).Where("security_profile_id = ?", profileID).Count(&count).Error
	return count, err
}

func (r *repository) ListWhitelistAddresses(profileID string) ([]string, error) {
	var addresses []string
	err := r.db.Model(&model.WhitelistIP{}).
		Where("security_profile_id = ?", profileID).
		Order("ip_address").
		Pluck("ip_address", &addresses).Error
	return addresses, err
}

func (r *repository) PageWhitelistIPs(profileID string, req request.PageWhitelistIP) ([]model.WhitelistIP, int64, error) {
	query := r.db.Model(&model.WhitelistIP{}).Where("security_profile_id = ?", profileID)
	if req.Search != "" {
		query = query.Where("ip_address ILIKE ?", "%"+req.Search+"%")
	}
	var count int64
	err := query.Count(&count).Error
	if err != nil {
		return nil, 0, err
	}
	var ips []model.WhitelistIP
	err = query.Order("created_at DESC").Order("ip_address").
		Offset((req.GetPage() - 1) * req.GetLimit()).
		Limit(req.GetLimit()).
		Find(&ips).Error
	return ips, count, err
}

func (r *repository) GetWhitelistIP(profileID, id string) (model.WhitelistIP, error) {
	var ip model.WhitelistIP
	err := r.db.First(&ip, "id = ? AND security_profile_id = ?", id, profileID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ip, constant.ErrWhitelistIPNotFound
	}
	return ip, err
}

func (r *repository) AddWhitelistIP(ip model.WhitelistIP) (model.WhitelistIP, bool, error) {
	var existing model.WhitelistIP
	err := r.db.Unscoped().
		First(&existing, "security_profile_id = ? AND ip_address = ?", ip.SecurityProfileID, ip.IPAddress).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		res := r.db.Clauses(clause.OnConflict{DoNothing: true}).Create(&ip)
		if res.Error != nil {
			return ip, false, res.Error
		}
		if res.RowsAffected == 0 {
			return ip, false, constant.ErrWhitelistIPExists
		}
		return ip, false, nil
	}
	if err != nil {
		return ip, false, err
	}
	if !existing.DeletedAt.Valid {
		return existing, false, constant.ErrWhitelistIPExists
	}

	now := time.Now()
	existing.Source = ip.Source
	existing.SupportID = ip.SupportID
	existing.AddedBy = ip.AddedBy
	existing.CreatedAt = now
	existing.UpdatedAt = now
	existing.DeletedAt = gorm.DeletedAt{}
	res := r.db.Unscoped().Model(&model.WhitelistIP{}).
		Where("id = ? AND deleted_at IS NOT NULL", existing.ID).
		Updates(map[string]interface{}{
			"source": existing.Source, "support_id": existing.SupportID, "added_by": existing.AddedBy,
			"created_at": now, "updated_at": now, "deleted_at": nil,
		})
	if res.Error != nil {
		return existing, false, res.Error
	}
	if res.RowsAffected == 0 {
		return existing, false, constant.ErrWhitelistIPExists
	}
	return existing, true, nil
}

func (r *repository) UndoAddWhitelistIP(ip model.WhitelistIP, restored bool) error {
	if restored {
		return r.DeleteWhitelistIP(ip.ID)
	}
	return r.db.Unscoped().Delete(&model.WhitelistIP{}, "id = ?", ip.ID).Error
}

func (r *repository) DeleteWhitelistIP(id string) error {
	return r.db.Delete(&model.WhitelistIP{}, "id = ?", id).Error
}

func (r *repository) RestoreWhitelistIP(id string) error {
	return r.db.Unscoped().Model(&model.WhitelistIP{}).Where("id = ?", id).Update("deleted_at", nil).Error
}

// RunExclusive uses a Postgres session advisory lock. Lock and unlock must run
// on the same connection, so one connection is taken from the pool for fn.
func (r *repository) RunExclusive(ctx context.Context, key int64, fn func()) (bool, error) {
	sqlDB, err := r.db.DB()
	if err != nil {
		return false, err
	}
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Close()

	var locked bool
	err = conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", key).Scan(&locked)
	if err != nil {
		return false, err
	}
	if !locked {
		return false, nil
	}
	defer func() {
		_, unlockErr := conn.ExecContext(context.Background(), "SELECT pg_advisory_unlock($1)", key)
		if unlockErr != nil {
			// The pool would keep the connection, and the lock with it, open.
			// Returning ErrBadConn makes database/sql close the connection,
			// which releases the lock.
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
	}()
	fn()
	return true, nil
}
