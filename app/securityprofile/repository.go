package securityprofile

import (
	"ai-dekawaf/app/base"
	"ai-dekawaf/constant"
	"ai-dekawaf/model"
	"ai-dekawaf/request"
	"fmt"
	"strings"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// sortableColumns lists the columns a security profile page may be sorted by.
var sortableColumns = map[string]bool{
	"name":             true,
	"description":      true,
	"domain":           true,
	"node_name":        true,
	"node_address":     true,
	"pool_name":        true,
	"destination":      true,
	"enforcement_mode": true,
	"bot_protection":   true,
	"status":           true,
	"created_at":       true,
	"updated_at":       true,
}

// pageOrder returns the ORDER BY clause for a page request. An empty sortField
// sorts by created_at; any other value must be listed in sortableColumns.
// Only "asc" (any case) sorts ascending.
func pageOrder(sortField, sortOrder string) (clause.OrderByColumn, error) {
	column := "created_at"
	if sortField != "" {
		if !sortableColumns[sortField] {
			return clause.OrderByColumn{}, fmt.Errorf("%w: %s", constant.ErrInvalidSortField, sortField)
		}
		column = sortField
	}
	return clause.OrderByColumn{
		Column: clause.Column{Name: column},
		Desc:   !strings.EqualFold(sortOrder, "asc"),
	}, nil
}

type Repository interface {
	Page(req request.PageSecurityProfile) (mSecurityProfiles []model.SecurityProfile, count int64, err error)
	GetByID(id string) (model.SecurityProfile, error)
	Create(data model.SecurityProfile) error
	Save(data model.SecurityProfile) error
	Updates(data model.SecurityProfile) error
	Delete(data model.SecurityProfile) error
	DeleteByID(id string) error
	CountOtherByNodeFullPath(nodeFullPath, excludeID string) (int64, error)
	SetWhitelistState(id string, state model.WhitelistState) error
	WhitelistRepository
}

// whitelistColumns are written only by the Whitelist IP code (SetWhitelistState
// and the whitelist worker). Save leaves them out: the security profile
// operations save a profile they loaded earlier, and writing these columns
// back would undo what the worker recorded in the meantime.
var whitelistColumns = []string{
	"whitelist_state", "learning_started_at", "learning_ends_at", "last_polled_at",
	"f5_address_list_full_path", "f5_firewall_policy_full_path",
}

type repository struct {
	db *gorm.DB
}

func (r *repository) GetByID(id string) (model.SecurityProfile, error) {
	var securityProfile model.SecurityProfile
	err := r.db.First(&securityProfile, "id = ?", id).Error
	return securityProfile, err
}

func (r *repository) Create(data model.SecurityProfile) error {
	return r.db.Create(&data).Error
}

func (r *repository) Page(req request.PageSecurityProfile) (mSecurityProfiles []model.SecurityProfile, count int64, err error) {
	order, err := pageOrder(req.SortField, req.SortOrder)
	if err != nil {
		return nil, 0, err
	}

	query := r.db.Model(&model.SecurityProfile{})
	if req.ProjectID != "" {
		query = query.Where("project_id = ?", req.ProjectID)
	}
	if req.Name != "" {
		query = query.Where("name ILIKE ?", "%"+req.Name+"%")
	}
	if req.Description != "" {
		query = query.Where("description ILIKE ?", "%"+req.Description+"%")
	}
	if req.Domain != "" {
		query = query.Where("domain ILIKE ?", "%"+req.Domain+"%")
	}
	if req.NodeName != "" {
		query = query.Where("node_name ILIKE ?", "%"+req.NodeName+"%")
	}
	if req.NodeAddress != "" {
		query = query.Where("node_address ILIKE ?", "%"+req.NodeAddress+"%")
	}
	if req.PoolName != "" {
		query = query.Where("pool_name ILIKE ?", "%"+req.PoolName+"%")
	}
	if req.Destination != "" {
		query = query.Where("destination ILIKE ?", "%"+req.Destination+"%")
	}
	if req.EnforcementMode != "" {
		query = query.Where("enforcement_mode ILIKE ?", "%"+req.EnforcementMode+"%")
	}
	if req.Status != "" {
		query = query.Where("status = ?", req.Status)
	}
	if req.BotProtection != nil {
		query = query.Where("bot_protection = ?", *req.BotProtection)
	}

	query = base.ApplyGlobalSearch(query, req.Search, req)

	err = query.Count(&count).Error
	if err != nil {
		return nil, 0, err
	}

	query = query.Order(order)

	query = query.Offset((req.Page - 1) * req.GetLimit()).Limit(req.GetLimit())
	err = query.Find(&mSecurityProfiles).Error
	if err != nil {
		return nil, 0, err
	}

	return mSecurityProfiles, count, err
}

func (r *repository) Delete(data model.SecurityProfile) error {
	return r.db.Delete(&data).Error
}

// DeleteByID deletes the profile and its whitelisted IPs.
func (r *repository) DeleteByID(id string) error {
	return r.db.Transaction(func(tx *gorm.DB) error {
		err := tx.Delete(&model.WhitelistIP{}, "security_profile_id = ?", id).Error
		if err != nil {
			return err
		}
		return tx.Delete(&model.SecurityProfile{}, "id = ?", id).Error
	})
}

// SetWhitelistState sets the Whitelist IP state of a profile.
func (r *repository) SetWhitelistState(id string, state model.WhitelistState) error {
	return r.db.Model(&model.SecurityProfile{}).Where("id = ?", id).Update("whitelist_state", state).Error
}

// CountOtherByNodeFullPath counts the profiles, other than excludeID, that use
// the F5 node nodeFullPath. Soft-deleted profiles are not counted.
func (r *repository) CountOtherByNodeFullPath(nodeFullPath, excludeID string) (int64, error) {
	var count int64
	err := r.db.Model(&model.SecurityProfile{}).
		Where("f5_node_full_path = ? AND id <> ?", nodeFullPath, excludeID).
		Count(&count).Error
	return count, err
}

func (r *repository) Updates(data model.SecurityProfile) error {
	return r.db.Updates(&data).Error
}

// Save writes every column except whitelistColumns.
func (r *repository) Save(data model.SecurityProfile) error {
	return r.db.Omit(whitelistColumns...).Save(&data).Error
}

func NewRepository(db *gorm.DB) Repository {
	return &repository{
		db: db,
	}
}
