package model

import (
	"ai-dekawaf/helper"
	"time"

	"gorm.io/gorm"
)

// WhitelistState is where a security profile is in the Whitelist IP lifecycle
// (SRS FR-DWAF-0035).
type WhitelistState string

const (
	// WhitelistStateNone: the profile has no learning period, for example a
	// profile created before the feature existed.
	WhitelistStateNone WhitelistState = "none"
	// WhitelistStateLearning: every IP may access the domain and every IP that
	// does is added to the whitelist. LearningStartedAt stays empty until the
	// first request is logged; the 7 days count from that moment.
	WhitelistStateLearning WhitelistState = "learning"
	// WhitelistStateEnforced: only whitelisted IPs may access the domain; F5
	// drops every other IP with an AFM firewall policy on the virtual server.
	WhitelistStateEnforced WhitelistState = "enforced"
	// WhitelistStateDisabled: a Super Admin turned the whitelist off. Every IP
	// may access the domain, no IP is learned and the AFM objects are deleted
	// from F5. The stored IPs are kept and enforced again when it is enabled.
	WhitelistStateDisabled WhitelistState = "disabled"
)

// WhitelistIPSource says how an IP got on the whitelist.
type WhitelistIPSource string

const (
	WhitelistIPSourceLearning     WhitelistIPSource = "learning"
	WhitelistIPSourceManual       WhitelistIPSource = "manual"
	WhitelistIPSourceSmartResolve WhitelistIPSource = "smart_resolve"
)

// WhitelistIP is one IP allowed to access the domain of a security profile.
//
// The unique index also covers soft-deleted rows on purpose: an IP that a
// Super Admin removed on a customer's ticket is not added back by the learning
// period when it accesses the domain again. A Super Admin can still add it
// again, which restores the row.
type WhitelistIP struct {
	ID                string            `gorm:"primaryKey" json:"id"`
	SecurityProfileID string            `gorm:"not null;uniqueIndex:idx_whitelist_ips_profile_ip" json:"securityProfileId"`
	IPAddress         string            `gorm:"not null;uniqueIndex:idx_whitelist_ips_profile_ip" json:"ipAddress"`
	Source            WhitelistIPSource `gorm:"not null" json:"source"`
	SupportID         string            `gorm:"not null;default:''" json:"supportId"`
	AddedBy           string            `gorm:"not null;default:''" json:"addedBy"`

	CreatedAt time.Time      `gorm:"not null" json:"createdAt"`
	UpdatedAt time.Time      `gorm:"not null" json:"updatedAt"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`
}

func (w *WhitelistIP) BeforeCreate(tx *gorm.DB) (err error) {
	now := time.Now()
	if w.ID == "" {
		w.ID = helper.GetUniqueID()
	}
	if w.CreatedAt.IsZero() {
		w.CreatedAt = now
	}
	if w.UpdatedAt.IsZero() {
		w.UpdatedAt = now
	}
	return nil
}

func (WhitelistIP) TableName() string {
	return "dekawaf.whitelist_ips"
}
