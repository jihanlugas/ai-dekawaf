package model

import (
	"ai-dekawaf/helper"
	"time"

	"gorm.io/gorm"
)

type SecurityProfileStatus string

const (
	SecurityProfileStatusActive   SecurityProfileStatus = "active"
	SecurityProfileStatusPending  SecurityProfileStatus = "pending"
	SecurityProfileStatusInactive SecurityProfileStatus = "inactive"
)

type SecurityProfile struct {
	ID                      string                `gorm:"primaryKey" json:"id"`
	OrganizationID          string                `gorm:"not null" json:"organizationId"`
	ProjectID               string                `gorm:"not null" json:"projectId"`
	Name                    string                `gorm:"not null" json:"name"`
	Description             string                `gorm:"not null" json:"description"`
	Domain                  string                `gorm:"not null" json:"domain"`
	NodeName                string                `gorm:"not null" json:"nodeName"`
	NodeAddress             string                `gorm:"not null" json:"nodeAddress"`
	PoolName                string                `gorm:"not null" json:"poolName"`
	Destination             string                `gorm:"not null" json:"destination"`
	EnforcementMode         string                `gorm:"not null" json:"enforcementMode"`
	BotProtection           bool                  `gorm:"not null" json:"botProtection"`
	Status                  SecurityProfileStatus `gorm:"not null" json:"status"`
	F5NodeFullPath          string                `gorm:"not null" json:"f5NodeFullPath"`
	F5PoolFullPath          string                `gorm:"not null" json:"f5PoolFullPath"`
	F5VirtualServerFullPath string                `gorm:"not null" json:"f5VirtualServerFullPath"`
	F5ClientSSLFullPath     string                `gorm:"not null" json:"f5ClientSslFullPath"`
	F5PolicyFullPath        string                `gorm:"not null" json:"f5PolicyFullPath"`
	F5PolicyID              string                `gorm:"not null" json:"f5PolicyId"`
	F5CertificatePath       string                `gorm:"not null" json:"f5CertificatePath"`
	F5ChainPath             string                `gorm:"not null" json:"f5ChainPath"`
	F5KeyPath               string                `gorm:"not null" json:"f5KeyPath"`

	// Whitelist IP (SRS FR-DWAF-0009, FR-DWAF-0035).
	WhitelistState WhitelistState `gorm:"not null;default:'none'" json:"whitelistState"`
	// LearningStartedAt is when the first IP was recorded; the learning period
	// lasts 7 days from then. Empty while no traffic has reached the profile.
	LearningStartedAt *time.Time `json:"learningStartedAt"`
	LearningEndsAt    *time.Time `json:"learningEndsAt"`
	// LastPolledAt is the request time up to which F5 request logs were read.
	LastPolledAt             *time.Time `json:"-"`
	F5AddressListFullPath    string     `gorm:"not null;default:''" json:"f5AddressListFullPath"`
	F5FirewallPolicyFullPath string     `gorm:"not null;default:''" json:"f5FirewallPolicyFullPath"`

	CreatedAt time.Time      `gorm:"not null" json:"createdAt"`
	UpdatedAt time.Time      `gorm:"not null" json:"updatedAt"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`
}

func (securityProfile *SecurityProfile) BeforeCreate(tx *gorm.DB) (err error) {
	now := time.Now()
	if securityProfile.ID == "" {
		securityProfile.ID = helper.GetUniqueID()
	}
	if securityProfile.CreatedAt.IsZero() {
		securityProfile.CreatedAt = now
	}
	if securityProfile.UpdatedAt.IsZero() {
		securityProfile.UpdatedAt = now
	}
	return nil
}

func (securityProfile *SecurityProfile) BeforeUpdate(tx *gorm.DB) (err error) {
	securityProfile.UpdatedAt = time.Now()
	return nil
}

func (SecurityProfile) TableName() string {
	return "dekawaf.security_profiles"
}
