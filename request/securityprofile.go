package request

import "mime/multipart"

type PageSecurityProfile struct {
	Paging
	ProjectID       string `json:"projectId" form:"projectId" query:"projectId" validate:"required,specialchar" conform:"trim"`
	Name            string `json:"name" form:"name" query:"name" search:"name" validate:"specialchar" conform:"trim"`
	Description     string `json:"description" form:"description" query:"description" search:"description" validate:"specialchar" conform:"trim"`
	Domain          string `json:"domain" form:"domain" query:"domain" search:"domain" validate:"specialchar" conform:"trim"`
	NodeName        string `json:"nodeName" form:"nodeName" query:"nodeName" search:"node_name" validate:"omitempty,specialchar,lowercase" conform:"trim"`
	NodeAddress     string `json:"nodeAddress" form:"nodeAddress" query:"nodeAddress" search:"node_address" validate:"specialchar" conform:"trim"`
	PoolName        string `json:"poolName" form:"poolName" query:"poolName" search:"pool_name" validate:"omitempty,specialchar,lowercase" conform:"trim"`
	Destination     string `json:"destination" form:"destination" query:"destination" search:"destination" validate:"specialchar" conform:"trim"`
	EnforcementMode string `json:"enforcementMode" form:"enforcementMode" query:"enforcementMode" search:"enforcement_mode" validate:"omitempty,oneof=transparent blocking" conform:"trim"`
	Status          string `json:"status" form:"status" query:"status" validate:"omitempty,oneof=active pending inactive" conform:"trim"`
	BotProtection   *bool  `json:"botProtection" form:"botProtection" query:"botProtection"`
	Search          string `json:"search" form:"search" query:"search" validate:"specialchar" conform:"trim"`
}
type CreateSecurityProfile struct {
	ProjectID         string                `json:"projectId" form:"projectId" validate:"required" conform:"trim"`
	Name              string                `json:"name" form:"name" validate:"required,min=6,max=60,specialchar" conform:"trim"`
	Description       string                `json:"description" form:"description" validate:"max=200,specialchar" conform:"trim"`
	Domain            string                `json:"domain" form:"domain" validate:"required,max=60,domain" conform:"trim"`
	Node              string                `json:"node" form:"node" validate:"required,ipv4" conform:"trim"`
	Port              string                `json:"port" form:"port" validate:"required,oneof=80 443" conform:"trim"`
	Destination       string                `json:"destination" form:"destination" validate:"required,max=60,ipv4" conform:"trim"`
	ServerTecnologies []string              `json:"serverTechnologies" form:"serverTechnologies" conform:"trim"`
	EnforcementMode   string                `json:"enforcementMode" form:"enforcementMode" validate:"required,oneof=transparent blocking" conform:"trim"`
	BotProtection     bool                  `json:"botProtection" form:"botProtection"`
	CertificateFile   *multipart.FileHeader `json:"certificateFile" form:"certificateFile" validate:"required"`
	KeyFile           *multipart.FileHeader `json:"keyFile" form:"keyFile" validate:"required"`
	ChainFile         *multipart.FileHeader `json:"chainFile" form:"chainFile" validate:""`
}

type UpdateSecurityProfileCertificate struct {
	CertificateFile *multipart.FileHeader `json:"certificateFile" form:"certificateFile" validate:"required"`
	KeyFile         *multipart.FileHeader `json:"keyFile" form:"keyFile" validate:"required"`
	ChainFile       *multipart.FileHeader `json:"chainFile" form:"chainFile" validate:""`
}

type UpdateSecurityProfile struct {
	Description string `json:"description" form:"description" validate:"max=200,specialchar" conform:"trim"`
	// Domain          string `json:"domain" form:"domain" validate:"required,max=60,domain"`

	EnforcementMode string `json:"enforcementMode" form:"enforcementMode" validate:"required,oneof=transparent blocking" conform:"trim"`
}
