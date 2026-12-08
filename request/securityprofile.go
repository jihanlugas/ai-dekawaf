package request

import "mime/multipart"

type PageSecurityProfile struct {
	Paging
	ProjectID       string `json:"projectId" form:"projectId" query:"projectId" validate:"required,specialchar"`
	Name            string `json:"name" form:"name" query:"name" search:"name" validate:"specialchar"`
	Description     string `json:"description" form:"description" query:"description" search:"description" validate:"specialchar"`
	Domain          string `json:"domain" form:"domain" query:"domain" search:"domain" validate:"specialchar"`
	NodeName        string `json:"nodeName" form:"nodeName" query:"nodeName" search:"node_name" validate:"omitempty,specialchar,lowercase"`
	NodeAddress     string `json:"nodeAddress" form:"nodeAddress" query:"nodeAddress" search:"node_address" validate:"specialchar"`
	PoolName        string `json:"poolName" form:"poolName" query:"poolName" search:"pool_name" validate:"omitempty,specialchar,lowercase"`
	Destination     string `json:"destination" form:"destination" query:"destination" search:"destination" validate:"specialchar"`
	EnforcementMode string `json:"enforcementMode" form:"enforcementMode" query:"enforcementMode" search:"enforcement_mode" validate:"omitempty,oneof=transparent blocking"`
	Status          string `json:"status" form:"status" query:"status" validate:"omitempty,oneof=active pending inactive"`
	BotProtection   *bool  `json:"botProtection" form:"botProtection" query:"botProtection"`
	Search          string `json:"search" form:"search" query:"search" validate:"specialchar"`
}
type CreateSecurityProfile struct {
	ProjectID         string                `json:"projectId" form:"projectId" validate:"required"`
	Name              string                `json:"name" form:"name" validate:"required,min=6,max=60,specialchar"`
	Description       string                `json:"description" form:"description" validate:"max=200,specialchar"`
	Domain            string                `json:"domain" form:"domain" validate:"required,max=60,domain"`
	Node              string                `json:"node" form:"node" validate:"required,ipv4"`
	Port              string                `json:"port" form:"port" validate:"required,numeric"`
	Destination       string                `json:"destination" form:"destination" validate:"required,max=60,ipv4"`
	ServerTecnologies []string              `json:"serverTechnologies" form:"serverTechnologies"`
	EnforcementMode   string                `json:"enforcementMode" form:"enforcementMode" validate:"required,oneof=transparent blocking"`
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
