package request

type PageWhitelistIP struct {
	Paging
	// Search matches the IP address. IPv6 addresses contain ':', which the
	// specialchar rule rejects, so xss_clean is used.
	Search string `json:"search" form:"search" query:"search" validate:"omitempty,max=50,xss_clean" conform:"trim"`
}

type AddWhitelistIP struct {
	// IPAddress is an IPv4 or IPv6 address or a CIDR range such as
	// 203.0.113.0/24. The usecase checks and normalizes it.
	IPAddress string `json:"ipAddress" form:"ipAddress" validate:"required,max=50" conform:"trim" example:"203.0.113.0/24"`
}

type SmartResolveWhitelistIP struct {
	// SupportID is the support ID shown on the F5 blocking page. F5 uses it as
	// the ID of the logged request.
	SupportID string `json:"supportId" form:"supportId" validate:"required,numeric,max=30" conform:"trim"`
}
