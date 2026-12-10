package request

type PageWhitelistIP struct {
	Paging
	// Search matches the IP address. IPv6 addresses contain ':', which the
	// specialchar rule rejects, so xss_clean is used.
	Search string `json:"search" form:"search" query:"search" validate:"omitempty,max=45,xss_clean" conform:"trim"`
}

type AddWhitelistIP struct {
	IPAddress string `json:"ipAddress" form:"ipAddress" validate:"required,ip" conform:"trim"`
}

type SmartResolveWhitelistIP struct {
	// SupportID is the support ID shown on the F5 blocking page. F5 uses it as
	// the ID of the logged request.
	SupportID string `json:"supportId" form:"supportId" validate:"required,numeric,max=30" conform:"trim"`
}
