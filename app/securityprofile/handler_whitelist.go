package securityprofile

import (
	"ai-dekawaf/constant"
	"ai-dekawaf/request"
	"ai-dekawaf/response"
	"ai-dekawaf/validator"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/leebenson/conform"
	"gorm.io/gorm"
)

// respondWhitelistError maps whitelist errors to HTTP statuses.
func respondWhitelistError(c *gin.Context, message string, err error) {
	switch {
	case errors.Is(err, constant.ErrSuperAdminOnly):
		response.Error(c, http.StatusForbidden, err.Error(), err, nil)
	case err.Error() == constant.ErrForbidden:
		response.Error(c, http.StatusForbidden, constant.ErrForbidden, err, nil)
	case errors.Is(err, gorm.ErrRecordNotFound), errors.Is(err, constant.ErrWhitelistIPNotFound),
		errors.Is(err, constant.ErrSupportIDNotFound):
		response.Error(c, http.StatusNotFound, err.Error(), err, nil)
	case errors.Is(err, constant.ErrWhitelistIPExists), errors.Is(err, constant.ErrSecurityProfilePending),
		errors.Is(err, constant.ErrWhitelistDisabled), errors.Is(err, constant.ErrWhitelistNotDisabled),
		errors.Is(err, constant.ErrWhitelistNotStartable):
		response.Error(c, http.StatusConflict, err.Error(), err, nil)
	case errors.Is(err, constant.ErrWhitelistLearningOff):
		response.Error(c, http.StatusServiceUnavailable, err.Error(), err, nil)
	case errors.Is(err, constant.ErrWhitelistLastIP), errors.Is(err, constant.ErrWhitelistNotAvailable),
		errors.Is(err, constant.ErrSupportIDOtherProfile), errors.Is(err, constant.ErrInvalidWhitelistAddress),
		errors.Is(err, constant.ErrWhitelistRangeTooWide),
		errors.Is(err, constant.ErrWhitelistEmpty), errors.Is(err, constant.ErrSecurityProfileNoVS):
		response.Error(c, http.StatusBadRequest, err.Error(), err, nil)
	default:
		response.Error(c, http.StatusInternalServerError, message, err, nil)
	}
}

// bindWhitelistRequest binds, trims and validates a request; it reports false
// after answering an invalid request.
func bindWhitelistRequest(c *gin.Context, req interface{}, query bool) bool {
	var err error
	if query {
		err = c.ShouldBindQuery(req)
	} else {
		err = c.ShouldBind(req)
	}
	if err != nil {
		response.Error(c, http.StatusBadRequest, constant.ErrInvalidRequest, err, nil)
		return false
	}
	err = conform.Strings(req)
	if err != nil {
		response.Error(c, http.StatusInternalServerError, constant.ErrTrims, err, nil)
		return false
	}
	err = validator.Validator.Struct(req)
	if err != nil {
		response.Error(c, http.StatusBadRequest, constant.ErrInvalidRequest, err, validator.MapValidationErrors(err))
		return false
	}
	return true
}

// PageWhitelistIP godoc
// @Summary Get whitelisted IPs
// @Description Whitelisted IPs of a security profile, 10 per page by default, with the whitelist state: none (no learning period), learning (every IP may access the domain and is added to the whitelist; learningEndsAt is empty until the first request is logged, then 7 days later) enforced (only whitelisted IPs may access the domain) or disabled (turned off by a Super Admin: every IP may access the domain and no IP is learned).
// @Tags Whitelist IP
// @Security ApiKeyAuth
// @Produce json
// @Param id path string true "Security profile ID"
// @Param page query request.PageWhitelistIP false "Page and IP search"
// @Success 200 {object} response.Response{data=response.WhitelistIPPage}
// @Failure 400 {object} response.Response
// @Failure 403 {object} response.Response
// @Failure 404 {object} response.Response
// @Failure 500 {object} response.Response
// @Router /security-profile/{id}/whitelist [get]
func (h *Handler) PageWhitelistIP(c *gin.Context) {
	var req request.PageWhitelistIP
	if !bindWhitelistRequest(c, &req, true) {
		return
	}
	page, err := h.Usecase.PageWhitelistIP(c, c.Param("id"), req)
	if err != nil {
		respondWhitelistError(c, "Failed to retrieve whitelisted IPs", err)
		return
	}
	response.Success(c, http.StatusOK, "Whitelisted IPs successfully retrieved", page)
}

// AddWhitelistIP godoc
// @Summary Add a whitelisted IP or CIDR range
// @Description Super Admin only. Adds an IPv4 or IPv6 address or a CIDR range such as 203.0.113.0/24. A range is stored as its network address (10.0.0.5/24 becomes 10.0.0.0/24), a /32 or /128 range as the single IP. Ranges wider than /16 for IPv4 or /48 for IPv6 are rejected. An enforced whitelist is updated on F5 before the response.
// @Tags Whitelist IP
// @Security ApiKeyAuth
// @Accept json
// @Produce json
// @Param id path string true "Security profile ID"
// @Param body body request.AddWhitelistIP true "IP address or CIDR range"
// @Success 200 {object} response.Response{data=model.WhitelistIP}
// @Failure 400 {object} response.Response
// @Failure 403 {object} response.Response
// @Failure 409 {object} response.Response
// @Failure 500 {object} response.Response
// @Router /security-profile/{id}/whitelist [post]
func (h *Handler) AddWhitelistIP(c *gin.Context) {
	var req request.AddWhitelistIP
	if !bindWhitelistRequest(c, &req, false) {
		return
	}
	ip, err := h.Usecase.AddWhitelistIP(c, c.Param("id"), req)
	if err != nil {
		respondWhitelistError(c, "Failed to add whitelisted IP", err)
		return
	}
	response.Success(c, http.StatusOK, "IP address added to the whitelist", ip)
}

// DeleteWhitelistIP godoc
// @Summary Delete a whitelisted IP
// @Description Super Admin only. The last IP of an enforced whitelist cannot be deleted. A deleted IP is not added again by the learning period.
// @Tags Whitelist IP
// @Security ApiKeyAuth
// @Produce json
// @Param id path string true "Security profile ID"
// @Param ipId path string true "Whitelisted IP ID"
// @Success 200 {object} response.Response
// @Failure 400 {object} response.Response
// @Failure 403 {object} response.Response
// @Failure 404 {object} response.Response
// @Failure 409 {object} response.Response
// @Failure 500 {object} response.Response
// @Router /security-profile/{id}/whitelist/{ipId}/delete [post]
func (h *Handler) DeleteWhitelistIP(c *gin.Context) {
	err := h.Usecase.DeleteWhitelistIP(c, c.Param("id"), c.Param("ipId"))
	if err != nil {
		respondWhitelistError(c, "Failed to delete whitelisted IP", err)
		return
	}
	response.Success(c, http.StatusOK, "IP address removed from the whitelist", nil)
}

// SmartResolveWhitelistIP godoc
// @Summary Whitelist the IP of a blocked request
// @Description Super Admin only. Looks up the request with the support ID from the F5 blocking page and whitelists its client IP.
// @Tags Whitelist IP
// @Security ApiKeyAuth
// @Accept json
// @Produce json
// @Param id path string true "Security profile ID"
// @Param body body request.SmartResolveWhitelistIP true "Support ID"
// @Success 200 {object} response.Response{data=model.WhitelistIP}
// @Failure 400 {object} response.Response
// @Failure 403 {object} response.Response
// @Failure 404 {object} response.Response
// @Failure 409 {object} response.Response
// @Failure 500 {object} response.Response
// @Router /security-profile/{id}/whitelist/smart-resolve [post]
func (h *Handler) SmartResolveWhitelistIP(c *gin.Context) {
	var req request.SmartResolveWhitelistIP
	if !bindWhitelistRequest(c, &req, false) {
		return
	}
	ip, err := h.Usecase.SmartResolveWhitelistIP(c, c.Param("id"), req)
	if err != nil {
		respondWhitelistError(c, "Failed to resolve support ID", err)
		return
	}
	response.Success(c, http.StatusOK, "IP address added to the whitelist", ip)
}

// DisableWhitelist godoc
// @Summary Disable the whitelist
// @Description Super Admin only, during the learning period or while the whitelist is enforced. Every IP may access the domain again: the firewall policy and the learning log profile are removed from the virtual server and the AFM address list and firewall policy are deleted from F5. Whitelisted IPs are kept and can still be added or deleted. A failed call changes nothing and can be repeated.
// @Tags Whitelist IP
// @Security ApiKeyAuth
// @Produce json
// @Param id path string true "Security profile ID"
// @Success 200 {object} response.Response{data=response.WhitelistStatus}
// @Failure 400 {object} response.Response
// @Failure 403 {object} response.Response
// @Failure 404 {object} response.Response
// @Failure 409 {object} response.Response
// @Failure 500 {object} response.Response
// @Router /security-profile/{id}/whitelist/disable [post]
func (h *Handler) DisableWhitelist(c *gin.Context) {
	status, err := h.Usecase.DisableWhitelist(c, c.Param("id"))
	if err != nil {
		respondWhitelistError(c, "Failed to disable the whitelist", err)
		return
	}
	response.Success(c, http.StatusOK, "Whitelist disabled", status)
}

// EnableWhitelist godoc
// @Summary Enable the whitelist again
// @Description Super Admin only, for a disabled whitelist. Enforces the whitelisted IPs on F5 at once; there is no new learning period. An empty whitelist is rejected, because every visitor would be blocked.
// @Tags Whitelist IP
// @Security ApiKeyAuth
// @Produce json
// @Param id path string true "Security profile ID"
// @Success 200 {object} response.Response{data=response.WhitelistStatus}
// @Failure 400 {object} response.Response
// @Failure 403 {object} response.Response
// @Failure 404 {object} response.Response
// @Failure 409 {object} response.Response
// @Failure 500 {object} response.Response
// @Router /security-profile/{id}/whitelist/enable [post]
func (h *Handler) EnableWhitelist(c *gin.Context) {
	status, err := h.Usecase.EnableWhitelist(c, c.Param("id"))
	if err != nil {
		respondWhitelistError(c, "Failed to enable the whitelist", err)
		return
	}
	response.Success(c, http.StatusOK, "Whitelist enforced", status)
}

// StartWhitelistLearning godoc
// @Summary Start a whitelist learning period
// @Description Super Admin only, for a profile whose whitelist is off (such as a profile created before the Whitelist IP feature) or disabled. Attaches the learning log profile to the virtual server and starts the learning period at once; only requests from now on are learned, and whitelisted IPs are kept. When the period ends the whitelist is enforced. A failed call changes nothing and can be repeated.
// @Tags Whitelist IP
// @Security ApiKeyAuth
// @Produce json
// @Param id path string true "Security profile ID"
// @Success 200 {object} response.Response{data=response.WhitelistStatus}
// @Failure 400 {object} response.Response
// @Failure 403 {object} response.Response
// @Failure 404 {object} response.Response
// @Failure 409 {object} response.Response
// @Failure 500 {object} response.Response
// @Failure 503 {object} response.Response
// @Router /security-profile/{id}/whitelist/start-learning [post]
func (h *Handler) StartWhitelistLearning(c *gin.Context) {
	status, err := h.Usecase.StartWhitelistLearning(c, c.Param("id"))
	if err != nil {
		respondWhitelistError(c, "Failed to start the learning period", err)
		return
	}
	response.Success(c, http.StatusOK, "Learning period started", status)
}
