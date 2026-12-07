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
)

type Handler struct {
	Usecase Usecase
}

func NewHandler(usecase Usecase) Handler {
	return Handler{
		Usecase: usecase,
	}
}

// Page godoc
// @Summary Get security profiles
// @Description Get security profiles
// @Tags Security Profile
// @Security ApiKeyAuth
// @Accept json
// @Produce json
// @Param page query request.PageSecurityProfile false "Page number"
// @Success 200 {object} response.Response
// @Failure 400 {object} response.Response
// @Failure 500 {object} response.Response
// @Router /security-profile [get]
func (h *Handler) Page(c *gin.Context) {
	var err error
	var req request.PageSecurityProfile
	err = c.ShouldBindQuery(&req)
	if err != nil {
		response.Error(c, http.StatusBadRequest, constant.ErrInvalidRequest, err, nil)
		return
	}

	// Trim whitespaces.
	err = conform.Strings(&req)
	if err != nil {
		response.Error(c, http.StatusInternalServerError, "Failed to process request", err, nil)
		return
	}

	// Validate request body.
	v := validator.Validator
	err = v.Struct(&req)
	if err != nil {
		errValidator := validator.MapValidationErrors(err)
		response.Error(c, http.StatusBadRequest, constant.ErrInvalidRequest, err, errValidator)
		return
	}

	mSecurityProfiles, count, err := h.Usecase.PageSecurityProfile(c, req)
	if errors.Is(err, constant.ErrInvalidSortField) {
		response.Error(c, http.StatusBadRequest, constant.ErrInvalidRequest, err, nil)
		return
	}
	if err != nil {
		response.Error(c, http.StatusInternalServerError, "Failed to retrieve security profiles", err, nil)
		return
	}

	response.Success(c, http.StatusOK, "Security profile successfully retrieved", response.PayloadPagination(&req, mSecurityProfiles, count))
}

// Create godoc
// @Summary Create security profile
// @Description Create security profile
// @Tags Security Profile
// @Security ApiKeyAuth
// @Accept multipart/form-data
// @Produce json
// @Param projectId formData string true "Project ID"
// @Param name formData string true "Name"
// @Param description formData string false "Description"
// @Param domain formData string true "Domain"
// @Param node formData string true "Node"
// @Param address formData string true "Address (IPv4)"
// @Param pool formData string true "Pool"
// @Param port formData string true "Port"
// @Param destination formData string true "Destination (IPv4)"
// @Param serverTechnologies formData []string false "Server technologies" collectionFormat(multi)
// @Param enforcementMode formData string true "Enforcement mode"
// @Param botProtection formData bool false "Bot protection"
// @Param certificateFile formData file true "PEM certificate file, currently valid"
// @Param keyFile formData file true "PEM private key matching the certificate"
// @Param chainFile formData file false "Certificate chain file"
// @Success 200 {object} response.Response
// @Failure 400 {object} response.Response
// @Failure 500 {object} response.Response
// @Router /security-profile [post]
func (h *Handler) Create(c *gin.Context) {
	var err error
	var req request.CreateSecurityProfile

	err = c.ShouldBind(&req)
	if err != nil {
		response.Error(c, http.StatusBadRequest, constant.ErrInvalidRequest, err, nil)
		return
	}

	// Trim whitespaces.
	err = conform.Strings(&req)
	if err != nil {
		response.Error(c, http.StatusInternalServerError, "Failed to process request", err, nil)
		return
	}

	// Validate request body.
	v := validator.Validator
	err = v.Struct(&req)
	if err != nil {
		errValidator := validator.MapValidationErrors(err)
		response.Error(c, http.StatusBadRequest, constant.ErrInvalidRequest, err, errValidator)
		return
	}

	err = h.Usecase.CreateSecurityProfile(c, req)
	if err != nil {
		if errors.Is(err, constant.ErrInvalidCertificate) {
			response.Error(c, http.StatusBadRequest, constant.ErrInvalidRequest, err, nil)
			return
		}
		response.Error(c, http.StatusInternalServerError, "Failed to create security profile", err, nil)
		return
	}

	response.Success(c, http.StatusOK, "Security profile created", nil)
}

// UpdateCertificate godoc
// @Summary Update security profile certificate
// @Description Update the certificate asynchronously; omitting chainFile removes the existing chain.
// @Tags Security Profile
// @Security ApiKeyAuth
// @Accept multipart/form-data
// @Produce json
// @Param id path string true "Security profile ID"
// @Param certificateFile formData file true "PEM certificate file, currently valid"
// @Param keyFile formData file true "PEM private key matching the certificate"
// @Param chainFile formData file false "Certificate chain file"
// @Success 200 {object} response.Response
// @Failure 400 {object} response.Response
// @Failure 500 {object} response.Response
// @Router /security-profile/{id}/certificate [post]
func (h *Handler) UpdateCertificate(c *gin.Context) {
	id := c.Param("id")
	if id == "" {
		response.Error(c, http.StatusBadRequest, constant.ErrMissingSecurityProfileID, nil, nil)
		return
	}
	var req request.UpdateSecurityProfileCertificate
	if err := c.ShouldBind(&req); err != nil {
		response.Error(c, http.StatusBadRequest, constant.ErrInvalidRequest, err, nil)
		return
	}
	if err := validator.Validator.Struct(&req); err != nil {
		response.Error(c, http.StatusBadRequest, constant.ErrInvalidRequest, err, validator.MapValidationErrors(err))
		return
	}
	if err := h.Usecase.UpdateSecurityProfileCertificate(c, id, req); err != nil {
		if errors.Is(err, constant.ErrInvalidCertificate) {
			response.Error(c, http.StatusBadRequest, constant.ErrInvalidRequest, err, nil)
			return
		}
		response.Error(c, http.StatusInternalServerError, "Failed to update security profile certificate", err, nil)
		return
	}
	response.Success(c, http.StatusOK, "Security profile certificate update is being processed", nil)
}

// Get godoc
// @Summary Get security profile
// @Description Get security profile
// @Tags Security Profile
// @Security ApiKeyAuth
// @Accept json
// @Produce json
// @Param id path string true "Security profile ID"
// @Success 200 {object} response.Response
// @Failure 400 {object} response.Response
// @Failure 500 {object} response.Response
// @Router /security-profile/{id} [get]
func (h *Handler) Get(c *gin.Context) {
	id := c.Param("id")
	if id == "" {
		response.Error(c, http.StatusBadRequest, constant.ErrMissingSecurityProfileID, nil, nil)
		return
	}

	mSecurityProfile, err := h.Usecase.GetSecurityProfile(c, id)
	if err != nil {
		response.Error(c, http.StatusInternalServerError, "Failed to get security profile", err, nil)
		return
	}

	response.Success(c, http.StatusOK, "Security profile retrieved", mSecurityProfile)
}

// Delete godoc
// @Summary Delete security profile
// @Description Delete security profile
// @Tags Security Profile
// @Security ApiKeyAuth
// @Accept json
// @Produce json
// @Param id path string true "Security profile ID"
// @Success 200 {object} response.Response
// @Failure 400 {object} response.Response
// @Failure 500 {object} response.Response
// @Router /security-profile/{id}/delete [post]
func (h *Handler) Delete(c *gin.Context) {
	id := c.Param("id")
	if id == "" {
		response.Error(c, http.StatusBadRequest, constant.ErrMissingSecurityProfileID, nil, nil)
		return
	}

	err := h.Usecase.DeleteSecurityProfile(c, id)
	if err != nil {
		response.Error(c, http.StatusInternalServerError, "Failed to delete security profile", err, nil)
		return
	}

	response.Success(c, http.StatusOK, "Security profile deleted", nil)
}
