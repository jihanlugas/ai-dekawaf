package securityprofile

import (
	"ai-dekawaf/constant"
	"ai-dekawaf/request"
	"ai-dekawaf/response"
	"ai-dekawaf/validator"
	"errors"
	"fmt"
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

// limitCertificateRequest caps the body of a request that uploads certificate
// files, so an oversized upload is rejected while it is read instead of being
// written to disk first. The per-file limit is checked again when validating.
func limitCertificateRequest(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, constant.MaxCertificateRequestSize)
}

// respondBindError answers a request whose body could not be bound.
func respondBindError(c *gin.Context, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		message := fmt.Sprintf(constant.ErrCertificateRequestTooLarge, constant.MaxCertificateFileMB)
		response.Error(c, http.StatusRequestEntityTooLarge, message, err, nil)
		return
	}
	response.Error(c, http.StatusBadRequest, constant.ErrInvalidRequest, err, nil)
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
// @Param node formData string true "Node address (IPv4)"
// @Param port formData string true "Port"
// @Param destination formData string true "Destination (IPv4)"
// @Param serverTechnologies formData []string false "Server technologies" collectionFormat(multi)
// @Param enforcementMode formData string true "Enforcement mode"
// @Param botProtection formData bool false "Bot protection"
// @Param certificateFile formData file true "PEM certificate (.pem, .crt, .cer; max 5 MB), currently valid, without a private key"
// @Param keyFile formData file true "PEM private key (.pem, .key; max 5 MB) matching the certificate"
// @Param chainFile formData file false "PEM certificate chain (.pem, .crt, .cer; max 5 MB), only currently valid certificates"
// @Success 200 {object} response.Response
// @Failure 400 {object} response.Response
// @Failure 413 {object} response.Response
// @Failure 500 {object} response.Response
// @Router /security-profile [post]
func (h *Handler) Create(c *gin.Context) {
	var err error
	var req request.CreateSecurityProfile

	limitCertificateRequest(c)
	err = c.ShouldBind(&req)
	if err != nil {
		respondBindError(c, err)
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
			// The error says what is wrong with the files (e.g. the key does not
			// match), which the user needs to fix them.
			response.Error(c, http.StatusBadRequest, err.Error(), err, nil)
			return
		}
		response.Error(c, http.StatusInternalServerError, "Failed to create security profile", err, nil)
		return
	}

	response.Success(c, http.StatusOK, "Security profile created", nil)
}

// UpdateCertificate godoc
// @Summary Update security profile certificate
// @Description Update the certificate asynchronously; omitting chainFile removes the existing chain. Returns 409 while another operation on the profile is still running.
// @Tags Security Profile
// @Security ApiKeyAuth
// @Accept multipart/form-data
// @Produce json
// @Param id path string true "Security profile ID"
// @Param certificateFile formData file true "PEM certificate (.pem, .crt, .cer; max 5 MB), currently valid, without a private key"
// @Param keyFile formData file true "PEM private key (.pem, .key; max 5 MB) matching the certificate"
// @Param chainFile formData file false "PEM certificate chain (.pem, .crt, .cer; max 5 MB), only currently valid certificates"
// @Success 200 {object} response.Response
// @Failure 400 {object} response.Response
// @Failure 413 {object} response.Response
// @Failure 409 {object} response.Response
// @Failure 500 {object} response.Response
// @Router /security-profile/{id}/certificate [post]
func (h *Handler) UpdateCertificate(c *gin.Context) {
	id := c.Param("id")
	if id == "" {
		response.Error(c, http.StatusBadRequest, constant.ErrMissingSecurityProfileID, nil, nil)
		return
	}
	var req request.UpdateSecurityProfileCertificate
	limitCertificateRequest(c)
	if err := c.ShouldBind(&req); err != nil {
		respondBindError(c, err)
		return
	}
	if err := validator.Validator.Struct(&req); err != nil {
		response.Error(c, http.StatusBadRequest, constant.ErrInvalidRequest, err, validator.MapValidationErrors(err))
		return
	}
	if err := h.Usecase.UpdateSecurityProfileCertificate(c, id, req); err != nil {
		if errors.Is(err, constant.ErrSecurityProfilePending) {
			response.Error(c, http.StatusConflict, err.Error(), err, nil)
			return
		}
		if errors.Is(err, constant.ErrInvalidCertificate) {
			response.Error(c, http.StatusBadRequest, err.Error(), err, nil)
			return
		}
		response.Error(c, http.StatusInternalServerError, "Failed to update security profile certificate", err, nil)
		return
	}
	response.Success(c, http.StatusOK, "Security profile certificate update is being processed", nil)
}

// Update godoc
// @Summary Update security profile
// @Description Update the description and enforcement mode; the name and domain cannot be changed. Without an enforcement mode change the update finishes before the response. A changed enforcement mode is applied to the F5 security policy asynchronously; the result is sent over the websocket. Returns 409 while another operation on the profile is still running.
// @Tags Security Profile
// @Security ApiKeyAuth
// @Accept json
// @Produce json
// @Param id path string true "Security profile ID"
// @Param body body request.UpdateSecurityProfile true "Security profile fields"
// @Success 200 {object} response.Response
// @Failure 400 {object} response.Response
// @Failure 409 {object} response.Response
// @Failure 500 {object} response.Response
// @Router /security-profile/{id}/update [post]
func (h *Handler) Update(c *gin.Context) {
	id := c.Param("id")
	if id == "" {
		response.Error(c, http.StatusBadRequest, constant.ErrMissingSecurityProfileID, nil, nil)
		return
	}
	var req request.UpdateSecurityProfile
	if err := c.ShouldBind(&req); err != nil {
		response.Error(c, http.StatusBadRequest, constant.ErrInvalidRequest, err, nil)
		return
	}
	if err := conform.Strings(&req); err != nil {
		response.Error(c, http.StatusInternalServerError, "Failed to process request", err, nil)
		return
	}
	if err := validator.Validator.Struct(&req); err != nil {
		response.Error(c, http.StatusBadRequest, constant.ErrInvalidRequest, err, validator.MapValidationErrors(err))
		return
	}
	processing, err := h.Usecase.UpdateSecurityProfile(c, id, req)
	if err != nil {
		if errors.Is(err, constant.ErrSecurityProfilePending) {
			response.Error(c, http.StatusConflict, err.Error(), err, nil)
			return
		}
		response.Error(c, http.StatusInternalServerError, "Failed to update security profile", err, nil)
		return
	}
	if processing {
		response.Success(c, http.StatusOK, "Security profile update is being processed", nil)
		return
	}
	response.Success(c, http.StatusOK, "Security profile updated", nil)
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
