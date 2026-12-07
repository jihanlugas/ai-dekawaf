package f5

import (
	"ai-dekawaf/constant"
	"ai-dekawaf/response"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

type Handler struct {
	Usecase Usecase
}

func NewHandler(usecase Usecase) Handler {
	return Handler{
		Usecase: usecase,
	}
}

// ListServerTecnology godoc
// @Summary Get server technologies
// @Description Get the server technology list from F5. The link of each item is
// @Description what should be sent back as serverTechnologies when creating a security profile.
// @Tags F5
// @Security ApiKeyAuth
// @Accept json
// @Produce json
// @Param search query string false "Filter by name"
// @Success 200 {object} response.Response
// @Failure 403 {object} response.Response
// @Failure 500 {object} response.Response
// @Router /f5/server-tecnology [get]
func (h *Handler) ListServerTecnology(c *gin.Context) {
	data, err := h.Usecase.ListServerTecnology(c, c.Query("search"))
	if err != nil {
		if errors.Is(err, ErrForbidden) {
			response.Error(c, http.StatusForbidden, constant.ErrForbidden, err, nil)
			return
		}
		response.Error(c, http.StatusInternalServerError, "Failed to retrieve server technology", err, nil)
		return
	}

	response.Success(c, http.StatusOK, "Server technology successfully retrieved", data)
}
