package f5

import (
	"ai-dekawaf/app/permission"
	"ai-dekawaf/constant"
	"ai-dekawaf/response"
	"errors"
	"sort"
	"strings"

	"github.com/gin-gonic/gin"
)

// ErrForbidden dikembalikan saat user tidak punya privilege Deka Waf.
var ErrForbidden = errors.New(constant.ErrForbidden)

type Usecase interface {
	ListServerTecnology(c *gin.Context, search string) (data []response.ServerTecnology, err error)
}

type usecase struct {
	f5Repo            Repository
	permissionUsecase permission.Usecase
}

func NewUsecase(f5Repo Repository, permissionUsecase permission.Usecase) Usecase {
	return &usecase{
		f5Repo:            f5Repo,
		permissionUsecase: permissionUsecase,
	}
}

// ListServerTecnology mengambil daftar server technology dari F5. Ini data
// referensi milik perangkat, tidak terikat project, jadi cukup cek privilege.
func (u *usecase) ListServerTecnology(c *gin.Context, search string) (data []response.ServerTecnology, err error) {
	if !u.permissionUsecase.CheckUserPrivilege(c, constant.PrivilegeDekaWaf, false) {
		return nil, ErrForbidden
	}

	f5Data, err := u.f5Repo.ListServerTecnology(c)
	if err != nil {
		return nil, err
	}

	keyword := strings.ToLower(strings.TrimSpace(search))
	data = make([]response.ServerTecnology, 0, len(f5Data.Items))
	for _, item := range f5Data.Items {
		displayName := item.ServerTechnologyDisplayName
		if displayName == "" {
			displayName = item.ServerTechnologyName
		}
		if keyword != "" &&
			!strings.Contains(strings.ToLower(displayName), keyword) &&
			!strings.Contains(strings.ToLower(item.ServerTechnologyName), keyword) {
			continue
		}
		data = append(data, response.ServerTecnology{
			ID:          item.ID,
			Name:        item.ServerTechnologyName,
			DisplayName: displayName,
			Link:        item.SelfLink,
		})
	}

	sort.Slice(data, func(i, j int) bool {
		return strings.ToLower(data[i].DisplayName) < strings.ToLower(data[j].DisplayName)
	})

	return data, nil
}
