package securityprofile

import (
	"ai-dekawaf/app/f5"
	"ai-dekawaf/constant"
	"ai-dekawaf/helper"
	"ai-dekawaf/middleware"
	"ai-dekawaf/model"
	"ai-dekawaf/request"
	"ai-dekawaf/response"
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/gin-gonic/gin"
)

// WhitelistUsecase manages the whitelist of a security profile (SRS
// FR-DWAF-0009, FR-DWAF-0010, FR-DWAF-0035).
type WhitelistUsecase interface {
	PageWhitelistIP(c *gin.Context, profileID string, req request.PageWhitelistIP) (response.WhitelistIPPage, error)
	AddWhitelistIP(c *gin.Context, profileID string, req request.AddWhitelistIP) (model.WhitelistIP, error)
	DeleteWhitelistIP(c *gin.Context, profileID, ipID string) error
	SmartResolveWhitelistIP(c *gin.Context, profileID string, req request.SmartResolveWhitelistIP) (model.WhitelistIP, error)
	DisableWhitelist(c *gin.Context, profileID string) (response.WhitelistStatus, error)
	EnableWhitelist(c *gin.Context, profileID string) (response.WhitelistStatus, error)
	StartWhitelistLearning(c *gin.Context, profileID string) (response.WhitelistStatus, error)
	RunWhitelistWorker(ctx context.Context)
}

// addressListMu serializes changes to enforced whitelists: F5 replaces the
// whole address list, so two changes at once could drop one of them.
var addressListMu sync.Mutex

func isSuperAdmin(c *gin.Context) bool {
	role := middleware.GetUserRole(c)
	return role == constant.RoleSuperadmin || role == constant.RoleGodMode
}

// whitelistProfile loads a profile the user may see. Changing the whitelist
// also needs a Super Admin with editor access to the project.
func (u *usecase) whitelistProfile(c *gin.Context, profileID string, change bool) (model.SecurityProfile, error) {
	if change && !isSuperAdmin(c) {
		return model.SecurityProfile{}, constant.ErrSuperAdminOnly
	}
	profile, err := u.repo.GetByID(profileID)
	if err != nil {
		return profile, err
	}
	err = u.authorizeProject(c, profile.ProjectID, change)
	if err != nil {
		return profile, err
	}
	if !change {
		return profile, nil
	}
	if profile.WhitelistState == model.WhitelistStateNone || profile.WhitelistState == "" {
		return profile, constant.ErrWhitelistNotAvailable
	}
	if profile.Status == model.SecurityProfileStatusPending {
		return profile, constant.ErrSecurityProfilePending
	}
	return profile, nil
}

func (u *usecase) PageWhitelistIP(c *gin.Context, profileID string, req request.PageWhitelistIP) (response.WhitelistIPPage, error) {
	profile, err := u.whitelistProfile(c, profileID, false)
	if err != nil {
		return response.WhitelistIPPage{}, err
	}
	ips, count, err := u.repo.PageWhitelistIPs(profile.ID, req)
	if err != nil {
		return response.WhitelistIPPage{}, err
	}
	return response.WhitelistIPPage{
		WhitelistState:    profile.WhitelistState,
		LearningStartedAt: profile.LearningStartedAt,
		LearningEndsAt:    profile.LearningEndsAt,
		Pagination:        response.PayloadPagination(&req, ips, count),
	}, nil
}

func (u *usecase) AddWhitelistIP(c *gin.Context, profileID string, req request.AddWhitelistIP) (model.WhitelistIP, error) {
	profile, err := u.whitelistProfile(c, profileID, true)
	if err != nil {
		return model.WhitelistIP{}, err
	}
	ip, ok := normalizeIP(req.IPAddress)
	if !ok {
		return model.WhitelistIP{}, constant.ErrInvalidWhitelistAddress
	}
	added, err := u.addWhitelistIP(c, profile, model.WhitelistIP{
		SecurityProfileID: profile.ID,
		IPAddress:         ip,
		Source:            model.WhitelistIPSourceManual,
		AddedBy:           middleware.GetUserID(c),
	})
	u.userWhitelistAudit(c, profile, constant.AuditMethodAddWhitelistIP, err,
		fmt.Sprintf("Security Profile %s: IP %s added to the whitelist", profile.Name, ip))
	return added, err
}

func (u *usecase) SmartResolveWhitelistIP(c *gin.Context, profileID string, req request.SmartResolveWhitelistIP) (model.WhitelistIP, error) {
	profile, err := u.whitelistProfile(c, profileID, true)
	if err != nil {
		return model.WhitelistIP{}, err
	}
	added, ip, err := u.smartResolve(c, profile, req.SupportID)
	u.userWhitelistAudit(c, profile, constant.AuditMethodSmartResolveWhitelist, err,
		fmt.Sprintf("Security Profile %s: IP %s of support ID %s added to the whitelist", profile.Name, ip, req.SupportID))
	return added, err
}

// smartResolve looks up the request with the support ID shown on the F5
// blocking page and whitelists its client IP.
func (u *usecase) smartResolve(c *gin.Context, profile model.SecurityProfile, supportID string) (model.WhitelistIP, string, error) {
	event, err := helper.LogF5Request("GetASMEventRequest", func() (response.F5ASMEventRequest, error) {
		return u.f5Repo.GetASMEventRequest(c, supportID)
	})
	if errors.Is(err, f5.ErrNotFound) {
		return model.WhitelistIP{}, "", constant.ErrSupportIDNotFound
	}
	if err != nil {
		return model.WhitelistIP{}, "", err
	}
	if event.VirtualServerName != profile.F5VirtualServerFullPath {
		return model.WhitelistIP{}, "", constant.ErrSupportIDOtherProfile
	}
	ip, ok := normalizeIP(event.ClientIP)
	if !ok {
		return model.WhitelistIP{}, event.ClientIP, constant.ErrInvalidWhitelistAddress
	}
	added, err := u.addWhitelistIP(c, profile, model.WhitelistIP{
		SecurityProfileID: profile.ID,
		IPAddress:         ip,
		Source:            model.WhitelistIPSourceSmartResolve,
		SupportID:         supportID,
		AddedBy:           middleware.GetUserID(c),
	})
	return added, ip, err
}

// addWhitelistIP stores the IP and, when the whitelist is enforced, sends the
// whole list to F5. The IP is removed again when F5 cannot be updated.
func (u *usecase) addWhitelistIP(c *gin.Context, profile model.SecurityProfile, ip model.WhitelistIP) (model.WhitelistIP, error) {
	addressListMu.Lock()
	defer addressListMu.Unlock()

	added, restored, err := u.repo.AddWhitelistIP(ip)
	if err != nil {
		return added, err
	}
	err = u.syncEnforcedWhitelist(c, profile)
	if err != nil {
		undoErr := u.repo.UndoAddWhitelistIP(added, restored)
		if undoErr != nil {
			return added, errors.Join(err, undoErr)
		}
		return added, err
	}
	return added, nil
}

func (u *usecase) DeleteWhitelistIP(c *gin.Context, profileID, ipID string) error {
	profile, err := u.whitelistProfile(c, profileID, true)
	if err != nil {
		return err
	}
	ip, err := u.repo.GetWhitelistIP(profile.ID, ipID)
	if err != nil {
		return err
	}
	err = u.deleteWhitelistIP(c, profile, ip)
	u.userWhitelistAudit(c, profile, constant.AuditMethodDeleteWhitelistIP, err,
		fmt.Sprintf("Security Profile %s: IP %s removed from the whitelist", profile.Name, ip.IPAddress))
	return err
}

func (u *usecase) deleteWhitelistIP(c *gin.Context, profile model.SecurityProfile, ip model.WhitelistIP) error {
	addressListMu.Lock()
	defer addressListMu.Unlock()

	if profile.WhitelistState == model.WhitelistStateEnforced {
		count, err := u.repo.CountWhitelistIPs(profile.ID)
		if err != nil {
			return err
		}
		if count <= 1 {
			return constant.ErrWhitelistLastIP
		}
	}
	err := u.repo.DeleteWhitelistIP(ip.ID)
	if err != nil {
		return err
	}
	err = u.syncEnforcedWhitelist(c, profile)
	if err != nil {
		restoreErr := u.repo.RestoreWhitelistIP(ip.ID)
		if restoreErr != nil {
			return errors.Join(err, restoreErr)
		}
		return err
	}
	return nil
}

// syncEnforcedWhitelist sends the whole whitelist to the F5 address list of an
// enforced whitelist. During the learning period the address list does not
// exist yet; it is created from the stored whitelist when the period ends.
func (u *usecase) syncEnforcedWhitelist(c *gin.Context, profile model.SecurityProfile) error {
	if profile.WhitelistState != model.WhitelistStateEnforced {
		return nil
	}
	if profile.F5AddressListFullPath == "" {
		return fmt.Errorf("security profile %s has no F5 address list", profile.Name)
	}
	ips, err := u.repo.ListWhitelistAddresses(profile.ID)
	if err != nil {
		return err
	}
	return u.syncF5AddressList(c, profile.F5AddressListFullPath, ips)
}

func (u *usecase) userWhitelistAudit(c *gin.Context, profile model.SecurityProfile, method string, err error, message string) {
	entry := model.Auditlog{
		UserID:         middleware.GetUserID(c),
		OrganizationID: profile.OrganizationID,
		ProjectID:      profile.ProjectID,
		IPAddress:      helper.GetIP(c),
		ServiceID:      profile.ID,
		ServiceType:    constant.AuditServiceTypeDekaWaf,
		ServiceName:    constant.AuditServiceNameWhitelistIP,
		MethodName:     method,
	}
	if err != nil {
		go u.auditlogRepo.ErrorToLog(entry, "Error "+method, err.Error())
		return
	}
	go u.auditlogRepo.InfoToLog(entry, method, message)
}
