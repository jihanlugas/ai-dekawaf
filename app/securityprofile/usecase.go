package securityprofile

import (
	"ai-dekawaf/app/auditlog"
	"ai-dekawaf/app/f5"
	"ai-dekawaf/app/permission"
	"ai-dekawaf/app/project"
	"ai-dekawaf/app/websocket"
	"ai-dekawaf/constant"
	"ai-dekawaf/helper"
	"ai-dekawaf/middleware"
	"ai-dekawaf/model"
	"ai-dekawaf/request"
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/gin-gonic/gin"
)

type Usecase interface {
	PageSecurityProfile(c *gin.Context, req request.PageSecurityProfile) (mSecurityProfiles []model.SecurityProfile, count int64, err error)
	CreateSecurityProfile(c *gin.Context, req request.CreateSecurityProfile) (err error)
	UpdateSecurityProfileCertificate(c *gin.Context, id string, req request.UpdateSecurityProfileCertificate) error
	UpdateSecurityProfile(c *gin.Context, id string, req request.UpdateSecurityProfile) (processing bool, err error)
	GetSecurityProfile(c *gin.Context, id string) (mSecurityProfile model.SecurityProfile, err error)
	DeleteSecurityProfile(c *gin.Context, id string) (err error)
	WhitelistUsecase
}

type usecase struct {
	repo              Repository
	auditlogRepo      auditlog.Repository
	f5Repo            f5.Repository
	projectRepo       project.Repository
	permissionUsecase permission.Usecase
}

func NewUsecase(repo Repository, auditlogRepo auditlog.Repository, f5Repo f5.Repository, projectRepo project.Repository, permissionUsecase permission.Usecase) Usecase {
	return &usecase{
		repo:              repo,
		auditlogRepo:      auditlogRepo,
		f5Repo:            f5Repo,
		projectRepo:       projectRepo,
		permissionUsecase: permissionUsecase,
	}
}

func (u *usecase) PageSecurityProfile(c *gin.Context, req request.PageSecurityProfile) (mSecurityProfiles []model.SecurityProfile, count int64, err error) {
	err = u.authorizeProject(c, req.ProjectID, false)
	if err != nil {
		return nil, 0, err
	}

	return u.repo.Page(req)
}

func (u *usecase) GetSecurityProfile(c *gin.Context, id string) (mSecurityProfile model.SecurityProfile, err error) {
	mSecurityProfile, err = u.repo.GetByID(id)
	if err != nil {
		return mSecurityProfile, err
	}

	err = u.authorizeProject(c, mSecurityProfile.ProjectID, true)
	if err != nil {
		return mSecurityProfile, err
	}

	return mSecurityProfile, nil
}

func (u *usecase) CreateSecurityProfile(c *gin.Context, req request.CreateSecurityProfile) (err error) {
	userID := middleware.GetUserID(c)

	err = u.authorizeProject(c, req.ProjectID, true)
	if err != nil {
		return err
	}

	err = validateCertificateFiles(req.CertificateFile, req.KeyFile, req.ChainFile)
	if err != nil {
		return err
	}

	mProject, err := u.projectRepo.GetByID(req.ProjectID)
	if err != nil {
		return err
	}

	files, err := copyCertificateFiles(request.UpdateSecurityProfileCertificate{
		CertificateFile: req.CertificateFile,
		KeyFile:         req.KeyFile,
		ChainFile:       req.ChainFile,
	})
	if err != nil {
		return err
	}
	req.CertificateFile, req.KeyFile, req.ChainFile = files.CertificateFile, files.KeyFile, files.ChainFile

	mLog := model.Auditlog{
		UserID:         userID,
		OrganizationID: mProject.OrganizationID,
		ProjectID:      mProject.ID,
		IPAddress:      helper.GetIP(c),
		ServiceType:    constant.AuditServiceTypeDekaWaf,
		ServiceName:    constant.AuditServiceNameSecurityProfile,
		MethodName:     constant.AuditMethodCreateSecurityProfile,
	}

	mSecurityProfile := model.SecurityProfile{
		ID:              helper.GetUniqueID(),
		OrganizationID:  mProject.OrganizationID,
		ProjectID:       req.ProjectID,
		Name:            req.Name,
		Description:     req.Description,
		Domain:          req.Domain,
		NodeName:        f5NodeName(req.Name),
		NodeAddress:     req.Node,
		PoolName:        f5PoolName(req.Name),
		Destination:     req.Destination,
		EnforcementMode: req.EnforcementMode,
		BotProtection:   req.BotProtection,
		Status:          model.SecurityProfileStatusPending,
		WhitelistState:  model.WhitelistStateNone,
		CreatedAt:       time.Now(),
	}
	err = u.repo.Create(mSecurityProfile)
	if err != nil {
		go u.auditlogRepo.ErrorToLog(mLog, "Error Create Security Profile", err.Error())
		return err
	}

	go u.finishCreateSecurityProfile(detachedContext(c), req, mSecurityProfile, mProject, mLog)

	go u.auditlogRepo.InfoToLog(mLog, constant.AuditMethodCreateSecurityProfile, fmt.Sprintf("Security Profile %s is being processed", mSecurityProfile.Name))

	return nil
}

func (u *usecase) DeleteSecurityProfile(c *gin.Context, id string) (err error) {
	userID := middleware.GetUserID(c)

	mSecurityProfile, err := u.repo.GetByID(id)
	if err != nil {
		return err
	}

	err = u.authorizeProject(c, mSecurityProfile.ProjectID, true)
	if err != nil {
		return err
	}

	mProject, err := u.projectRepo.GetByID(mSecurityProfile.ProjectID)
	if err != nil {
		return err
	}

	mLog := model.Auditlog{
		UserID:         userID,
		OrganizationID: mProject.OrganizationID,
		ProjectID:      mProject.ID,
		IPAddress:      helper.GetIP(c),
		ServiceType:    constant.AuditServiceTypeDekaWaf,
		ServiceName:    constant.AuditServiceNameSecurityProfile,
		MethodName:     constant.AuditMethodDeleteSecurityProfile,
	}

	mSecurityProfile.Status = model.SecurityProfileStatusPending
	err = u.repo.Save(mSecurityProfile)
	if err != nil {
		go u.auditlogRepo.ErrorToLog(mLog, constant.AuditMethodDeleteSecurityProfile, fmt.Sprintf("Failed to update Security Profile %s", mSecurityProfile.Name))
		return err
	}

	go u.finishDeleteSecurityProfile(detachedContext(c), mSecurityProfile, mProject, mLog)

	go u.auditlogRepo.InfoToLog(mLog, constant.AuditMethodDeleteSecurityProfile, fmt.Sprintf("Security Profile %s is being deleted", mSecurityProfile.Name))

	return nil
}

func (u *usecase) UpdateSecurityProfileCertificate(c *gin.Context, id string, req request.UpdateSecurityProfileCertificate) error {
	profile, err := u.repo.GetByID(id)
	if err != nil {
		return err
	}
	if err = u.authorizeProject(c, profile.ProjectID, true); err != nil {
		return err
	}
	// Like UpdateSecurityProfile: both updates finish asynchronously and save the
	// whole profile they loaded, so running them together would let the slower one
	// overwrite the other's result.
	if profile.Status == model.SecurityProfileStatusPending {
		return constant.ErrSecurityProfilePending
	}
	if profile.F5ClientSSLFullPath == "" {
		return fmt.Errorf(constant.ErrMissingF5ClientSSLProfile)
	}
	if err = validateCertificateFiles(req.CertificateFile, req.KeyFile, req.ChainFile); err != nil {
		return err
	}
	project, err := u.projectRepo.GetByID(profile.ProjectID)
	if err != nil {
		return err
	}
	req, err = copyCertificateFiles(req)
	if err != nil {
		return err
	}
	audit := model.Auditlog{
		UserID: middleware.GetUserID(c), OrganizationID: project.OrganizationID, ProjectID: project.ID,
		IPAddress: helper.GetIP(c), ServiceType: constant.AuditServiceTypeDekaWaf, ServiceName: constant.AuditServiceNameSecurityProfile,
		MethodName: constant.AuditMethodUpdateSecurityProfileCertificate,
	}
	profile.Status = model.SecurityProfileStatusPending
	if err = u.repo.Save(profile); err != nil {
		return err
	}

	go u.finishUpdateSecurityProfileCertificate(detachedContext(c), profile, req, project, audit)
	go u.auditlogRepo.InfoToLog(audit, constant.AuditMethodUpdateSecurityProfileCertificate, fmt.Sprintf("Security Profile %s certificate is being updated", profile.Name))
	return nil
}

// detachedContext returns a copy of c that stays valid after the handler returns:
// gin reuses c, and c.Request is cancelled when the request ends.
func detachedContext(c *gin.Context) *gin.Context {
	ctx := c.Copy()
	ctx.Request = c.Request.Clone(context.Background())
	return ctx
}

// finishCreateSecurityProfile creates the F5 resources for a new profile and
// records the outcome. It runs asynchronously after CreateSecurityProfile returns.
func (u *usecase) finishCreateSecurityProfile(
	ctx *gin.Context,
	req request.CreateSecurityProfile,
	mSecurityProfile model.SecurityProfile,
	mProject model.Project,
	mLog model.Auditlog,
) {
	mSecurityProfile, err := u.createF5SecurityProfile(ctx, req, mSecurityProfile)
	if err != nil {
		mSecurityProfile.Status = model.SecurityProfileStatusInactive
		websocket.SendWebsocketMessage(mProject.ID, map[string]string{
			"security_profile_id":   mSecurityProfile.ID,
			"security_profile_name": mSecurityProfile.Name,
			"action":                "create_security_profile",
			"status":                "failed",
			"error":                 err.Error(),
		})
		go u.auditlogRepo.ErrorToLog(mLog, "Error Create Security Profile", err.Error())
	} else {
		mSecurityProfile.Status = model.SecurityProfileStatusActive
		websocket.SendWebsocketMessage(mProject.ID, map[string]string{
			"security_profile_id":   mSecurityProfile.ID,
			"security_profile_name": mSecurityProfile.Name,
			"action":                "create_security_profile",
			"status":                "success",
		})
		go u.auditlogRepo.InfoToLog(mLog, constant.AuditMethodCreateSecurityProfile, fmt.Sprintf("Security Profile %s created successfully", mSecurityProfile.Name))
	}

	err = u.repo.Save(mSecurityProfile)
	if err != nil {
		fmt.Printf("saveSecurityProfile %v\n", err)
	}
	// Save leaves the whitelist columns out, so the started learning period is
	// recorded separately.
	if mSecurityProfile.WhitelistState == model.WhitelistStateLearning {
		err = u.repo.SetWhitelistState(mSecurityProfile.ID, model.WhitelistStateLearning)
		if err != nil {
			go u.auditlogRepo.ErrorToLog(mLog, constant.AuditMethodStartWhitelistLearning, err.Error())
		}
	}
}

// finishDeleteSecurityProfile removes the F5 resources and the database row of a
// profile and records the outcome. It runs asynchronously after DeleteSecurityProfile returns.
func (u *usecase) finishDeleteSecurityProfile(
	ctx *gin.Context,
	mSecurityProfile model.SecurityProfile,
	mProject model.Project,
	mLog model.Auditlog,
) {
	err := u.deleteF5SecurityProfile(ctx, &mSecurityProfile)
	if err != nil {
		mSecurityProfile.Status = model.SecurityProfileStatusInactive
		saveErr := u.repo.Save(mSecurityProfile)
		if saveErr != nil {
			fmt.Printf("saveSecurityProfile %v\n", saveErr)
		}
		websocket.SendWebsocketMessage(mProject.ID, map[string]string{
			"security_profile_id":   mSecurityProfile.ID,
			"security_profile_name": mSecurityProfile.Name,
			"action":                "delete_security_profile",
			"status":                "failed",
			"error":                 err.Error(),
		})
		go u.auditlogRepo.ErrorToLog(mLog, constant.AuditMethodDeleteSecurityProfile, fmt.Sprintf("Failed to delete Security Profile resources %s: %s", mSecurityProfile.Name, err.Error()))
	} else {
		err = u.repo.DeleteByID(mSecurityProfile.ID)
		if err != nil {
			mSecurityProfile.Status = model.SecurityProfileStatusInactive
			saveErr := u.repo.Save(mSecurityProfile)
			if saveErr != nil {
				fmt.Printf("saveSecurityProfile %v\n", saveErr)
			}
			websocket.SendWebsocketMessage(mProject.ID, map[string]string{
				"security_profile_id":   mSecurityProfile.ID,
				"security_profile_name": mSecurityProfile.Name,
				"action":                "delete_security_profile",
				"status":                "failed",
				"error":                 fmt.Sprintf("Failed to delete from database: %s", err.Error()),
			})
			go u.auditlogRepo.ErrorToLog(mLog, constant.AuditMethodDeleteSecurityProfile, fmt.Sprintf("Failed to delete Security Profile from database %s: %s", mSecurityProfile.Name, err.Error()))
		} else {
			websocket.SendWebsocketMessage(mProject.ID, map[string]string{
				"security_profile_id":   mSecurityProfile.ID,
				"security_profile_name": mSecurityProfile.Name,
				"action":                "delete_security_profile",
				"status":                "success",
			})
			go u.auditlogRepo.InfoToLog(mLog, constant.AuditMethodDeleteSecurityProfile, fmt.Sprintf("Security Profile %s deleted successfully", mSecurityProfile.Name))
		}
	}
}

// finishUpdateSecurityProfileCertificate replaces the certificate on F5 and records
// the outcome. It runs asynchronously after UpdateSecurityProfileCertificate returns.
func (u *usecase) finishUpdateSecurityProfileCertificate(
	ctx *gin.Context,
	profile model.SecurityProfile,
	req request.UpdateSecurityProfileCertificate,
	project model.Project,
	audit model.Auditlog,
) {
	oldProfile := profile
	updated, updateErr := u.updateF5Certificate(ctx, profile, req)
	if updateErr != nil {
		updated.Status = model.SecurityProfileStatusInactive
	} else {
		updated.Status = model.SecurityProfileStatusActive
	}
	saveErr := u.repo.Save(updated)
	if saveErr != nil {
		updateErr = errors.Join(updateErr, fmt.Errorf(constant.ErrSaveCertificateProfile,
			updated.F5CertificatePath, updated.F5KeyPath, updated.F5ChainPath, saveErr))
	}
	// A failed save joins into updateErr, so cleanup only runs when both succeeded.
	if updateErr == nil {
		if cleanupErr := u.deleteCertificateResources(ctx, oldProfile); cleanupErr != nil {
			log.Printf("cleanup old security profile certificate resources: %v", cleanupErr)
			go u.auditlogRepo.ErrorToLog(audit, constant.AuditMethodUpdateSecurityProfileCertificate, cleanupErr.Error())
		}
	}
	message := map[string]string{
		"security_profile_id": profile.ID, "security_profile_name": profile.Name,
		"action": "update_security_profile_certificate",
	}
	if updateErr != nil {
		message["status"], message["error"] = "failed", updateErr.Error()
		go u.auditlogRepo.ErrorToLog(audit, constant.AuditMethodUpdateSecurityProfileCertificate, updateErr.Error())
	} else {
		message["status"] = "success"
		go u.auditlogRepo.InfoToLog(audit, constant.AuditMethodUpdateSecurityProfileCertificate, fmt.Sprintf("Security Profile %s certificate updated successfully", profile.Name))
	}
	websocket.SendWebsocketMessage(project.ID, message)
}
