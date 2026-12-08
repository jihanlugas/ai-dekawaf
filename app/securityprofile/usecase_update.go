package securityprofile

import (
	"ai-dekawaf/app/websocket"
	"ai-dekawaf/constant"
	"ai-dekawaf/helper"
	"ai-dekawaf/middleware"
	"ai-dekawaf/model"
	"ai-dekawaf/request"
	"ai-dekawaf/response"
	"errors"
	"fmt"
	"time"

	"github.com/gin-gonic/gin"
)

// applyPolicyPollInterval and applyPolicyTimeout bound how long an update waits
// for F5 to finish applying a security policy. They are variables so tests can
// shorten them.
var (
	applyPolicyPollInterval = 2 * time.Second
	applyPolicyTimeout      = 5 * time.Minute
)

// Final states of an F5 ASM apply-policy task.
const (
	applyPolicyCompleted = "COMPLETED"
	applyPolicyFailure   = "FAILURE"
)

// UpdateSecurityProfile saves the new description. When the enforcement mode
// changes it also changes the F5 security policy asynchronously: the profile
// stays pending until F5 finishes, the outcome is sent over the websocket, and
// processing is true. Without an F5 change the update finishes before returning.
func (u *usecase) UpdateSecurityProfile(c *gin.Context, id string, req request.UpdateSecurityProfile) (processing bool, err error) {
	profile, err := u.repo.GetByID(id)
	if err != nil {
		return false, err
	}
	if err = u.authorizeProject(c, profile.ProjectID, true); err != nil {
		return false, err
	}
	// A running operation saves the whole profile when it finishes, which would
	// overwrite this update, so reject it even when F5 is not touched.
	if profile.Status == model.SecurityProfileStatusPending {
		return false, constant.ErrSecurityProfilePending
	}
	modeChanged := profile.EnforcementMode != req.EnforcementMode
	if modeChanged && profile.F5PolicyID == "" {
		return false, fmt.Errorf(constant.ErrMissingF5Policy)
	}
	project, err := u.projectRepo.GetByID(profile.ProjectID)
	if err != nil {
		return false, err
	}
	audit := model.Auditlog{
		UserID: middleware.GetUserID(c), OrganizationID: project.OrganizationID, ProjectID: project.ID,
		IPAddress: helper.GetIP(c), ServiceType: constant.AuditServiceTypeDekaWaf, ServiceName: constant.AuditServiceNameSecurityProfile,
		MethodName: constant.AuditMethodUpdateSecurityProfile,
	}

	previousStatus := profile.Status
	profile.Description = req.Description
	if modeChanged {
		profile.Status = model.SecurityProfileStatusPending
	}
	if err = u.repo.Save(profile); err != nil {
		go u.auditlogRepo.ErrorToLog(audit, constant.AuditMethodUpdateSecurityProfile, fmt.Sprintf("Failed to update Security Profile %s: %s", profile.Name, err.Error()))
		return false, err
	}
	if !modeChanged {
		go u.auditlogRepo.InfoToLog(audit, constant.AuditMethodUpdateSecurityProfile, fmt.Sprintf("Security Profile %s updated successfully", profile.Name))
		return false, nil
	}

	go u.finishUpdateSecurityProfile(detachedContext(c), profile, req.EnforcementMode, previousStatus, project, audit)
	go u.auditlogRepo.InfoToLog(audit, constant.AuditMethodUpdateSecurityProfile, fmt.Sprintf("Security Profile %s is being updated", profile.Name))
	return true, nil
}

// finishUpdateSecurityProfile changes the enforcement mode on F5, saves the
// result and records the outcome. It runs asynchronously after
// UpdateSecurityProfile returns, only when the enforcement mode changed.
//
// The profile returns to the status it had before the update whether or not F5
// succeeded: a failed enforcement mode change is rolled back, so the policy keeps
// enforcing the old mode and the profile keeps working.
func (u *usecase) finishUpdateSecurityProfile(
	ctx *gin.Context,
	profile model.SecurityProfile,
	enforcementMode string,
	previousStatus model.SecurityProfileStatus,
	project model.Project,
	audit model.Auditlog,
) {
	updateErr := u.updateF5EnforcementMode(ctx, profile.F5PolicyID, profile.EnforcementMode, enforcementMode)
	if updateErr == nil {
		profile.EnforcementMode = enforcementMode
	}
	profile.Status = previousStatus
	if saveErr := u.repo.Save(profile); saveErr != nil {
		updateErr = errors.Join(updateErr, fmt.Errorf("save security profile: %w", saveErr))
	}

	message := map[string]string{
		"security_profile_id": profile.ID, "security_profile_name": profile.Name,
		"action": "update_security_profile",
	}
	if updateErr != nil {
		message["status"], message["error"] = "failed", updateErr.Error()
		go u.auditlogRepo.ErrorToLog(audit, constant.AuditMethodUpdateSecurityProfile, fmt.Sprintf("Failed to update Security Profile %s: %s", profile.Name, updateErr.Error()))
	} else {
		message["status"] = "success"
		go u.auditlogRepo.InfoToLog(audit, constant.AuditMethodUpdateSecurityProfile, fmt.Sprintf("Security Profile %s updated successfully", profile.Name))
	}
	websocket.SendWebsocketMessage(project.ID, message)
}

// updateF5EnforcementMode sets the enforcement mode of the policy and applies the
// policy, because ASM only enforces policy changes after an apply. If the apply
// fails, the mode is set back so the policy configuration matches what is enforced.
func (u *usecase) updateF5EnforcementMode(c *gin.Context, policyID, oldMode, newMode string) error {
	policy, err := helper.LogF5Request("UpdatePolicyEnforcementMode", func() (response.F5GetSecurityPolicy, error) {
		return u.f5Repo.UpdatePolicyEnforcementMode(c, policyID, request.F5UpdatePolicyEnforcementMode{EnforcementMode: newMode})
	})
	if err != nil {
		return err
	}
	err = u.applyF5Policy(c, policyID, policy.SelfLink)
	if err == nil {
		return nil
	}
	_, rollbackErr := helper.LogF5Request("RollbackPolicyEnforcementMode", func() (response.F5GetSecurityPolicy, error) {
		return u.f5Repo.UpdatePolicyEnforcementMode(c, policyID, request.F5UpdatePolicyEnforcementMode{EnforcementMode: oldMode})
	})
	if rollbackErr != nil {
		err = errors.Join(err, fmt.Errorf("roll back enforcement mode to %s: %w", oldMode, rollbackErr))
	}
	return err
}

// applyF5Policy starts an apply-policy task and polls it until F5 reports
// COMPLETED or FAILURE, or applyPolicyTimeout passes.
func (u *usecase) applyF5Policy(c *gin.Context, policyID, selfLink string) error {
	link := selfLink
	if link == "" {
		link = "https://localhost/mgmt/tm/asm/policies/" + policyID
	}
	task, err := helper.LogF5Request("ApplyPolicy", func() (response.F5ApplyPolicy, error) {
		return u.f5Repo.ApplyPolicy(c, request.F5ApplyPolicy{PolicyReference: request.PolicyReference{Link: &link}})
	})
	if err != nil {
		return err
	}
	if task.ID == "" {
		return fmt.Errorf(constant.ErrApplyPolicyFailed, policyID, "F5 returned no task ID")
	}

	deadline := time.Now().Add(applyPolicyTimeout)
	for {
		switch task.Status {
		case applyPolicyCompleted:
			return nil
		case applyPolicyFailure:
			reason := task.Result.Message
			if reason == "" {
				reason = task.Status
			}
			return fmt.Errorf(constant.ErrApplyPolicyFailed, policyID, reason)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf(constant.ErrApplyPolicyTimeout, policyID, applyPolicyTimeout, task.Status)
		}
		time.Sleep(applyPolicyPollInterval)
		taskID := task.ID
		task, err = u.f5Repo.GetApplyPolicyTask(c, taskID)
		if err != nil {
			return err
		}
		if task.ID == "" {
			task.ID = taskID
		}
	}
}
