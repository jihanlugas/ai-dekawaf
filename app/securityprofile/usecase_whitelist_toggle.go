package securityprofile

import (
	"ai-dekawaf/config"
	"ai-dekawaf/constant"
	"ai-dekawaf/helper"
	"ai-dekawaf/model"
	"ai-dekawaf/request"
	"ai-dekawaf/response"
	"context"
	"errors"
	"fmt"

	"github.com/gin-gonic/gin"
)

// DisableWhitelist turns the whitelist of a profile off, during its learning
// period or while it is enforced: every IP may access the domain again. The
// stored IPs are kept for EnableWhitelist.
func (u *usecase) DisableWhitelist(c *gin.Context, profileID string) (response.WhitelistStatus, error) {
	profile, err := u.whitelistProfile(c, profileID, true)
	if err != nil {
		return response.WhitelistStatus{}, err
	}
	err = u.withClaimedProfile(profile.ID, func(claimed *model.SecurityProfile) error {
		disableErr := u.disableWhitelist(c, claimed)
		profile = *claimed
		return disableErr
	})
	u.userWhitelistAudit(c, profile, constant.AuditMethodDisableWhitelist, err,
		fmt.Sprintf("Security Profile %s whitelist is disabled; every IP may access the domain", profile.Name))
	return response.WhitelistStatus{WhitelistState: profile.WhitelistState}, err
}

// EnableWhitelist enforces the stored whitelist of a disabled profile again.
func (u *usecase) EnableWhitelist(c *gin.Context, profileID string) (response.WhitelistStatus, error) {
	profile, err := u.whitelistProfile(c, profileID, true)
	if err != nil {
		return response.WhitelistStatus{}, err
	}
	var count int64
	err = u.withClaimedProfile(profile.ID, func(claimed *model.SecurityProfile) error {
		profile = *claimed
		if claimed.WhitelistState != model.WhitelistStateDisabled {
			return constant.ErrWhitelistNotDisabled
		}
		stored, countErr := u.repo.CountWhitelistIPs(claimed.ID)
		if countErr != nil {
			return countErr
		}
		if stored == 0 {
			return constant.ErrWhitelistEmpty
		}
		count = stored
		enforceErr := u.enforceWhitelist(c, claimed)
		profile = *claimed
		return enforceErr
	})
	u.userWhitelistAudit(c, profile, constant.AuditMethodEnableWhitelist, err,
		fmt.Sprintf("Security Profile %s whitelist is enforced again with %d IP(s)", profile.Name, count))
	return response.WhitelistStatus{WhitelistState: profile.WhitelistState}, err
}

// withClaimedProfile runs fn on the profile, reloaded after it was marked
// pending, so the whitelist worker and other operations wait for fn. The
// profile is active again afterwards, whatever fn returns.
func (u *usecase) withClaimedProfile(profileID string, fn func(profile *model.SecurityProfile) error) error {
	addressListMu.Lock()
	defer addressListMu.Unlock()

	claimed, err := u.repo.ClaimProfile(profileID)
	if err != nil {
		return err
	}
	if !claimed {
		return constant.ErrSecurityProfilePending
	}
	profile, err := u.repo.GetByID(profileID)
	if err == nil {
		err = fn(&profile)
	}
	statusErr := u.repo.SetStatus(profileID, model.SecurityProfileStatusActive)
	if statusErr != nil {
		return errors.Join(err, statusErr)
	}
	return err
}

// disableWhitelist removes the firewall policy and the learning log profile
// from the virtual server, then deletes the AFM objects. The state changes
// last, so a failed call leaves the whitelist as it was and can be repeated:
// every step is safe to run again.
func (u *usecase) disableWhitelist(ctx context.Context, profile *model.SecurityProfile) error {
	if profile.WhitelistState == model.WhitelistStateDisabled &&
		profile.F5FirewallPolicyFullPath == "" && profile.F5AddressListFullPath == "" {
		// A failed EnableWhitelist may have left AFM objects; those are
		// removed by disabling again.
		return constant.ErrWhitelistDisabled
	}

	vs, err := helper.LogF5Request("GetVS", func() (response.F5VS, error) {
		return u.f5Repo.GetVS(ctx, profile.F5VirtualServerFullPath)
	})
	if err != nil {
		return err
	}
	patch := request.F5PatchVSSecurity{
		SecurityLogProfiles: helper.WithoutF5LogProfile(vs.SecurityLogProfiles, config.LearningLogProfile()),
	}
	if profile.F5FirewallPolicyFullPath != "" {
		patch.FwEnforcedPolicy = request.F5NoFirewallPolicy
	}
	_, err = helper.LogF5Request("DisableFirewallPolicy", func() (response.F5VS, error) {
		return u.f5Repo.PatchVSSecurity(ctx, profile.F5VirtualServerFullPath, patch)
	})
	if err != nil {
		return err
	}

	// The firewall policy refers to the address list, so it goes first.
	err = deleteF5Resource("DeleteFirewallPolicy", profile.F5FirewallPolicyFullPath, func() error {
		return u.f5Repo.DeleteFirewallPolicy(ctx, profile.F5FirewallPolicyFullPath)
	})
	if err != nil {
		return err
	}
	profile.F5FirewallPolicyFullPath = ""
	err = u.repo.UpdateWhitelistFields(profile.ID, map[string]interface{}{"f5_firewall_policy_full_path": ""})
	if err != nil {
		return err
	}
	err = deleteF5Resource("DeleteAddressList", profile.F5AddressListFullPath, func() error {
		return u.f5Repo.DeleteAddressList(ctx, profile.F5AddressListFullPath)
	})
	if err != nil {
		return err
	}
	profile.F5AddressListFullPath = ""
	err = u.repo.UpdateWhitelistFields(profile.ID, map[string]interface{}{"f5_address_list_full_path": ""})
	if err != nil {
		return err
	}

	profile.WhitelistState = model.WhitelistStateDisabled
	profile.LearningStartedAt, profile.LearningEndsAt = nil, nil
	return u.repo.UpdateWhitelistFields(profile.ID, map[string]interface{}{
		"whitelist_state":     model.WhitelistStateDisabled,
		"learning_started_at": nil,
		"learning_ends_at":    nil,
	})
}
