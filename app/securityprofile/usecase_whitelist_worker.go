package securityprofile

import (
	"ai-dekawaf/app/websocket"
	"ai-dekawaf/config"
	"ai-dekawaf/constant"
	"ai-dekawaf/helper"
	"ai-dekawaf/model"
	"ai-dekawaf/request"
	"ai-dekawaf/response"
	"context"
	"fmt"
	"log"
	"net/netip"
	"strings"
	"time"
)

const (
	// whitelistLockKey is the Postgres advisory lock that lets one instance of
	// the service run the whitelist worker at a time.
	whitelistLockKey = 0x64656b6177616631 // "dekawaf1"
	// asmEventPageSize is the number of logged requests read per F5 call.
	asmEventPageSize = 500
	// maxASMEventPages bounds one poll of a profile, so a flood of requests
	// cannot keep the worker on one profile.
	maxASMEventPages = 40
	// whitelistRoundTimeout bounds one round of the worker.
	whitelistRoundTimeout = 4 * time.Minute

	// asmStatusBlocked is the status of a logged request ASM blocked.
	asmStatusBlocked = "blocked"

	firewallRuleAllow = "allow_whitelist"
	firewallRuleDeny  = "default_deny"
)

// RunWhitelistWorker records the IPs that access profiles in their learning
// period and enforces each whitelist when its learning period ends (SRS
// FR-DWAF-0035). It runs until ctx is done.
func (u *usecase) RunWhitelistWorker(ctx context.Context) {
	ticker := time.NewTicker(config.WhitelistPollInterval())
	defer ticker.Stop()
	for {
		u.runWhitelistRound(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (u *usecase) runWhitelistRound(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, whitelistRoundTimeout)
	defer cancel()
	_, err := u.repo.RunExclusive(ctx, whitelistLockKey, func() {
		u.processLearningProfiles(ctx, time.Now())
	})
	if err != nil {
		log.Printf("whitelist worker: %v", err)
	}
}

func (u *usecase) processLearningProfiles(ctx context.Context, now time.Time) {
	profiles, err := u.repo.ListLearningProfiles()
	if err != nil {
		log.Printf("whitelist worker: list learning profiles: %v", err)
		return
	}
	for _, profile := range profiles {
		if ctx.Err() != nil {
			return
		}
		profile, err = u.learnWhitelistIPs(ctx, profile, now)
		if err != nil {
			log.Printf("whitelist worker: learn IPs of %s: %v", profile.Name, err)
			continue
		}
		if profile.LearningEndsAt != nil && !now.Before(*profile.LearningEndsAt) {
			u.endLearningPeriod(ctx, profile)
		}
	}
}

// learnWhitelistIPs adds the client IPs of the requests F5 logged for the
// profile's virtual server since the last poll. The first logged request starts
// the learning period.
func (u *usecase) learnWhitelistIPs(ctx context.Context, profile model.SecurityProfile, now time.Time) (model.SecurityProfile, error) {
	since := ""
	if profile.LastPolledAt != nil {
		since = profile.LastPolledAt.UTC().Format(time.RFC3339)
	}
	ips, latest, err := u.readClientIPs(ctx, profile.F5VirtualServerFullPath, since)
	if err != nil {
		return profile, err
	}
	// The period starts with the first request, even when its IP is already on
	// the whitelist: an IP a Super Admin added or deleted, or one a range covers.
	seen := len(ips) > 0
	if seen {
		whitelisted, listErr := u.repo.ListWhitelistAddresses(profile.ID)
		if listErr != nil {
			return profile, listErr
		}
		ips = withoutCoveredIPs(ips, whitelisted)
	}
	added, err := u.repo.LearnWhitelistIPs(profile.ID, ips)
	if err != nil {
		return profile, err
	}

	fields := map[string]interface{}{}
	if latest != nil {
		fields["last_polled_at"] = *latest
		profile.LastPolledAt = latest
	}
	if seen && profile.LearningStartedAt == nil {
		endsAt := now.Add(config.LearningPeriod())
		fields["learning_started_at"] = now
		fields["learning_ends_at"] = endsAt
		profile.LearningStartedAt = &now
		profile.LearningEndsAt = &endsAt
		u.whitelistAudit(profile, constant.AuditMethodStartWhitelistLearning, false,
			fmt.Sprintf("Security Profile %s received its first request; the whitelist is enforced on %s",
				profile.Name, endsAt.UTC().Format(time.RFC3339)))
	}
	if added > 0 {
		u.whitelistAudit(profile, constant.AuditMethodLearnWhitelistIP, false,
			fmt.Sprintf("Security Profile %s learned %d new IP(s)", profile.Name, added))
	}
	if len(fields) == 0 {
		return profile, nil
	}
	return profile, u.repo.UpdateWhitelistFields(profile.ID, fields)
}

// readClientIPs returns the distinct client IPs F5 logged for a virtual server
// at or after since (all logged requests when since is empty), and the time of
// the latest logged request read, or nil when none was found. Requests ASM
// blocked are left out, so an attacker's IP is never learned; a visitor blocked
// by mistake is added by a Super Admin with Smart Resolve. Requests are read
// oldest first, so a poll cut short continues from where it stopped.
func (u *usecase) readClientIPs(ctx context.Context, virtualServer, since string) ([]string, *time.Time, error) {
	seen := map[string]bool{}
	ips := []string{}
	var latest *time.Time
	for page := 0; page < maxASMEventPages; page++ {
		events, err := helper.LogF5Request("ListASMEventRequests", func() (response.F5ListASMEventRequests, error) {
			return u.f5Repo.ListASMEventRequests(ctx, request.F5ASMEventQuery{
				VirtualServerName: virtualServer,
				Since:             since,
				ExcludeBlocked:    true,
				Top:               asmEventPageSize,
				Skip:              page * asmEventPageSize,
			})
		})
		if err != nil {
			return nil, nil, err
		}
		for _, event := range events.Items {
			// F5 ignores filters it does not understand, so the virtual
			// server and the status are checked again here.
			if event.VirtualServerName != virtualServer || event.RequestStatus == asmStatusBlocked {
				continue
			}
			ip, ok := normalizeIP(event.ClientIP)
			if ok && !seen[ip] {
				seen[ip] = true
				ips = append(ips, ip)
			}
			at, err := time.Parse(time.RFC3339, event.RequestDatetime)
			if err == nil && (latest == nil || at.After(*latest)) {
				latest = &at
			}
		}
		if len(events.Items) < asmEventPageSize {
			return ips, latest, nil
		}
	}
	log.Printf("whitelist worker: %s logged more than %d requests since %q; the rest is read next round",
		virtualServer, maxASMEventPages*asmEventPageSize, since)
	// The next round reads from latest again ("ge"). If every request read was
	// logged in the second of since, that round would read the same requests,
	// so it starts one second later instead.
	if latest != nil && latest.UTC().Format(time.RFC3339) == since {
		next := latest.Add(time.Second)
		latest = &next
	}
	return ips, latest, nil
}

// normalizeIP returns the canonical form of an IPv4 or IPv6 address, so the
// same address is stored once. F5 may add a route domain ("10.0.0.1%2").
func normalizeIP(value string) (string, bool) {
	value, _, _ = strings.Cut(strings.TrimSpace(value), "%")
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return "", false
	}
	return addr.Unmap().String(), true
}

// Narrowest prefixes a whitelisted CIDR range may have: a wider range lets so
// many IPs in that the whitelist barely protects the domain.
const (
	minWhitelistPrefixIPv4 = 16
	minWhitelistPrefixIPv6 = 48
)

// normalizeWhitelistAddress returns the canonical form of an IP address or
// CIDR range a Super Admin whitelists. A range is stored as its network
// address, so 10.0.0.5/24 becomes 10.0.0.0/24, and a range of one address as
// that IP.
func normalizeWhitelistAddress(value string) (string, error) {
	value = strings.TrimSpace(value)
	if !strings.Contains(value, "/") {
		ip, ok := normalizeIP(value)
		if !ok {
			return "", constant.ErrInvalidWhitelistAddress
		}
		return ip, nil
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return "", constant.ErrInvalidWhitelistAddress
	}
	addr, bits := prefix.Addr(), prefix.Bits()
	if addr.Is4In6() {
		if bits < 96 {
			return "", constant.ErrInvalidWhitelistAddress
		}
		addr, bits = addr.Unmap(), bits-96
	}
	minBits := minWhitelistPrefixIPv6
	if addr.Is4() {
		minBits = minWhitelistPrefixIPv4
	}
	if bits < minBits {
		return "", constant.ErrWhitelistRangeTooWide
	}
	if bits == addr.BitLen() {
		return addr.String(), nil
	}
	return netip.PrefixFrom(addr, bits).Masked().String(), nil
}

// withoutCoveredIPs leaves out the IPs that a whitelisted CIDR range already
// lets in, so the learning period does not fill the whitelist with them.
func withoutCoveredIPs(ips, whitelisted []string) []string {
	var ranges []netip.Prefix
	for _, address := range whitelisted {
		prefix, err := netip.ParsePrefix(address)
		if err == nil {
			ranges = append(ranges, prefix)
		}
	}
	if len(ranges) == 0 {
		return ips
	}
	result := make([]string, 0, len(ips))
	for _, ip := range ips {
		addr, err := netip.ParseAddr(ip)
		covered := false
		for _, prefix := range ranges {
			if err == nil && prefix.Contains(addr) {
				covered = true
				break
			}
		}
		if !covered {
			result = append(result, ip)
		}
	}
	return result
}

// endLearningPeriod enforces the whitelist of a profile whose learning period
// has ended. An empty whitelist is not enforced, because the firewall policy
// would then block every visitor: the profile stays in its learning period and
// the period starts again with the next logged request.
func (u *usecase) endLearningPeriod(ctx context.Context, profile model.SecurityProfile) {
	count, err := u.repo.CountWhitelistIPs(profile.ID)
	if err != nil {
		log.Printf("whitelist worker: count IPs of %s: %v", profile.Name, err)
		return
	}
	if count == 0 {
		err = u.repo.UpdateWhitelistFields(profile.ID, map[string]interface{}{
			"learning_started_at": nil, "learning_ends_at": nil,
		})
		if err != nil {
			log.Printf("whitelist worker: restart learning of %s: %v", profile.Name, err)
			return
		}
		u.whitelistAudit(profile, constant.AuditMethodEnforceWhitelist, true,
			fmt.Sprintf("Security Profile %s whitelist was not enforced because it is empty; "+
				"the learning period starts again with the next logged request", profile.Name))
		return
	}

	claimed, err := u.repo.ClaimProfile(profile.ID)
	if err != nil || !claimed {
		// Another operation is running on the profile; try again next round.
		return
	}
	// A Super Admin may have disabled the whitelist since the profile was
	// listed, so it is read again now that no one else can change it.
	current, err := u.repo.GetByID(profile.ID)
	if err != nil || current.WhitelistState != model.WhitelistStateLearning {
		statusErr := u.repo.SetStatus(profile.ID, model.SecurityProfileStatusActive)
		if statusErr != nil {
			log.Printf("whitelist worker: set %s active: %v", profile.Name, statusErr)
		}
		return
	}
	profile = current
	err = u.enforceWhitelist(ctx, &profile)
	statusErr := u.repo.SetStatus(profile.ID, model.SecurityProfileStatusActive)
	if statusErr != nil {
		log.Printf("whitelist worker: set %s active: %v", profile.Name, statusErr)
	}
	message := map[string]string{
		"security_profile_id":   profile.ID,
		"security_profile_name": profile.Name,
		"action":                "enforce_whitelist",
		"status":                "success",
	}
	if err != nil {
		message["status"] = "failed"
		message["error"] = err.Error()
		u.whitelistAudit(profile, constant.AuditMethodEnforceWhitelist, true,
			fmt.Sprintf("Security Profile %s whitelist could not be enforced and is retried: %v", profile.Name, err))
	} else {
		u.whitelistAudit(profile, constant.AuditMethodEnforceWhitelist, false,
			fmt.Sprintf("Security Profile %s whitelist is enforced with %d IP(s)", profile.Name, count))
	}
	websocket.SendWebsocketMessage(profile.ProjectID, message)
}

// enforceWhitelist creates the address list and firewall policy, enforces the
// policy on the virtual server and removes the learning log profile (WI V2.0
// D.3). Each created path is saved at once, so a failed round resumes where it
// stopped.
func (u *usecase) enforceWhitelist(ctx context.Context, profile *model.SecurityProfile) error {
	addresses, err := u.repo.ListWhitelistAddresses(profile.ID)
	if err != nil {
		return err
	}
	err = u.ensureF5AddressList(ctx, profile, addresses)
	if err != nil {
		return err
	}
	err = u.ensureF5FirewallPolicy(ctx, profile)
	if err != nil {
		return err
	}

	vs, err := helper.LogF5Request("GetVS", func() (response.F5VS, error) {
		return u.f5Repo.GetVS(ctx, profile.F5VirtualServerFullPath)
	})
	if err != nil {
		return err
	}
	// The learning period is over, so F5 no longer needs to log every request.
	logProfiles := helper.WithoutF5LogProfile(vs.SecurityLogProfiles, config.LearningLogProfile())
	_, err = helper.LogF5Request("EnforceFirewallPolicy", func() (response.F5VS, error) {
		return u.f5Repo.PatchVSSecurity(ctx, profile.F5VirtualServerFullPath, request.F5PatchVSSecurity{
			SecurityLogProfiles: logProfiles,
			FwEnforcedPolicy:    profile.F5FirewallPolicyFullPath,
		})
	})
	if err != nil {
		return err
	}
	profile.WhitelistState = model.WhitelistStateEnforced
	return u.repo.UpdateWhitelistFields(profile.ID, map[string]interface{}{
		"whitelist_state": model.WhitelistStateEnforced,
	})
}

func whitelistF5Name(prefix, profileName string) string {
	return fmt.Sprintf("%s-%s", prefix, helper.Slugify(profileName))
}

func f5Addresses(ips []string) []request.F5AddressListAddress {
	addresses := make([]request.F5AddressListAddress, 0, len(ips))
	for _, ip := range ips {
		addresses = append(addresses, request.F5AddressListAddress{Name: ip})
	}
	return addresses
}

// ensureF5AddressList creates the address list, or, when it exists from an
// earlier round, sets its addresses.
func (u *usecase) ensureF5AddressList(ctx context.Context, profile *model.SecurityProfile, ips []string) error {
	if profile.F5AddressListFullPath != "" {
		return u.syncF5AddressList(ctx, profile.F5AddressListFullPath, ips)
	}
	name := whitelistF5Name("AL", profile.Name)
	created, err := helper.LogF5Request("CreateAddressList", func() (response.F5AddressList, error) {
		return u.f5Repo.CreateAddressList(ctx, request.F5CreateAddressList{
			Name: name, Partition: "Common", Addresses: f5Addresses(ips),
		})
	})
	fullPath := created.FullPath
	if err != nil {
		// A round that stopped before saving the path leaves the list on F5.
		fullPath = "/Common/" + name
		syncErr := u.syncF5AddressList(ctx, fullPath, ips)
		if syncErr != nil {
			return err
		}
	}
	profile.F5AddressListFullPath = fullPath
	return u.repo.UpdateWhitelistFields(profile.ID, map[string]interface{}{"f5_address_list_full_path": fullPath})
}

func (u *usecase) syncF5AddressList(ctx context.Context, fullPath string, ips []string) error {
	_, err := helper.LogF5Request("UpdateAddressList", func() (response.F5AddressList, error) {
		return u.f5Repo.UpdateAddressList(ctx, fullPath, request.F5UpdateAddressList{Addresses: f5Addresses(ips)})
	})
	return err
}

// ensureF5FirewallPolicy creates the firewall policy: whitelisted IPs are
// accepted and every other IP is dropped. F5 evaluates the rules in order.
func (u *usecase) ensureF5FirewallPolicy(ctx context.Context, profile *model.SecurityProfile) error {
	if profile.F5FirewallPolicyFullPath != "" {
		return nil
	}
	name := whitelistF5Name("FW", profile.Name)
	created, err := helper.LogF5Request("CreateFirewallPolicy", func() (response.F5FirewallPolicy, error) {
		return u.f5Repo.CreateFirewallPolicy(ctx, request.F5CreateFirewallPolicy{
			Name:      name,
			Partition: "Common",
			Rules: []request.F5FirewallRule{
				{
					Name:       firewallRuleAllow,
					Action:     "accept",
					PlaceAfter: request.F5FirewallRuleLast,
					Source:     &request.F5FirewallRuleSource{AddressLists: []string{profile.F5AddressListFullPath}},
				},
				// F5 takes "last" for one rule per request only.
				{Name: firewallRuleDeny, Action: "drop", PlaceAfter: firewallRuleAllow},
			},
		})
	})
	if err != nil {
		return err
	}
	fullPath := created.FullPath
	if fullPath == "" {
		fullPath = "/Common/" + name
	}
	profile.F5FirewallPolicyFullPath = fullPath
	return u.repo.UpdateWhitelistFields(profile.ID, map[string]interface{}{"f5_firewall_policy_full_path": fullPath})
}

// whitelistAudit writes an audit entry of the whitelist worker, which runs
// without a signed-in user.
func (u *usecase) whitelistAudit(profile model.SecurityProfile, method string, failed bool, message string) {
	entry := model.Auditlog{
		UserID:         constant.AuditSystemUserID,
		OrganizationID: profile.OrganizationID,
		ProjectID:      profile.ProjectID,
		IPAddress:      "system",
		ServiceID:      profile.ID,
		ServiceType:    constant.AuditServiceTypeDekaWaf,
		ServiceName:    constant.AuditServiceNameWhitelistIP,
		MethodName:     method,
	}
	var err error
	if failed {
		err = u.auditlogRepo.ErrorToLog(entry, method, message)
	} else {
		err = u.auditlogRepo.InfoToLog(entry, method, message)
	}
	if err != nil {
		log.Printf("whitelist audit log: %v", err)
	}
}
