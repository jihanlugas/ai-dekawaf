package securityprofile

import (
	"ai-dekawaf/app/f5"
	"ai-dekawaf/constant"
	"ai-dekawaf/model"
	"ai-dekawaf/response"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func (f *whitelistF5) DeleteFirewallPolicy(_ context.Context, path string) error {
	return f.record("DeleteFirewallPolicy", path)
}

func (f *whitelistF5) DeleteAddressList(_ context.Context, path string) error {
	return f.record("DeleteAddressList", path)
}

func enforcedWithPolicy(ips ...string) *whitelistRepo {
	repo := enforcedProfile(ips...)
	repo.profile.F5FirewallPolicyFullPath = "/Common/FW-shop-front"
	return repo
}

func disabledProfile(ips ...string) *whitelistRepo {
	profile := learningProfile()
	profile.WhitelistState = model.WhitelistStateDisabled
	return newWhitelistRepo(profile, ips...)
}

func checkCalls(t *testing.T, got, want []string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("F5 calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestDisableEnforcedWhitelist(t *testing.T) {
	t.Setenv("F5_LEARNING_LOG_PROFILE", "/Common/Log all requests")
	repo := enforcedWithPolicy("192.0.2.7", "192.0.2.8")
	f5Repo := &whitelistF5{vs: response.F5VS{SecurityLogProfiles: []string{"/Common/local-bot-defense"}}}
	u := newWhitelistUsecase(repo, f5Repo)

	status, err := u.DisableWhitelist(whitelistContext(constant.RoleSuperadmin), "profile-1")
	if err != nil || status.WhitelistState != model.WhitelistStateDisabled {
		t.Fatalf("disable: %+v, %v", status, err)
	}
	checkCalls(t, f5Repo.calls, []string{
		`GetVS "/Common/shop-front-vs"`,
		`PatchVSSecurity {"path":"/Common/shop-front-vs","req":{"securityLogProfiles":["/Common/local-bot-defense"],"fwEnforcedPolicy":"none"}}`,
		`DeleteFirewallPolicy "/Common/FW-shop-front"`,
		`DeleteAddressList "/Common/AL-shop-front"`,
	})
	p := repo.profile
	if p.WhitelistState != model.WhitelistStateDisabled || p.Status != model.SecurityProfileStatusActive ||
		p.F5AddressListFullPath != "" || p.F5FirewallPolicyFullPath != "" {
		t.Fatalf("profile after disabling = %+v", p)
	}
	if got := repo.active(); len(got) != 2 {
		t.Fatalf("whitelist after disabling = %q, want the IPs kept", got)
	}
}

func TestDisableWhitelistDuringLearning(t *testing.T) {
	t.Setenv("F5_LEARNING_LOG_PROFILE", "/Common/Log all requests")
	now := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	profile := endedProfile(now.Add(7 * 24 * time.Hour))
	repo := newWhitelistRepo(profile, "192.0.2.7")
	f5Repo := &whitelistF5{vs: response.F5VS{SecurityLogProfiles: []string{`"/Common/Log all requests"`, "/Common/local-bot-defense"}}}
	u := newWhitelistUsecase(repo, f5Repo)

	_, err := u.DisableWhitelist(whitelistContext(constant.RoleGodMode), "profile-1")
	if err != nil {
		t.Fatal(err)
	}
	// No firewall policy was enforced yet: only the learning log profile goes.
	checkCalls(t, f5Repo.calls, []string{
		`GetVS "/Common/shop-front-vs"`,
		`PatchVSSecurity {"path":"/Common/shop-front-vs","req":{"securityLogProfiles":["/Common/local-bot-defense"]}}`,
	})
	p := repo.profile
	if p.WhitelistState != model.WhitelistStateDisabled || p.LearningStartedAt != nil || p.LearningEndsAt != nil {
		t.Fatalf("profile after disabling = %+v", p)
	}

	// The worker leaves a disabled profile alone.
	f5Repo.calls = nil
	u.processLearningProfiles(context.Background(), now.Add(30*24*time.Hour))
	if len(f5Repo.calls) != 0 || repo.profile.WhitelistState != model.WhitelistStateDisabled {
		t.Fatalf("worker after disabling: calls %q, state %s", f5Repo.calls, repo.profile.WhitelistState)
	}
}

func TestDisableWhitelistResumesAfterFailure(t *testing.T) {
	repo := enforcedWithPolicy("192.0.2.7")
	f5Repo := &whitelistF5{fail: map[string]error{"DeleteAddressList": errors.New("boom")}}
	u := newWhitelistUsecase(repo, f5Repo)

	_, err := u.DisableWhitelist(whitelistContext(constant.RoleSuperadmin), "profile-1")
	if err == nil {
		t.Fatal("disable succeeded although F5 failed")
	}
	p := repo.profile
	if p.WhitelistState != model.WhitelistStateEnforced || p.Status != model.SecurityProfileStatusActive ||
		p.F5FirewallPolicyFullPath != "" || p.F5AddressListFullPath != "/Common/AL-shop-front" {
		t.Fatalf("profile after a failed disable = %+v", p)
	}

	f5Repo.fail, f5Repo.calls = nil, nil
	_, err = u.DisableWhitelist(whitelistContext(constant.RoleSuperadmin), "profile-1")
	if err != nil {
		t.Fatal(err)
	}
	checkCalls(t, f5Repo.calls, []string{
		`GetVS "/Common/shop-front-vs"`,
		`PatchVSSecurity {"path":"/Common/shop-front-vs","req":{"securityLogProfiles":[]}}`,
		`DeleteAddressList "/Common/AL-shop-front"`,
	})
	if repo.profile.WhitelistState != model.WhitelistStateDisabled {
		t.Fatalf("state after retry = %s", repo.profile.WhitelistState)
	}
}

func TestDisableWhitelistMissingObjectIsDeleted(t *testing.T) {
	repo := enforcedWithPolicy("192.0.2.7")
	f5Repo := &whitelistF5{fail: map[string]error{"DeleteFirewallPolicy": f5.ErrNotFound}}
	u := newWhitelistUsecase(repo, f5Repo)

	_, err := u.DisableWhitelist(whitelistContext(constant.RoleSuperadmin), "profile-1")
	if err != nil || repo.profile.WhitelistState != model.WhitelistStateDisabled {
		t.Fatalf("disable: %v, state %s", err, repo.profile.WhitelistState)
	}
}

func TestDisableWhitelistRejected(t *testing.T) {
	tests := []struct {
		name string
		repo *whitelistRepo
		role string
		want error
	}{
		{"not a Super Admin", enforcedWithPolicy("192.0.2.7"), "Owner", constant.ErrSuperAdminOnly},
		{"already disabled", disabledProfile("192.0.2.7"), constant.RoleSuperadmin, constant.ErrWhitelistDisabled},
		{"no whitelist", newWhitelistRepo(func() model.SecurityProfile {
			p := learningProfile()
			p.WhitelistState = model.WhitelistStateNone
			return p
		}()), constant.RoleSuperadmin, constant.ErrWhitelistNotAvailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f5Repo := &whitelistF5{}
			u := newWhitelistUsecase(tt.repo, f5Repo)
			before := tt.repo.profile
			_, err := u.DisableWhitelist(whitelistContext(tt.role), "profile-1")
			if !errors.Is(err, tt.want) || len(f5Repo.calls) != 0 || !reflect.DeepEqual(tt.repo.profile, before) {
				t.Fatalf("err %v (want %v), calls %q, profile %+v", err, tt.want, f5Repo.calls, tt.repo.profile)
			}
		})
	}
}

func TestDisableWhitelistWaitsForRunningOperation(t *testing.T) {
	repo := enforcedWithPolicy("192.0.2.7")
	repo.profile.Status = model.SecurityProfileStatusPending
	f5Repo := &whitelistF5{}
	u := newWhitelistUsecase(repo, f5Repo)

	_, err := u.DisableWhitelist(whitelistContext(constant.RoleSuperadmin), "profile-1")
	if !errors.Is(err, constant.ErrSecurityProfilePending) || len(f5Repo.calls) != 0 ||
		repo.profile.Status != model.SecurityProfileStatusPending {
		t.Fatalf("disable while pending: %v, calls %q, status %s", err, f5Repo.calls, repo.profile.Status)
	}
}

// A disabled whitelist whose enabling failed half way still has AFM objects;
// disabling it again removes them.
func TestDisableWhitelistCleansUpFailedEnable(t *testing.T) {
	repo := disabledProfile("192.0.2.7")
	repo.profile.F5AddressListFullPath = "/Common/AL-shop-front"
	f5Repo := &whitelistF5{}
	u := newWhitelistUsecase(repo, f5Repo)

	_, err := u.DisableWhitelist(whitelistContext(constant.RoleSuperadmin), "profile-1")
	if err != nil || repo.profile.F5AddressListFullPath != "" {
		t.Fatalf("disable: %v, profile %+v", err, repo.profile)
	}
	if last := f5Repo.calls[len(f5Repo.calls)-1]; last != `DeleteAddressList "/Common/AL-shop-front"` {
		t.Fatalf("F5 calls = %q", f5Repo.calls)
	}
}

func TestEnableWhitelist(t *testing.T) {
	repo := disabledProfile("192.0.2.7", "2001:db8::1")
	f5Repo := &whitelistF5{vs: response.F5VS{SecurityLogProfiles: []string{"/Common/local-bot-defense"}}}
	u := newWhitelistUsecase(repo, f5Repo)

	status, err := u.EnableWhitelist(whitelistContext(constant.RoleSuperadmin), "profile-1")
	if err != nil || status.WhitelistState != model.WhitelistStateEnforced {
		t.Fatalf("enable: %+v, %v", status, err)
	}
	checkCalls(t, f5Repo.calls, []string{
		`CreateAddressList {"name":"AL-shop-front","partition":"Common","addresses":[{"name":"192.0.2.7"},{"name":"2001:db8::1"}]}`,
		`CreateFirewallPolicy {"name":"FW-shop-front","partition":"Common","rules":[` +
			`{"name":"allow_whitelist","action":"accept","placeAfter":"last","source":{"addressLists":["/Common/AL-shop-front"]}},` +
			`{"name":"default_deny","action":"drop","placeAfter":"allow_whitelist"}]}`,
		`GetVS "/Common/shop-front-vs"`,
		`PatchVSSecurity {"path":"/Common/shop-front-vs","req":{"securityLogProfiles":["/Common/local-bot-defense"],"fwEnforcedPolicy":"/Common/FW-shop-front"}}`,
	})
	p := repo.profile
	if p.WhitelistState != model.WhitelistStateEnforced || p.Status != model.SecurityProfileStatusActive ||
		p.F5AddressListFullPath != "/Common/AL-shop-front" || p.F5FirewallPolicyFullPath != "/Common/FW-shop-front" {
		t.Fatalf("profile after enabling = %+v", p)
	}
}

func TestEnableWhitelistFailureStaysDisabled(t *testing.T) {
	repo := disabledProfile("192.0.2.7")
	f5Repo := &whitelistF5{fail: map[string]error{"PatchVSSecurity": errors.New("boom")}}
	u := newWhitelistUsecase(repo, f5Repo)

	_, err := u.EnableWhitelist(whitelistContext(constant.RoleSuperadmin), "profile-1")
	if err == nil || repo.profile.WhitelistState != model.WhitelistStateDisabled || repo.profile.Status != model.SecurityProfileStatusActive {
		t.Fatalf("enable with F5 failing: %v, profile %+v", err, repo.profile)
	}

	// The retry reuses the objects created by the failed call.
	f5Repo.fail, f5Repo.calls = nil, nil
	_, err = u.EnableWhitelist(whitelistContext(constant.RoleSuperadmin), "profile-1")
	if err != nil || repo.profile.WhitelistState != model.WhitelistStateEnforced {
		t.Fatalf("retry: %v, state %s", err, repo.profile.WhitelistState)
	}
	for _, call := range f5Repo.calls {
		if strings.HasPrefix(call, "Create") {
			t.Fatalf("retry created an object again: %q", f5Repo.calls)
		}
	}
}

func TestEnableWhitelistRejected(t *testing.T) {
	tests := []struct {
		name string
		repo *whitelistRepo
		role string
		want error
	}{
		{"not a Super Admin", disabledProfile("192.0.2.7"), "Owner", constant.ErrSuperAdminOnly},
		{"not disabled", enforcedWithPolicy("192.0.2.7"), constant.RoleSuperadmin, constant.ErrWhitelistNotDisabled},
		{"learning", newWhitelistRepo(learningProfile(), "192.0.2.7"), constant.RoleSuperadmin, constant.ErrWhitelistNotDisabled},
		{"empty whitelist", disabledProfile(), constant.RoleSuperadmin, constant.ErrWhitelistEmpty},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f5Repo := &whitelistF5{}
			u := newWhitelistUsecase(tt.repo, f5Repo)
			state := tt.repo.profile.WhitelistState
			_, err := u.EnableWhitelist(whitelistContext(tt.role), "profile-1")
			if !errors.Is(err, tt.want) || len(f5Repo.calls) != 0 ||
				tt.repo.profile.WhitelistState != state || tt.repo.profile.Status != model.SecurityProfileStatusActive {
				t.Fatalf("err %v (want %v), calls %q, profile %+v", err, tt.want, f5Repo.calls, tt.repo.profile)
			}
		})
	}
}

// The worker may have listed a profile just before a Super Admin disabled it.
func TestWorkerDoesNotEnforceDisabledWhitelist(t *testing.T) {
	now := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	repo := newWhitelistRepo(endedProfile(now), "192.0.2.7")
	listed := repo.profile
	repo.profile.WhitelistState = model.WhitelistStateDisabled
	f5Repo := &whitelistF5{}
	u := newWhitelistUsecase(repo, f5Repo)

	u.endLearningPeriod(context.Background(), listed)
	if len(f5Repo.calls) != 0 || repo.profile.WhitelistState != model.WhitelistStateDisabled ||
		repo.profile.Status != model.SecurityProfileStatusActive {
		t.Fatalf("worker: calls %q, profile %s / %s", f5Repo.calls, repo.profile.WhitelistState, repo.profile.Status)
	}
}

func TestToggleWhitelistErrorStatus(t *testing.T) {
	tests := []struct {
		err  error
		want int
	}{
		{constant.ErrWhitelistDisabled, http.StatusConflict},
		{constant.ErrWhitelistNotDisabled, http.StatusConflict},
		{constant.ErrWhitelistEmpty, http.StatusBadRequest},
	}
	for _, tt := range tests {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		respondWhitelistError(c, "failed", tt.err)
		if w.Code != tt.want {
			t.Fatalf("%v: status %d, want %d", tt.err, w.Code, tt.want)
		}
	}
}
