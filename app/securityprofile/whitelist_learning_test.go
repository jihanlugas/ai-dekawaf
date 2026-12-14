package securityprofile

import (
	"ai-dekawaf/constant"
	"ai-dekawaf/model"
	"ai-dekawaf/response"
	"errors"
	"strings"
	"testing"
	"time"
)

func offProfile(ips ...string) *whitelistRepo {
	profile := learningProfile()
	profile.WhitelistState = model.WhitelistStateNone
	return newWhitelistRepo(profile, ips...)
}

const attachLearningLogProfile = `PatchVSSecurity {"path":"/Common/shop-front-vs","req":{"securityLogProfiles":["/Common/local-bot-defense","/Common/Log all requests"]}}`

// checkLearningStarted checks that the learning period of the profile started
// between before and after, lasts the default 7 days and reads F5 logs from
// its start.
func checkLearningStarted(t *testing.T, repo *whitelistRepo, status response.WhitelistStatus, before, after time.Time) {
	t.Helper()
	p := repo.profile
	if p.WhitelistState != model.WhitelistStateLearning || p.Status != model.SecurityProfileStatusActive {
		t.Fatalf("profile after starting = %+v", p)
	}
	if p.LearningStartedAt == nil || p.LearningStartedAt.Before(before.Truncate(time.Second)) || p.LearningStartedAt.After(after) {
		t.Fatalf("learning started at %v, want between %v and %v", p.LearningStartedAt, before, after)
	}
	if p.LearningEndsAt == nil || !p.LearningEndsAt.Equal(p.LearningStartedAt.Add(7*24*time.Hour)) {
		t.Fatalf("learning ends at %v, want 7 days after %v", p.LearningEndsAt, p.LearningStartedAt)
	}
	if p.LastPolledAt == nil || !p.LastPolledAt.Equal(*p.LearningStartedAt) {
		t.Fatalf("F5 logs are read from %v, want from %v", p.LastPolledAt, p.LearningStartedAt)
	}
	if status.WhitelistState != model.WhitelistStateLearning || status.LearningEndsAt == nil ||
		!status.LearningEndsAt.Equal(*p.LearningEndsAt) {
		t.Fatalf("status = %+v", status)
	}
}

func TestStartLearningOfOldProfile(t *testing.T) {
	t.Setenv("F5_LEARNING_LOG_PROFILE", "/Common/Log all requests")
	t.Setenv("F5_WHITELIST_LEARNING_PERIOD", "")
	repo := offProfile()
	f5Repo := &whitelistF5{vs: response.F5VS{SecurityLogProfiles: []string{"/Common/local-bot-defense"}}}
	u := newWhitelistUsecase(repo, f5Repo)

	before := time.Now()
	status, err := u.StartWhitelistLearning(whitelistContext(constant.RoleSuperadmin), "profile-1")
	if err != nil {
		t.Fatal(err)
	}
	checkLearningStarted(t, repo, status, before, time.Now())
	checkCalls(t, f5Repo.calls, []string{`GetVS "/Common/shop-front-vs"`, attachLearningLogProfile})
}

func TestStartLearningOfDisabledWhitelistKeepsIPs(t *testing.T) {
	t.Setenv("F5_LEARNING_LOG_PROFILE", "/Common/Log all requests")
	t.Setenv("F5_WHITELIST_LEARNING_PERIOD", "")
	repo := disabledProfile("192.0.2.7", "192.0.2.8")
	f5Repo := &whitelistF5{vs: response.F5VS{SecurityLogProfiles: []string{"/Common/local-bot-defense"}}}
	u := newWhitelistUsecase(repo, f5Repo)

	before := time.Now()
	status, err := u.StartWhitelistLearning(whitelistContext(constant.RoleGodMode), "profile-1")
	if err != nil {
		t.Fatal(err)
	}
	checkLearningStarted(t, repo, status, before, time.Now())
	if got := repo.active(); len(got) != 2 {
		t.Fatalf("whitelist after starting = %q, want the IPs kept", got)
	}
}

func TestStartLearningRemovesAFMObjectsLeftByFailedEnable(t *testing.T) {
	t.Setenv("F5_LEARNING_LOG_PROFILE", "/Common/Log all requests")
	t.Setenv("F5_WHITELIST_LEARNING_PERIOD", "")
	repo := disabledProfile("192.0.2.7")
	repo.profile.F5AddressListFullPath = "/Common/AL-shop-front"
	repo.profile.F5FirewallPolicyFullPath = "/Common/FW-shop-front"
	f5Repo := &whitelistF5{vs: response.F5VS{SecurityLogProfiles: []string{"/Common/local-bot-defense"}}}
	u := newWhitelistUsecase(repo, f5Repo)

	before := time.Now()
	status, err := u.StartWhitelistLearning(whitelistContext(constant.RoleSuperadmin), "profile-1")
	if err != nil {
		t.Fatal(err)
	}
	checkLearningStarted(t, repo, status, before, time.Now())
	checkCalls(t, f5Repo.calls, []string{
		`GetVS "/Common/shop-front-vs"`,
		`PatchVSSecurity {"path":"/Common/shop-front-vs","req":{"securityLogProfiles":["/Common/local-bot-defense"],"fwEnforcedPolicy":"none"}}`,
		`DeleteFirewallPolicy "/Common/FW-shop-front"`,
		`DeleteAddressList "/Common/AL-shop-front"`,
		`GetVS "/Common/shop-front-vs"`,
		attachLearningLogProfile,
	})
	if p := repo.profile; p.F5AddressListFullPath != "" || p.F5FirewallPolicyFullPath != "" {
		t.Fatalf("AFM paths after starting = %q, %q", p.F5AddressListFullPath, p.F5FirewallPolicyFullPath)
	}
}

func TestStartLearningRejected(t *testing.T) {
	noVS := offProfile()
	noVS.profile.F5VirtualServerFullPath = ""
	pending := offProfile()
	pending.profile.Status = model.SecurityProfileStatusPending
	tests := []struct {
		name       string
		repo       *whitelistRepo
		role       string
		logProfile string
		want       error
	}{
		{"owner", offProfile(), "Owner", "/Common/Log all requests", constant.ErrSuperAdminOnly},
		{"learning off", offProfile(), constant.RoleSuperadmin, "", constant.ErrWhitelistLearningOff},
		{"no virtual server", noVS, constant.RoleSuperadmin, "/Common/Log all requests", constant.ErrSecurityProfileNoVS},
		{"learning", newWhitelistRepo(learningProfile()), constant.RoleSuperadmin, "/Common/Log all requests", constant.ErrWhitelistNotStartable},
		{"enforced", enforcedWithPolicy("192.0.2.7"), constant.RoleSuperadmin, "/Common/Log all requests", constant.ErrWhitelistNotStartable},
		{"pending", pending, constant.RoleSuperadmin, "/Common/Log all requests", constant.ErrSecurityProfilePending},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("F5_LEARNING_LOG_PROFILE", tt.logProfile)
			state := tt.repo.profile.WhitelistState
			f5Repo := &whitelistF5{}
			u := newWhitelistUsecase(tt.repo, f5Repo)

			_, err := u.StartWhitelistLearning(whitelistContext(tt.role), "profile-1")
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if len(f5Repo.calls) != 0 || tt.repo.profile.WhitelistState != state {
				t.Fatalf("F5 calls %q, state %s; want nothing changed", f5Repo.calls, tt.repo.profile.WhitelistState)
			}
		})
	}
}

func TestStartLearningF5FailureChangesNothing(t *testing.T) {
	t.Setenv("F5_LEARNING_LOG_PROFILE", "/Common/Log all requests")
	repo := offProfile()
	f5Repo := &whitelistF5{fail: map[string]error{"PatchVSSecurity": errors.New("boom")}}
	u := newWhitelistUsecase(repo, f5Repo)

	_, err := u.StartWhitelistLearning(whitelistContext(constant.RoleSuperadmin), "profile-1")
	if err == nil {
		t.Fatal("want the F5 error")
	}
	p := repo.profile
	if p.WhitelistState != model.WhitelistStateNone || p.Status != model.SecurityProfileStatusActive ||
		p.LearningStartedAt != nil || p.LastPolledAt != nil {
		t.Fatalf("profile after failing = %+v", p)
	}

	// Repeating the call once F5 works starts the learning period.
	f5Repo.fail = nil
	_, err = u.StartWhitelistLearning(whitelistContext(constant.RoleSuperadmin), "profile-1")
	if err != nil || repo.profile.WhitelistState != model.WhitelistStateLearning {
		t.Fatalf("retry: state %s, %v", repo.profile.WhitelistState, err)
	}
}

// TestWorkerLearnsFromStartOfLearning checks that the worker reads the F5 logs
// of a started old profile from the start of its learning period, and that the
// period keeps its end.
func TestWorkerLearnsFromStartOfLearning(t *testing.T) {
	t.Setenv("F5_LEARNING_LOG_PROFILE", "/Common/Log all requests")
	t.Setenv("F5_WHITELIST_LEARNING_PERIOD", "")
	repo := offProfile()
	f5Repo := &whitelistF5{}
	u := newWhitelistUsecase(repo, f5Repo)
	_, err := u.StartWhitelistLearning(whitelistContext(constant.RoleSuperadmin), "profile-1")
	if err != nil {
		t.Fatal(err)
	}
	started, endsAt := *repo.profile.LearningStartedAt, *repo.profile.LearningEndsAt
	f5Repo.calls = nil
	f5Repo.events = []response.F5ASMEventRequest{{
		ID: "1", ClientIP: "192.0.2.9", VirtualServerName: "/Common/shop-front-vs",
		RequestDatetime: started.Add(time.Minute).Format(time.RFC3339), RequestStatus: "legal",
	}}

	u.processLearningProfiles(t.Context(), started.Add(time.Hour))
	if len(f5Repo.calls) == 0 || !strings.Contains(f5Repo.calls[0], `"Since":"`+started.Format(time.RFC3339)+`"`) {
		t.Fatalf("first F5 call = %q, want the logs read from %s", f5Repo.calls, started.Format(time.RFC3339))
	}
	if got := repo.active(); len(got) != 1 || got[0] != "192.0.2.9" {
		t.Fatalf("whitelist = %q", got)
	}
	if !repo.profile.LearningEndsAt.Equal(endsAt) || repo.profile.WhitelistState != model.WhitelistStateLearning {
		t.Fatalf("profile after polling = %+v, want learning until %v", repo.profile, endsAt)
	}
}
