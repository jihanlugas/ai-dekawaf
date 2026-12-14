package securityprofile

import (
	"ai-dekawaf/constant"
	"ai-dekawaf/request"
	"ai-dekawaf/response"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestNormalizeWhitelistAddress(t *testing.T) {
	valid := map[string]string{
		" 192.0.2.7 ":         "192.0.2.7",
		"203.0.113.0/24":      "203.0.113.0/24",
		"10.0.0.5/24":         "10.0.0.0/24",
		"10.1.2.3/16":         "10.1.0.0/16",
		"10.0.0.5/32":         "10.0.0.5",
		"2001:DB8::1/48":      "2001:db8::/48",
		"2001:db8::1/128":     "2001:db8::1",
		"::ffff:10.0.0.0/120": "10.0.0.0/24",
	}
	for in, want := range valid {
		got, err := normalizeWhitelistAddress(in)
		if err != nil || got != want {
			t.Errorf("normalizeWhitelistAddress(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	rejected := map[string]error{
		"10.0.0.0/15":       constant.ErrWhitelistRangeTooWide,
		"0.0.0.0/0":         constant.ErrWhitelistRangeTooWide,
		"2001:db8::/47":     constant.ErrWhitelistRangeTooWide,
		"::/0":              constant.ErrWhitelistRangeTooWide,
		"::ffff:0.0.0.0/96": constant.ErrWhitelistRangeTooWide,
		"10.0.0.0/33":       constant.ErrInvalidWhitelistAddress,
		"10.0.0.0/":         constant.ErrInvalidWhitelistAddress,
		"10.0.0.0/24/1":     constant.ErrInvalidWhitelistAddress,
		"example/24":        constant.ErrInvalidWhitelistAddress,
		"::ffff:0:0/90":     constant.ErrInvalidWhitelistAddress,
		"not-an-ip":         constant.ErrInvalidWhitelistAddress,
	}
	for in, want := range rejected {
		if got, err := normalizeWhitelistAddress(in); !errors.Is(err, want) {
			t.Errorf("normalizeWhitelistAddress(%q) = %q, %v; want %v", in, got, err, want)
		}
	}
}

func TestAddCIDRRangeUpdatesEnforcedList(t *testing.T) {
	repo := enforcedProfile("192.0.2.7")
	f5Repo := &whitelistF5{}
	u := newWhitelistUsecase(repo, f5Repo)

	added, err := u.AddWhitelistIP(whitelistContext(constant.RoleSuperadmin), "profile-1", request.AddWhitelistIP{IPAddress: "203.0.113.9/24"})
	if err != nil || added.IPAddress != "203.0.113.0/24" {
		t.Fatalf("add: %+v, %v", added, err)
	}
	checkCalls(t, f5Repo.calls, []string{
		`UpdateAddressList {"path":"/Common/AL-shop-front","req":{"addresses":[{"name":"192.0.2.7"},{"name":"203.0.113.0/24"}]}}`,
	})

	// The same range written another way is a duplicate.
	_, err = u.AddWhitelistIP(whitelistContext(constant.RoleSuperadmin), "profile-1", request.AddWhitelistIP{IPAddress: "203.0.113.200/24"})
	if !errors.Is(err, constant.ErrWhitelistIPExists) {
		t.Fatalf("duplicate range: %v", err)
	}

	// An IP inside the range may still be added on its own.
	_, err = u.AddWhitelistIP(whitelistContext(constant.RoleSuperadmin), "profile-1", request.AddWhitelistIP{IPAddress: "203.0.113.5"})
	if err != nil {
		t.Fatalf("IP inside the range: %v", err)
	}
}

func TestAddTooWideRangeRejected(t *testing.T) {
	repo := enforcedProfile("192.0.2.7")
	f5Repo := &whitelistF5{}
	u := newWhitelistUsecase(repo, f5Repo)

	_, err := u.AddWhitelistIP(whitelistContext(constant.RoleSuperadmin), "profile-1", request.AddWhitelistIP{IPAddress: "10.0.0.0/8"})
	if !errors.Is(err, constant.ErrWhitelistRangeTooWide) || len(f5Repo.calls) != 0 || len(repo.active()) != 1 {
		t.Fatalf("too wide range: %v, calls %q, whitelist %q", err, f5Repo.calls, repo.active())
	}
}

func TestLearningSkipsIPsCoveredByRange(t *testing.T) {
	t.Setenv("F5_WHITELIST_LEARNING_PERIOD", "")
	repo := newWhitelistRepo(learningProfile(), "192.0.2.0/24", "2001:db8::/48")
	f5Repo := &whitelistF5{}
	u := newWhitelistUsecase(repo, f5Repo)
	now := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)

	f5Repo.events = []response.F5ASMEventRequest{
		event("192.0.2.9", "2026-12-10T07:58:00Z"),
		event("2001:db8::7", "2026-12-10T07:58:10Z"),
		event("198.51.100.4", "2026-12-10T07:59:00Z"),
	}
	u.processLearningProfiles(context.Background(), now)
	want := []string{"192.0.2.0/24", "198.51.100.4", "2001:db8::/48"}
	if got := repo.active(); !reflect.DeepEqual(got, want) {
		t.Fatalf("whitelist = %q, want %q", got, want)
	}
}

// TestLearningStartsWhenOnlyWhitelistedIPsVisit checks that the learning period
// starts with the first request even when no new IP is learned from it, such
// as when a range a Super Admin added covers every visitor.
func TestLearningStartsWhenOnlyWhitelistedIPsVisit(t *testing.T) {
	t.Setenv("F5_WHITELIST_LEARNING_PERIOD", "")
	repo := newWhitelistRepo(learningProfile(), "192.0.2.0/24")
	f5Repo := &whitelistF5{events: []response.F5ASMEventRequest{event("192.0.2.9", "2026-12-10T07:58:00Z")}}
	u := newWhitelistUsecase(repo, f5Repo)
	now := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)

	u.processLearningProfiles(context.Background(), now)
	if repo.profile.LearningStartedAt == nil || !repo.profile.LearningStartedAt.Equal(now) {
		t.Fatalf("learning started at %v, want %v", repo.profile.LearningStartedAt, now)
	}
	if got := repo.active(); !reflect.DeepEqual(got, []string{"192.0.2.0/24"}) {
		t.Fatalf("whitelist = %q", got)
	}
}
