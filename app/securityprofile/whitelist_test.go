package securityprofile

import (
	"ai-dekawaf/app/f5"
	"ai-dekawaf/app/permission"
	"ai-dekawaf/constant"
	"ai-dekawaf/model"
	"ai-dekawaf/request"
	"ai-dekawaf/response"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// whitelistRepo keeps one profile and its whitelist in memory.
type whitelistRepo struct {
	Repository
	mu       sync.Mutex
	profile  model.SecurityProfile
	ips      map[string]model.WhitelistIP // by IP address, deleted ones included
	deleted  map[string]bool
	claimErr error
}

func newWhitelistRepo(profile model.SecurityProfile, ips ...string) *whitelistRepo {
	r := &whitelistRepo{profile: profile, ips: map[string]model.WhitelistIP{}, deleted: map[string]bool{}}
	for _, ip := range ips {
		r.ips[ip] = model.WhitelistIP{ID: "id-" + ip, SecurityProfileID: profile.ID, IPAddress: ip}
	}
	return r
}

func (r *whitelistRepo) GetByID(id string) (model.SecurityProfile, error) {
	if id != r.profile.ID {
		return model.SecurityProfile{}, gorm.ErrRecordNotFound
	}
	return r.profile, nil
}

func (r *whitelistRepo) ListLearningProfiles() ([]model.SecurityProfile, error) {
	if r.profile.WhitelistState != model.WhitelistStateLearning || r.profile.Status != model.SecurityProfileStatusActive {
		return nil, nil
	}
	return []model.SecurityProfile{r.profile}, nil
}

func (r *whitelistRepo) UpdateWhitelistFields(_ string, fields map[string]interface{}) error {
	for column, value := range fields {
		switch column {
		case "whitelist_state":
			r.profile.WhitelistState = value.(model.WhitelistState)
		case "learning_started_at":
			r.profile.LearningStartedAt = timePointer(value)
		case "learning_ends_at":
			r.profile.LearningEndsAt = timePointer(value)
		case "last_polled_at":
			r.profile.LastPolledAt = timePointer(value)
		case "f5_address_list_full_path":
			r.profile.F5AddressListFullPath = value.(string)
		case "f5_firewall_policy_full_path":
			r.profile.F5FirewallPolicyFullPath = value.(string)
		default:
			return fmt.Errorf("unknown column %s", column)
		}
	}
	return nil
}

func timePointer(value interface{}) *time.Time {
	if value == nil {
		return nil
	}
	t := value.(time.Time)
	return &t
}

func (r *whitelistRepo) ClaimProfile(string) (bool, error) {
	if r.claimErr != nil || r.profile.Status != model.SecurityProfileStatusActive {
		return false, r.claimErr
	}
	r.profile.Status = model.SecurityProfileStatusPending
	return true, nil
}

func (r *whitelistRepo) SetStatus(_ string, status model.SecurityProfileStatus) error {
	r.profile.Status = status
	return nil
}

func (r *whitelistRepo) LearnWhitelistIPs(_ string, ips []string) (int64, error) {
	var added int64
	for _, ip := range ips {
		if _, ok := r.ips[ip]; !ok {
			r.ips[ip] = model.WhitelistIP{ID: "id-" + ip, IPAddress: ip, Source: model.WhitelistIPSourceLearning}
			added++
		}
	}
	return added, nil
}

func (r *whitelistRepo) active() []string {
	var ips []string
	for ip, row := range r.ips {
		if !r.deleted[row.ID] {
			ips = append(ips, ip)
		}
	}
	sort.Strings(ips)
	return ips
}

func (r *whitelistRepo) CountWhitelistIPs(string) (int64, error) { return int64(len(r.active())), nil }
func (r *whitelistRepo) ListWhitelistAddresses(string) ([]string, error) {
	return r.active(), nil
}

func (r *whitelistRepo) GetWhitelistIP(_, id string) (model.WhitelistIP, error) {
	for _, row := range r.ips {
		if row.ID == id && !r.deleted[id] {
			return row, nil
		}
	}
	return model.WhitelistIP{}, constant.ErrWhitelistIPNotFound
}

func (r *whitelistRepo) AddWhitelistIP(ip model.WhitelistIP) (model.WhitelistIP, bool, error) {
	existing, ok := r.ips[ip.IPAddress]
	if ok && !r.deleted[existing.ID] {
		return existing, false, constant.ErrWhitelistIPExists
	}
	if ok {
		delete(r.deleted, existing.ID)
		return existing, true, nil
	}
	ip.ID = "id-" + ip.IPAddress
	r.ips[ip.IPAddress] = ip
	return ip, false, nil
}

func (r *whitelistRepo) UndoAddWhitelistIP(ip model.WhitelistIP, restored bool) error {
	if restored {
		r.deleted[ip.ID] = true
		return nil
	}
	delete(r.ips, ip.IPAddress)
	return nil
}

func (r *whitelistRepo) DeleteWhitelistIP(id string) error  { r.deleted[id] = true; return nil }
func (r *whitelistRepo) RestoreWhitelistIP(id string) error { delete(r.deleted, id); return nil }

func (r *whitelistRepo) RunExclusive(_ context.Context, _ int64, fn func()) (bool, error) {
	fn()
	return true, nil
}

// whitelistF5 records the whitelist calls to F5 with their payloads.
type whitelistF5 struct {
	f5.Repository
	calls  []string
	events []response.F5ASMEventRequest
	vs     response.F5VS
	fail   map[string]error
	event  response.F5ASMEventRequest
}

func (f *whitelistF5) record(name string, payload interface{}) error {
	body, _ := json.Marshal(payload)
	f.calls = append(f.calls, name+" "+string(body))
	return f.fail[name]
}

func (f *whitelistF5) ListASMEventRequests(_ context.Context, query request.F5ASMEventQuery) (response.F5ListASMEventRequests, error) {
	err := f.record("ListASMEventRequests", query)
	end := query.Skip + query.Top
	if end > len(f.events) {
		end = len(f.events)
	}
	if query.Skip >= len(f.events) {
		return response.F5ListASMEventRequests{}, err
	}
	return response.F5ListASMEventRequests{Items: f.events[query.Skip:end]}, err
}

func (f *whitelistF5) GetASMEventRequest(_ context.Context, id string) (response.F5ASMEventRequest, error) {
	err := f.record("GetASMEventRequest", id)
	return f.event, err
}

func (f *whitelistF5) GetVS(_ context.Context, path string) (response.F5VS, error) {
	return f.vs, f.record("GetVS", path)
}

func (f *whitelistF5) PatchVSSecurity(_ context.Context, path string, req request.F5PatchVSSecurity) (response.F5VS, error) {
	return response.F5VS{}, f.record("PatchVSSecurity", map[string]interface{}{"path": path, "req": req})
}

func (f *whitelistF5) CreateAddressList(_ context.Context, req request.F5CreateAddressList) (response.F5AddressList, error) {
	return response.F5AddressList{FullPath: "/Common/" + req.Name}, f.record("CreateAddressList", req)
}

func (f *whitelistF5) UpdateAddressList(_ context.Context, path string, req request.F5UpdateAddressList) (response.F5AddressList, error) {
	return response.F5AddressList{}, f.record("UpdateAddressList", map[string]interface{}{"path": path, "req": req})
}

func (f *whitelistF5) CreateFirewallPolicy(_ context.Context, req request.F5CreateFirewallPolicy) (response.F5FirewallPolicy, error) {
	return response.F5FirewallPolicy{FullPath: "/Common/" + req.Name}, f.record("CreateFirewallPolicy", req)
}

func learningProfile() model.SecurityProfile {
	return model.SecurityProfile{
		ID: "profile-1", ProjectID: "project-1", Name: "Shop Front",
		Status:                  model.SecurityProfileStatusActive,
		WhitelistState:          model.WhitelistStateLearning,
		F5VirtualServerFullPath: "/Common/shop-front-vs",
	}
}

func event(ip, at string) response.F5ASMEventRequest {
	return response.F5ASMEventRequest{ClientIP: ip, VirtualServerName: "/Common/shop-front-vs", RequestDatetime: at}
}

func newWhitelistUsecase(repo *whitelistRepo, f5Repo *whitelistF5) *usecase {
	return &usecase{repo: repo, f5Repo: f5Repo, auditlogRepo: certificateAuditRepo{}, projectRepo: certificateProjectRepo{}, permissionUsecase: allowAllPermission{}}
}

func TestLearningPeriodStartsWithFirstIP(t *testing.T) {
	t.Setenv("F5_WHITELIST_LEARNING_PERIOD", "")
	repo := newWhitelistRepo(learningProfile())
	f5Repo := &whitelistF5{}
	u := newWhitelistUsecase(repo, f5Repo)
	now := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)

	// No traffic yet: the learning period has not started.
	u.processLearningProfiles(context.Background(), now)
	if repo.profile.LearningStartedAt != nil || repo.profile.LearningEndsAt != nil || repo.profile.LastPolledAt != nil {
		t.Fatalf("learning started without traffic: %+v", repo.profile)
	}

	f5Repo.events = []response.F5ASMEventRequest{
		event("192.0.2.7", "2026-12-10T07:58:00Z"),
		event("192.0.2.7", "2026-12-10T07:59:00Z"),
		event("::ffff:192.0.2.8", "2026-12-10T07:57:00Z"),
		event("2001:DB8::1", "2026-12-10T07:56:00Z"),
		{ClientIP: "198.51.100.1", VirtualServerName: "/Common/other-vs", RequestDatetime: "2026-12-10T07:59:30Z"},
		event("not-an-ip", "2026-12-10T07:55:00Z"),
	}
	u.processLearningProfiles(context.Background(), now)
	if got, want := repo.active(), []string{"192.0.2.7", "192.0.2.8", "2001:db8::1"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("learned %q, want %q", got, want)
	}
	if repo.profile.LearningStartedAt == nil || !repo.profile.LearningStartedAt.Equal(now) {
		t.Fatalf("learning started at %v, want %v", repo.profile.LearningStartedAt, now)
	}
	if !repo.profile.LearningEndsAt.Equal(now.Add(7 * 24 * time.Hour)) {
		t.Fatalf("learning ends at %v, want 7 days later", repo.profile.LearningEndsAt)
	}
	if !repo.profile.LastPolledAt.Equal(time.Date(2026, 12, 10, 7, 59, 0, 0, time.UTC)) {
		t.Fatalf("last polled at %v, want the latest request of this virtual server", repo.profile.LastPolledAt)
	}

	// Later IPs do not move the end of the learning period.
	f5Repo.events = []response.F5ASMEventRequest{event("192.0.2.9", "2026-12-11T00:00:00Z")}
	u.processLearningProfiles(context.Background(), now.Add(24*time.Hour))
	if !repo.profile.LearningStartedAt.Equal(now) {
		t.Fatalf("learning start moved to %v", repo.profile.LearningStartedAt)
	}
	last := f5Repo.calls[len(f5Repo.calls)-1]
	if !strings.Contains(last, `"Since":"2026-12-10T07:59:00Z"`) {
		t.Fatalf("poll after the first one = %s, want requests since the last poll", last)
	}
	if repo.profile.WhitelistState != model.WhitelistStateLearning {
		t.Fatalf("state = %s before the period ended", repo.profile.WhitelistState)
	}
}

func TestReadClientIPsPages(t *testing.T) {
	f5Repo := &whitelistF5{}
	for i := 0; i < asmEventPageSize+3; i++ {
		f5Repo.events = append(f5Repo.events, event(fmt.Sprintf("10.0.%d.%d", i/256, i%256), "2026-12-10T07:00:00Z"))
	}
	u := newWhitelistUsecase(newWhitelistRepo(learningProfile()), f5Repo)
	ips, _, err := u.readClientIPs(context.Background(), "/Common/shop-front-vs", "")
	if err != nil || len(ips) != asmEventPageSize+3 || len(f5Repo.calls) != 2 {
		t.Fatalf("read %d IPs in %d calls, %v", len(ips), len(f5Repo.calls), err)
	}
}

func TestReadClientIPsSkipsBlockedRequests(t *testing.T) {
	blocked := event("203.0.113.66", "2026-12-10T07:01:00Z")
	blocked.RequestStatus = asmStatusBlocked
	f5Repo := &whitelistF5{events: []response.F5ASMEventRequest{event("192.0.2.7", "2026-12-10T07:00:00Z"), blocked}}
	u := newWhitelistUsecase(newWhitelistRepo(learningProfile()), f5Repo)
	ips, latest, err := u.readClientIPs(context.Background(), "/Common/shop-front-vs", "2026-12-10T06:00:00Z")
	if err != nil || !reflect.DeepEqual(ips, []string{"192.0.2.7"}) {
		t.Fatalf("read %q, %v; want only the request that was not blocked", ips, err)
	}
	if !latest.Equal(time.Date(2026, 12, 10, 7, 0, 0, 0, time.UTC)) {
		t.Fatalf("latest = %v, want the latest request that was read", latest)
	}
	if !strings.Contains(f5Repo.calls[0], `"ExcludeBlocked":true`) {
		t.Fatalf("query = %s, want blocked requests left out by F5", f5Repo.calls[0])
	}
}

func TestReadClientIPsCutShort(t *testing.T) {
	limit := maxASMEventPages * asmEventPageSize
	tests := []struct {
		name, since, at, wantLatest string
	}{
		// The next round continues from the latest request read.
		{"later requests", "2026-12-10T06:00:00Z", "2026-12-10T07:00:00Z", "2026-12-10T07:00:00Z"},
		// Every request was in the second of since: move on one second, or
		// the next round would read the same requests again.
		{"one busy second", "2026-12-10T07:00:00Z", "2026-12-10T07:00:00Z", "2026-12-10T07:00:01Z"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f5Repo := &whitelistF5{}
			for i := 0; i <= limit; i++ {
				f5Repo.events = append(f5Repo.events, event("192.0.2.7", tt.at))
			}
			u := newWhitelistUsecase(newWhitelistRepo(learningProfile()), f5Repo)
			_, latest, err := u.readClientIPs(context.Background(), "/Common/shop-front-vs", tt.since)
			if err != nil || len(f5Repo.calls) != maxASMEventPages {
				t.Fatalf("%d calls, %v", len(f5Repo.calls), err)
			}
			if got := latest.UTC().Format(time.RFC3339); got != tt.wantLatest {
				t.Fatalf("latest = %s, want %s", got, tt.wantLatest)
			}
		})
	}
}

func endedProfile(now time.Time) model.SecurityProfile {
	profile := learningProfile()
	started, ended, polled := now.Add(-8*24*time.Hour), now.Add(-time.Hour), now.Add(-time.Minute)
	profile.LearningStartedAt, profile.LearningEndsAt, profile.LastPolledAt = &started, &ended, &polled
	return profile
}

func TestEnforceWhitelist(t *testing.T) {
	t.Setenv("F5_LEARNING_LOG_PROFILE", "/Common/Log all requests")
	now := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	repo := newWhitelistRepo(endedProfile(now), "192.0.2.7", "2001:db8::1")
	f5Repo := &whitelistF5{vs: response.F5VS{SecurityLogProfiles: []string{`"/Common/Log all requests"`, "/Common/local-bot-defense"}}}
	u := newWhitelistUsecase(repo, f5Repo)

	u.processLearningProfiles(context.Background(), now)

	want := []string{
		`ListASMEventRequests {"VirtualServerName":"/Common/shop-front-vs","Since":"2026-12-17T08:59:00Z","ExcludeBlocked":true,"Top":500,"Skip":0}`,
		`CreateAddressList {"name":"AL-shop-front","partition":"Common","addresses":[{"name":"192.0.2.7"},{"name":"2001:db8::1"}]}`,
		`CreateFirewallPolicy {"name":"FW-shop-front","partition":"Common","rules":[` +
			`{"name":"allow_whitelist","action":"accept","placeAfter":"last","source":{"addressLists":["/Common/AL-shop-front"]}},` +
			`{"name":"default_deny","action":"drop","placeAfter":"allow_whitelist"}]}`,
		`GetVS "/Common/shop-front-vs"`,
		`PatchVSSecurity {"path":"/Common/shop-front-vs","req":{"securityLogProfiles":["/Common/local-bot-defense"],"fwEnforcedPolicy":"/Common/FW-shop-front"}}`,
	}
	if !reflect.DeepEqual(f5Repo.calls, want) {
		t.Fatalf("F5 calls:\n%s\nwant:\n%s", strings.Join(f5Repo.calls, "\n"), strings.Join(want, "\n"))
	}
	p := repo.profile
	if p.WhitelistState != model.WhitelistStateEnforced || p.Status != model.SecurityProfileStatusActive ||
		p.F5AddressListFullPath != "/Common/AL-shop-front" || p.F5FirewallPolicyFullPath != "/Common/FW-shop-front" {
		t.Fatalf("profile after enforcing = %+v", p)
	}
}

func TestEnforceWhitelistResumesAfterFailure(t *testing.T) {
	now := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	repo := newWhitelistRepo(endedProfile(now), "192.0.2.7")
	f5Repo := &whitelistF5{fail: map[string]error{"CreateFirewallPolicy": errors.New("boom")}}
	u := newWhitelistUsecase(repo, f5Repo)

	u.processLearningProfiles(context.Background(), now)
	if repo.profile.WhitelistState != model.WhitelistStateLearning || repo.profile.Status != model.SecurityProfileStatusActive {
		t.Fatalf("failed round left %s / %s", repo.profile.WhitelistState, repo.profile.Status)
	}
	if repo.profile.F5AddressListFullPath != "/Common/AL-shop-front" {
		t.Fatalf("address list path not kept: %q", repo.profile.F5AddressListFullPath)
	}

	f5Repo.fail, f5Repo.calls = nil, nil
	u.processLearningProfiles(context.Background(), now.Add(5*time.Minute))
	if repo.profile.WhitelistState != model.WhitelistStateEnforced {
		t.Fatalf("state after retry = %s", repo.profile.WhitelistState)
	}
	for _, call := range f5Repo.calls {
		if strings.HasPrefix(call, "CreateAddressList") {
			t.Fatalf("retry created the address list again: %s", call)
		}
	}
	if !strings.HasPrefix(f5Repo.calls[1], "UpdateAddressList") {
		t.Fatalf("retry did not refresh the address list: %q", f5Repo.calls)
	}
}

func TestEmptyWhitelistIsNotEnforced(t *testing.T) {
	now := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	repo := newWhitelistRepo(endedProfile(now))
	f5Repo := &whitelistF5{}
	u := newWhitelistUsecase(repo, f5Repo)

	u.processLearningProfiles(context.Background(), now)
	if len(f5Repo.calls) != 1 || !strings.HasPrefix(f5Repo.calls[0], "ListASMEventRequests") {
		t.Fatalf("F5 calls = %q, want only the poll", f5Repo.calls)
	}
	p := repo.profile
	if p.WhitelistState != model.WhitelistStateLearning || p.LearningStartedAt != nil || p.LearningEndsAt != nil {
		t.Fatalf("profile = %+v, want learning again without a start", p)
	}
}

func TestEnforceWaitsForRunningOperation(t *testing.T) {
	now := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	repo := newWhitelistRepo(endedProfile(now), "192.0.2.7")
	u := newWhitelistUsecase(repo, &whitelistF5{})
	repo.profile.Status = model.SecurityProfileStatusPending

	u.endLearningPeriod(context.Background(), repo.profile)
	if repo.profile.WhitelistState != model.WhitelistStateLearning || repo.profile.Status != model.SecurityProfileStatusPending {
		t.Fatalf("profile = %s / %s, want untouched", repo.profile.WhitelistState, repo.profile.Status)
	}
}

type allowAllPermission struct{ permission.Usecase }

func (allowAllPermission) CheckUserPermission(*gin.Context, string, string, bool) bool { return true }

func whitelistContext(role string) *gin.Context {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
	c.Set(constant.ContextUserRole, role)
	c.Set(constant.ContextUserID, "user-1")
	return c
}

func enforcedProfile(ips ...string) *whitelistRepo {
	profile := learningProfile()
	profile.WhitelistState = model.WhitelistStateEnforced
	profile.F5AddressListFullPath = "/Common/AL-shop-front"
	return newWhitelistRepo(profile, ips...)
}

func TestAddWhitelistIPNeedsSuperAdmin(t *testing.T) {
	repo := enforcedProfile("192.0.2.7")
	f5Repo := &whitelistF5{}
	u := newWhitelistUsecase(repo, f5Repo)
	_, err := u.AddWhitelistIP(whitelistContext("Owner"), "profile-1", request.AddWhitelistIP{IPAddress: "192.0.2.8"})
	if !errors.Is(err, constant.ErrSuperAdminOnly) || len(f5Repo.calls) != 0 || len(repo.active()) != 1 {
		t.Fatalf("add by owner: %v, calls %q", err, f5Repo.calls)
	}
}

func TestAddWhitelistIPUpdatesEnforcedList(t *testing.T) {
	repo := enforcedProfile("192.0.2.7")
	f5Repo := &whitelistF5{}
	u := newWhitelistUsecase(repo, f5Repo)

	added, err := u.AddWhitelistIP(whitelistContext(constant.RoleSuperadmin), "profile-1", request.AddWhitelistIP{IPAddress: "2001:DB8::2"})
	if err != nil || added.IPAddress != "2001:db8::2" || added.Source != model.WhitelistIPSourceManual {
		t.Fatalf("add: %+v, %v", added, err)
	}
	want := `UpdateAddressList {"path":"/Common/AL-shop-front","req":{"addresses":[{"name":"192.0.2.7"},{"name":"2001:db8::2"}]}}`
	if len(f5Repo.calls) != 1 || f5Repo.calls[0] != want {
		t.Fatalf("F5 calls = %q", f5Repo.calls)
	}

	_, err = u.AddWhitelistIP(whitelistContext(constant.RoleGodMode), "profile-1", request.AddWhitelistIP{IPAddress: "192.0.2.7"})
	if !errors.Is(err, constant.ErrWhitelistIPExists) {
		t.Fatalf("duplicate add: %v", err)
	}
}

func TestAddWhitelistIPUndoneWhenF5Fails(t *testing.T) {
	repo := enforcedProfile("192.0.2.7")
	u := newWhitelistUsecase(repo, &whitelistF5{fail: map[string]error{"UpdateAddressList": errors.New("boom")}})
	_, err := u.AddWhitelistIP(whitelistContext(constant.RoleSuperadmin), "profile-1", request.AddWhitelistIP{IPAddress: "192.0.2.8"})
	if err == nil || !reflect.DeepEqual(repo.active(), []string{"192.0.2.7"}) {
		t.Fatalf("add with F5 failure: %v, whitelist %q", err, repo.active())
	}
}

func TestAddWhitelistIPDuringLearningStaysInDatabase(t *testing.T) {
	repo := newWhitelistRepo(learningProfile())
	f5Repo := &whitelistF5{}
	u := newWhitelistUsecase(repo, f5Repo)
	_, err := u.AddWhitelistIP(whitelistContext(constant.RoleSuperadmin), "profile-1", request.AddWhitelistIP{IPAddress: "192.0.2.8"})
	if err != nil || len(f5Repo.calls) != 0 || len(repo.active()) != 1 {
		t.Fatalf("add during learning: %v, calls %q", err, f5Repo.calls)
	}
}

func TestAddWhitelistIPRejectedWithoutLearningPeriod(t *testing.T) {
	profile := learningProfile()
	profile.WhitelistState = model.WhitelistStateNone
	u := newWhitelistUsecase(newWhitelistRepo(profile), &whitelistF5{})
	_, err := u.AddWhitelistIP(whitelistContext(constant.RoleSuperadmin), "profile-1", request.AddWhitelistIP{IPAddress: "192.0.2.8"})
	if !errors.Is(err, constant.ErrWhitelistNotAvailable) {
		t.Fatalf("add without learning period: %v", err)
	}
}

func TestDeleteLastEnforcedIPRejected(t *testing.T) {
	repo := enforcedProfile("192.0.2.7")
	f5Repo := &whitelistF5{}
	u := newWhitelistUsecase(repo, f5Repo)
	err := u.DeleteWhitelistIP(whitelistContext(constant.RoleSuperadmin), "profile-1", "id-192.0.2.7")
	if !errors.Is(err, constant.ErrWhitelistLastIP) || len(repo.active()) != 1 || len(f5Repo.calls) != 0 {
		t.Fatalf("delete last IP: %v", err)
	}
}

func TestDeleteWhitelistIPRestoredWhenF5Fails(t *testing.T) {
	repo := enforcedProfile("192.0.2.7", "192.0.2.8")
	u := newWhitelistUsecase(repo, &whitelistF5{fail: map[string]error{"UpdateAddressList": errors.New("boom")}})
	err := u.DeleteWhitelistIP(whitelistContext(constant.RoleSuperadmin), "profile-1", "id-192.0.2.8")
	if err == nil || len(repo.active()) != 2 {
		t.Fatalf("delete with F5 failure: %v, whitelist %q", err, repo.active())
	}

	f5Repo := &whitelistF5{}
	u = newWhitelistUsecase(repo, f5Repo)
	err = u.DeleteWhitelistIP(whitelistContext(constant.RoleSuperadmin), "profile-1", "id-192.0.2.8")
	want := `UpdateAddressList {"path":"/Common/AL-shop-front","req":{"addresses":[{"name":"192.0.2.7"}]}}`
	if err != nil || len(f5Repo.calls) != 1 || f5Repo.calls[0] != want {
		t.Fatalf("delete: %v, calls %q", err, f5Repo.calls)
	}
}

func TestSmartResolve(t *testing.T) {
	repo := enforcedProfile("192.0.2.7")
	f5Repo := &whitelistF5{event: event("203.0.113.5", "2026-12-18T00:00:00Z")}
	u := newWhitelistUsecase(repo, f5Repo)

	added, err := u.SmartResolveWhitelistIP(whitelistContext(constant.RoleSuperadmin), "profile-1",
		request.SmartResolveWhitelistIP{SupportID: "8262403972304768737"})
	if err != nil || added.IPAddress != "203.0.113.5" || added.Source != model.WhitelistIPSourceSmartResolve ||
		added.SupportID != "8262403972304768737" {
		t.Fatalf("smart resolve: %+v, %v", added, err)
	}

	f5Repo.event.VirtualServerName = "/Common/other-vs"
	_, err = u.SmartResolveWhitelistIP(whitelistContext(constant.RoleSuperadmin), "profile-1",
		request.SmartResolveWhitelistIP{SupportID: "1"})
	if !errors.Is(err, constant.ErrSupportIDOtherProfile) {
		t.Fatalf("support ID of another profile: %v", err)
	}

	f5Repo.fail = map[string]error{"GetASMEventRequest": fmt.Errorf("get: %w", f5.ErrNotFound)}
	_, err = u.SmartResolveWhitelistIP(whitelistContext(constant.RoleSuperadmin), "profile-1",
		request.SmartResolveWhitelistIP{SupportID: "2"})
	if !errors.Is(err, constant.ErrSupportIDNotFound) {
		t.Fatalf("unknown support ID: %v", err)
	}
}

func TestNormalizeIP(t *testing.T) {
	cases := map[string]string{
		"192.0.2.7": "192.0.2.7", " 192.0.2.7 ": "192.0.2.7", "10.0.0.1%2": "10.0.0.1",
		"::ffff:192.0.2.7": "192.0.2.7", "2001:DB8:0::1": "2001:db8::1",
	}
	for in, want := range cases {
		got, ok := normalizeIP(in)
		if !ok || got != want {
			t.Errorf("normalizeIP(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "not-an-ip", "192.0.2.300", "192.0.2.0/24"} {
		if _, ok := normalizeIP(in); ok {
			t.Errorf("normalizeIP(%q) accepted", in)
		}
	}
}
