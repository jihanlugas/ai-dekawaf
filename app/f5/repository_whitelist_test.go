package f5

import (
	"ai-dekawaf/request"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

type recordedRequest struct {
	method, path, rawQuery, body string
}

// whitelistServer answers every request with status and body and records it.
func whitelistServer(t *testing.T, status int, body string) (*[]recordedRequest, Repository) {
	t.Helper()
	var requests []recordedRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		requests = append(requests, recordedRequest{r.Method, r.URL.Path, r.URL.RawQuery, string(data)})
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	t.Setenv("F5_URL", server.URL)
	return &requests, NewRepository()
}

func TestListASMEventRequestsQuery(t *testing.T) {
	requests, repo := whitelistServer(t, http.StatusOK,
		`{"totalItems":1,"items":[{"id":"8262403972304768737","clientIp":"192.0.2.7","virtualServerName":"/Common/shop-vs","requestDatetime":"2026-11-09T01:26:03Z"}]}`)

	data, err := repo.ListASMEventRequests(context.Background(), request.F5ASMEventQuery{
		VirtualServerName: "/Common/shop-vs", Since: "2026-11-08T00:00:00Z", ExcludeBlocked: true, Top: 500, Skip: 1000,
	})
	if err != nil || len(data.Items) != 1 || data.Items[0].ClientIP != "192.0.2.7" {
		t.Fatalf("list: %+v, %v", data, err)
	}
	got := (*requests)[0]
	wantQuery := "$filter=virtualServerName%20eq%20%27%2FCommon%2Fshop-vs%27%20and%20requestDatetime%20ge%20%272026-11-08T00%3A00%3A00Z%27" +
		"%20and%20requestStatus%20ne%20%27blocked%27" +
		"&$select=id,clientIp,virtualServerName,requestDatetime,requestStatus&$orderby=requestDatetime%20asc&$top=500&$skip=1000"
	if got.method != http.MethodGet || got.path != "/mgmt/tm/asm/events/requests" || got.rawQuery != wantQuery {
		t.Fatalf("request = %s %s?%s\nwant query %s", got.method, got.path, got.rawQuery, wantQuery)
	}

	_, err = repo.ListASMEventRequests(context.Background(), request.F5ASMEventQuery{})
	if err == nil || len(*requests) != 1 {
		t.Fatalf("query without virtual server: err %v, requests %d", err, len(*requests))
	}
}

func TestListASMEventRequestsWithoutSince(t *testing.T) {
	requests, repo := whitelistServer(t, http.StatusOK, `{"items":[]}`)
	_, err := repo.ListASMEventRequests(context.Background(), request.F5ASMEventQuery{VirtualServerName: "/Common/a", Top: 10})
	if err != nil {
		t.Fatal(err)
	}
	want := "$filter=virtualServerName%20eq%20%27%2FCommon%2Fa%27&$select=id,clientIp,virtualServerName,requestDatetime,requestStatus" +
		"&$orderby=requestDatetime%20asc&$top=10&$skip=0"
	if (*requests)[0].rawQuery != want {
		t.Fatalf("query = %s, want %s", (*requests)[0].rawQuery, want)
	}
}

func TestGetASMEventRequest(t *testing.T) {
	requests, repo := whitelistServer(t, http.StatusNotFound, `{"code":404,"message":"Object not found"}`)
	_, err := repo.GetASMEventRequest(context.Background(), "8262403972304768737")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("error = %v, want ErrNotFound", err)
	}
	got := (*requests)[0]
	if got.path != "/mgmt/tm/asm/events/requests/8262403972304768737" ||
		got.rawQuery != "$select=id,clientIp,virtualServerName,requestDatetime,requestStatus" {
		t.Fatalf("request = %s?%s", got.path, got.rawQuery)
	}
}

func TestPatchVSSecurity(t *testing.T) {
	requests, repo := whitelistServer(t, http.StatusOK, `{"name":"shop-vs"}`)
	_, err := repo.PatchVSSecurity(context.Background(), "/Common/shop-vs", request.F5PatchVSSecurity{
		SecurityLogProfiles: []string{"/Common/local-bot-defense"},
		FwEnforcedPolicy:    "/Common/FW-shop",
	})
	if err != nil {
		t.Fatal(err)
	}
	got := (*requests)[0]
	want := `{"securityLogProfiles":["/Common/local-bot-defense"],"fwEnforcedPolicy":"/Common/FW-shop"}`
	if got.method != http.MethodPatch || got.path != "/mgmt/tm/ltm/virtual/~Common~shop-vs" || got.body != want {
		t.Fatalf("request = %s %s %s", got.method, got.path, got.body)
	}

	// An empty list must still be sent: PATCH replaces the whole list.
	_, err = repo.PatchVSSecurity(context.Background(), "/Common/shop-vs", request.F5PatchVSSecurity{SecurityLogProfiles: []string{}})
	if err != nil || (*requests)[1].body != `{"securityLogProfiles":[]}` {
		t.Fatalf("empty list body = %s, %v", (*requests)[1].body, err)
	}
}

func TestAddressListRequests(t *testing.T) {
	requests, repo := whitelistServer(t, http.StatusOK, `{"name":"AL-shop","fullPath":"/Common/AL-shop"}`)
	ctx := context.Background()
	created, err := repo.CreateAddressList(ctx, request.F5CreateAddressList{
		Name: "AL-shop", Partition: "Common", Addresses: []request.F5AddressListAddress{{Name: "192.0.2.7"}, {Name: "2001:db8::1"}},
	})
	if err != nil || created.FullPath != "/Common/AL-shop" {
		t.Fatalf("create: %+v, %v", created, err)
	}
	_, err = repo.UpdateAddressList(ctx, "/Common/AL-shop", request.F5UpdateAddressList{
		Addresses: []request.F5AddressListAddress{{Name: "192.0.2.8"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = repo.DeleteAddressList(ctx, "/Common/AL-shop")
	if err != nil {
		t.Fatal(err)
	}
	want := []recordedRequest{
		{http.MethodPost, "/mgmt/tm/security/firewall/address-list", "",
			`{"name":"AL-shop","partition":"Common","addresses":[{"name":"192.0.2.7"},{"name":"2001:db8::1"}]}`},
		{http.MethodPatch, "/mgmt/tm/security/firewall/address-list/~Common~AL-shop", "", `{"addresses":[{"name":"192.0.2.8"}]}`},
		{http.MethodDelete, "/mgmt/tm/security/firewall/address-list/~Common~AL-shop", "", ""},
	}
	assertRequests(t, *requests, want)
}

func TestFirewallPolicyRequests(t *testing.T) {
	requests, repo := whitelistServer(t, http.StatusOK, `{"name":"FW-shop","fullPath":"/Common/FW-shop"}`)
	ctx := context.Background()
	_, err := repo.CreateFirewallPolicy(ctx, request.F5CreateFirewallPolicy{
		Name: "FW-shop", Partition: "Common",
		Rules: []request.F5FirewallRule{
			{Name: "allow_whitelist", Action: "accept", Source: &request.F5FirewallRuleSource{AddressLists: []string{"/Common/AL-shop"}}},
			{Name: "default_deny", Action: "drop"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = repo.DeleteFirewallPolicy(ctx, "/Common/FW-shop")
	if err != nil {
		t.Fatal(err)
	}
	want := []recordedRequest{
		{http.MethodPost, "/mgmt/tm/security/firewall/policy", "",
			`{"name":"FW-shop","partition":"Common","rules":[` +
				`{"name":"allow_whitelist","action":"accept","source":{"addressLists":["/Common/AL-shop"]}},` +
				`{"name":"default_deny","action":"drop"}]}`},
		{http.MethodDelete, "/mgmt/tm/security/firewall/policy/~Common~FW-shop", "", ""},
	}
	assertRequests(t, *requests, want)
}

func assertRequests(t *testing.T, got, want []recordedRequest) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("requests = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i].body != "" && want[i].body != "" {
			var a, b interface{}
			_ = json.Unmarshal([]byte(got[i].body), &a)
			_ = json.Unmarshal([]byte(want[i].body), &b)
			gotJSON, _ := json.Marshal(a)
			wantJSON, _ := json.Marshal(b)
			got[i].body, want[i].body = string(gotJSON), string(wantJSON)
		}
		if got[i] != want[i] {
			t.Errorf("request %d = %+v\nwant %+v", i, got[i], want[i])
		}
	}
}
