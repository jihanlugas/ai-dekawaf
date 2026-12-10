package securityprofile

import (
	"ai-dekawaf/model"
	"ai-dekawaf/request"
	"ai-dekawaf/response"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func createRequest(t *testing.T) request.CreateSecurityProfile {
	t.Helper()
	cert, key := testFileHeaders(t, []byte("cert-pem"), []byte("key-pem"))
	return request.CreateSecurityProfile{
		Name: "My Profile", Domain: "example.com", Node: "203.0.113.20", Port: "443",
		Destination: "192.0.2.10", EnforcementMode: "blocking", CertificateFile: cert, KeyFile: key,
	}
}

func runCreateF5(
	t *testing.T, repo *recordingF5Repo, req request.CreateSecurityProfile,
) (model.SecurityProfile, error) {
	t.Helper()
	u := &usecase{f5Repo: repo}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/", nil)
	c.Request.Header.Set("X-Real-IP", "198.51.100.7")
	return u.createF5SecurityProfile(c, req, model.SecurityProfile{ID: "sp-1", Name: req.Name})
}

// readGoldenCalls reads expected F5 calls, one "Name<TAB>JSON arguments" per line.
func readGoldenCalls(t *testing.T, path string) []f5Call {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var calls []f5Call
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		name, arg, ok := strings.Cut(line, "\t")
		if !ok {
			t.Fatalf("bad golden line %q", line)
		}
		calls = append(calls, f5Call{Name: name, Arg: arg})
	}
	return calls
}

func callNames(calls []f5Call) string {
	names := make([]string, len(calls))
	for i, c := range calls {
		names[i] = c.Name
	}
	return strings.Join(names, " ")
}

// Pins every F5 call, with its arguments, made for a profile using all options.
// Random name suffixes are normalised to -SUFFIX.
func TestCreateF5SecurityProfileFullSequence(t *testing.T) {
	req := createRequest(t)
	chain, _ := testFileHeaders(t, []byte("chain-pem"), []byte("unused"))
	req.ChainFile, req.BotProtection = chain, true
	req.ServerTecnologies = []string{"https://f5/tech/1", "https://f5/tech/2"}
	repo := &recordingF5Repo{failAt: -1}

	profile, err := runCreateF5(t, repo, req)
	if err != nil {
		t.Fatal(err)
	}
	want := readGoldenCalls(t, "testdata/create_f5_full_sequence.golden")
	if len(repo.calls) != len(want) {
		t.Fatalf("calls = %s\nwant    %s", callNames(repo.calls), callNames(want))
	}
	for i := range want {
		if repo.calls[i] != want[i] {
			t.Errorf("call %d = %s %s\nwant     %s %s",
				i, repo.calls[i].Name, repo.calls[i].Arg, want[i].Name, want[i].Arg)
		}
	}

	certPath := randomSuffix.ReplaceAllString(profile.F5CertificatePath, "-SUFFIX")
	chainPath := randomSuffix.ReplaceAllString(profile.F5ChainPath, "-SUFFIX")
	keyPath := randomSuffix.ReplaceAllString(profile.F5KeyPath, "-SUFFIX")
	got := []string{profile.F5NodeFullPath, profile.F5PoolFullPath, certPath, chainPath, keyPath,
		profile.F5ClientSSLFullPath, profile.F5VirtualServerFullPath, profile.F5PolicyFullPath, profile.F5PolicyID}
	wantPaths := []string{"/Common/my-profile-node", "/Common/my-profile-pool", "/Common/my-profile-SUFFIX.crt",
		"/Common/my-profile-SUFFIX-chain.crt", "/Common/my-profile-SUFFIX.key", "/Common/my-profile-client-ssl",
		"/Common/my-profile-vs", "/Common/my-profile-policy", "policy-id"}
	if strings.Join(got, " ") != strings.Join(wantPaths, " ") {
		t.Fatalf("profile paths = %v\nwant            %v", got, wantPaths)
	}
	suffixes := randomSuffix.FindAllString(profile.F5CertificatePath+profile.F5ChainPath+profile.F5KeyPath, -1)
	if len(suffixes) != 3 || suffixes[0] != suffixes[1] || suffixes[1] != suffixes[2] {
		t.Fatalf("certificate, chain and key do not share one suffix: %v", suffixes)
	}
}

func TestCreateF5SecurityProfileWithoutChainOrBotProtection(t *testing.T) {
	repo := &recordingF5Repo{failAt: -1}
	profile, err := runCreateF5(t, repo, createRequest(t))
	if err != nil {
		t.Fatal(err)
	}
	want := "ListNode CreateNode CreatePool Upload InstallCertOrChain Upload InstallKey CreateSslSecurityProfile " +
		"ActiveSNI CreateVS CreateSecurityPolicy AssignSecurityPolicyToVS SetLearningModePolicy ApplyPolicy"
	if got := callNames(repo.calls); got != want {
		t.Fatalf("calls = %s\nwant    %s", got, want)
	}
	if !strings.Contains(repo.calls[7].Arg, `"chain":""`) || profile.F5ChainPath != "" {
		t.Fatalf("expected no chain: %s, chain path %q", repo.calls[7].Arg, profile.F5ChainPath)
	}
}

func TestCreateF5SecurityProfileTransparentPolicy(t *testing.T) {
	req := createRequest(t)
	req.EnforcementMode = "transparent"
	repo := &recordingF5Repo{failAt: -1}
	_, err := runCreateF5(t, repo, req)
	if err != nil {
		t.Fatal(err)
	}
	policy := repo.calls[10]
	if policy.Name != "CreateSecurityPolicy" || !strings.Contains(policy.Arg, `"enforcementMode":"transparent"`) {
		t.Fatalf("policy call = %+v", policy)
	}
}

// A failed step must still return the paths of everything created before it,
// because delete uses them to clean up F5.
func TestCreateF5SecurityProfileKeepsCreatedPathsOnFailure(t *testing.T) {
	// Paths: node, pool, cert, chain, key, client SSL, virtual server, policy, policy ID.
	const (
		node = "/Common/my-profile-node"
		pool = "/Common/my-profile-pool"
		cert = "/Common/my-profile-SUFFIX.crt"
		key  = "/Common/my-profile-SUFFIX.key"
		ssl  = "/Common/my-profile-client-ssl"
		vs   = "/Common/my-profile-vs"
	)
	cases := []struct {
		name   string
		failAt int
		want   []string
	}{
		{"CreatePool fails", 2, []string{node, "", "", "", "", "", "", "", ""}},
		{"ActiveSNI fails", 8, []string{node, pool, cert, "", key, ssl, "", "", ""}},
		{"CreateVS fails", 9, []string{node, pool, cert, "", key, ssl, "", "", ""}},
		{"AssignSecurityPolicyToVS fails", 11,
			[]string{node, pool, cert, "", key, ssl, vs, "/Common/my-profile-policy", "policy-id"}},
		{"ApplyPolicy fails", 13,
			[]string{node, pool, cert, "", key, ssl, vs, "/Common/my-profile-policy", "policy-id"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := &recordingF5Repo{failAt: tc.failAt}
			profile, err := runCreateF5(t, repo, createRequest(t))
			if err == nil {
				t.Fatal("expected an error")
			}
			got := []string{profile.F5NodeFullPath, profile.F5PoolFullPath,
				randomSuffix.ReplaceAllString(profile.F5CertificatePath, "-SUFFIX"), profile.F5ChainPath,
				randomSuffix.ReplaceAllString(profile.F5KeyPath, "-SUFFIX"), profile.F5ClientSSLFullPath,
				profile.F5VirtualServerFullPath, profile.F5PolicyFullPath, profile.F5PolicyID}
			if strings.Join(got, "|") != strings.Join(tc.want, "|") {
				t.Fatalf("paths = %q\nwant    %q", got, tc.want)
			}
		})
	}
}

// findCall returns the first recorded call with the given name.
func findCall(t *testing.T, calls []f5Call, name string) f5Call {
	t.Helper()
	for _, c := range calls {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no %s call in %s", name, callNames(calls))
	return f5Call{}
}

// The virtual server always listens on 443 with SNAT and an HTTP profile;
// req.Port is the origin port, so an HTTP origin gets no server SSL profile.
func TestCreateF5SecurityProfileHTTPOrigin(t *testing.T) {
	req := createRequest(t)
	req.Port = "80"
	repo := &recordingF5Repo{failAt: -1}
	_, err := runCreateF5(t, repo, req)
	if err != nil {
		t.Fatal(err)
	}
	pool := findCall(t, repo.calls, "CreatePool")
	if !strings.Contains(pool.Arg, `"name":"/Common/my-profile-node:80"`) {
		t.Fatalf("pool member must use the origin port 80: %s", pool.Arg)
	}
	vs := findCall(t, repo.calls, "CreateVS")
	for _, want := range []string{
		`"destination":"192.0.2.10:443"`,
		`"sourceAddressTranslation":{"type":"automap"}`,
		`{"name":"http","context":"all"}`,
	} {
		if !strings.Contains(vs.Arg, want) {
			t.Errorf("CreateVS missing %s: %s", want, vs.Arg)
		}
	}
	if strings.Contains(vs.Arg, "serverside") {
		t.Errorf("HTTP origin must not get a server SSL profile: %s", vs.Arg)
	}
}

// F5 allows one node per address, so a profile whose origin address already has
// a node reuses it instead of creating one.
func TestCreateF5SecurityProfileReusesExistingNode(t *testing.T) {
	repo := &recordingF5Repo{failAt: -1, nodes: []response.F5CreateNode{
		{Name: "other", FullPath: "/Common/other", Address: "198.51.100.1"},
		{Name: "shared-node", FullPath: "/Common/shared-node", Address: "203.0.113.20%0"},
	}}
	profile, err := runCreateF5(t, repo, createRequest(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := callNames(repo.calls[:2]); got != "ListNode CreatePool" {
		t.Fatalf("calls = %s, want ListNode CreatePool without CreateNode", callNames(repo.calls))
	}
	if !strings.Contains(repo.calls[1].Arg, `"name":"/Common/shared-node:443"`) {
		t.Fatalf("pool must use the existing node: %s", repo.calls[1].Arg)
	}
	if profile.F5NodeFullPath != "/Common/shared-node" || profile.NodeName != "shared-node" {
		t.Fatalf("profile node = %q (%q), want /Common/shared-node", profile.F5NodeFullPath, profile.NodeName)
	}
}

// With a learning log profile configured, a new profile starts its Whitelist IP
// learning period: the log profile is added to the virtual server next to the
// bot defense log profile, which PATCH would otherwise remove.
func TestCreateF5SecurityProfileStartsLearningPeriod(t *testing.T) {
	t.Setenv("F5_LEARNING_LOG_PROFILE", "/Common/Log all requests")
	req := createRequest(t)
	req.BotProtection = true
	repo := &recordingF5Repo{failAt: -1, logProfiles: []string{"/Common/local-bot-defense"}}
	profile, err := runCreateF5(t, repo, req)
	if err != nil {
		t.Fatal(err)
	}
	last := repo.calls[len(repo.calls)-2:]
	if callNames(last) != "GetVS PatchVSSecurity" {
		t.Fatalf("calls = %s, want GetVS PatchVSSecurity last", callNames(repo.calls))
	}
	want := `["/Common/my-profile-vs",{"securityLogProfiles":["/Common/local-bot-defense","/Common/Log all requests"]}]`
	if last[1].Arg != want {
		t.Fatalf("PatchVSSecurity = %s, want %s", last[1].Arg, want)
	}
	if profile.WhitelistState != model.WhitelistStateLearning || profile.LearningStartedAt != nil {
		t.Fatalf("whitelist = %s started %v, want learning without a start", profile.WhitelistState, profile.LearningStartedAt)
	}
}

func TestCreateF5SecurityProfileWithoutLearningLogProfile(t *testing.T) {
	t.Setenv("F5_LEARNING_LOG_PROFILE", "")
	repo := &recordingF5Repo{failAt: -1}
	profile, err := runCreateF5(t, repo, createRequest(t))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(callNames(repo.calls), "PatchVSSecurity") || profile.WhitelistState != model.WhitelistStateNone {
		t.Fatalf("calls = %s, state %s; want no learning period", callNames(repo.calls), profile.WhitelistState)
	}
}
