package securityprofile

import (
	"ai-dekawaf/app/f5"
	"ai-dekawaf/request"
	"ai-dekawaf/response"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"regexp"
)

type f5Call struct {
	Name string
	Arg  string
}

// recordingF5Repo records every F5 call made while creating a security profile.
// The call with index failAt (0-based) fails; -1 never fails.
type recordingF5Repo struct {
	f5.Repository
	failAt int
	calls  []f5Call
	// nodes is what ListNode returns: the nodes that already exist on F5.
	nodes []response.F5CreateNode
	// logProfiles is the securityLogProfiles GetVS returns.
	logProfiles []string
}

var randomSuffix = regexp.MustCompile(`-[0-9a-f]{8}`)

func (r *recordingF5Repo) record(name string, args ...any) error {
	encoded, err := json.Marshal(args)
	if err != nil {
		return err
	}
	arg := randomSuffix.ReplaceAllString(string(encoded), "-SUFFIX")
	r.calls = append(r.calls, f5Call{Name: name, Arg: arg})
	if len(r.calls)-1 == r.failAt {
		return errors.New("f5 failed at " + name)
	}
	return nil
}

func (r *recordingF5Repo) CreateNode(_ context.Context, req request.F5CreateNode) (response.F5CreateNode, error) {
	return response.F5CreateNode{FullPath: "/Common/" + req.Name}, r.record("CreateNode", req)
}

func (r *recordingF5Repo) ListNode(_ context.Context) (response.F5ListNode, error) {
	return response.F5ListNode{Items: r.nodes}, r.record("ListNode")
}

func (r *recordingF5Repo) CreatePool(_ context.Context, req request.F5CreatePool) (response.F5CreatePool, error) {
	return response.F5CreatePool{FullPath: "/Common/" + req.Name}, r.record("CreatePool", req)
}

func (r *recordingF5Repo) Upload(
	_ context.Context, name string, file *multipart.FileHeader,
) (response.F5Upload, error) {
	f, err := file.Open()
	if err != nil {
		return response.F5Upload{}, err
	}
	defer f.Close()
	content, err := io.ReadAll(f)
	if err != nil {
		return response.F5Upload{}, err
	}
	return response.F5Upload{LocalFilePath: "/var/upload/" + name}, r.record("Upload", name, string(content))
}

func (r *recordingF5Repo) InstallCertOrChain(_ context.Context, req request.F5Install) (response.F5Install, error) {
	return response.F5Install{}, r.record("InstallCertOrChain", req)
}

func (r *recordingF5Repo) InstallKey(_ context.Context, req request.F5Install) (response.F5Install, error) {
	return response.F5Install{}, r.record("InstallKey", req)
}

func (r *recordingF5Repo) CreateSslSecurityProfile(
	_ context.Context, req request.F5CreateSslSecurityProfile,
) (response.F5CreateSslSecurityProfile, error) {
	err := r.record("CreateSslSecurityProfile", req)
	return response.F5CreateSslSecurityProfile{FullPath: "/Common/" + req.Name}, err
}

func (r *recordingF5Repo) ActiveSNI(
	_ context.Context, fullpath string, req request.F5ActiveSNI,
) (response.F5ActiveSNI, error) {
	return response.F5ActiveSNI{}, r.record("ActiveSNI", fullpath, req)
}

func (r *recordingF5Repo) CreateVS(_ context.Context, req request.F5CreateVS) (response.F5VS, error) {
	return response.F5VS{FullPath: "/Common/" + req.Name}, r.record("CreateVS", req)
}

func (r *recordingF5Repo) CreateSecurityPolicy(
	_ context.Context, req request.F5CreateSecurityPolicy,
) (response.F5CreateSecurityPolicy, error) {
	err := r.record("CreateSecurityPolicy", req)
	return response.F5CreateSecurityPolicy{FullPath: "/Common/" + req.Name, ID: "policy-id"}, err
}

func (r *recordingF5Repo) AssignSecurityPolicyToVS(
	_ context.Context, policyID string, req request.F5AssignSecurityPolicyToVS,
) (response.F5GetSecurityPolicy, error) {
	return response.F5GetSecurityPolicy{}, r.record("AssignSecurityPolicyToVS", policyID, req)
}

func (r *recordingF5Repo) AssignServerTecnologyToSecurityPolicy(
	_ context.Context, policyID string, req request.F5AssignServerTecnologyToSecurityPolicy,
) (response.F5AssignServerTecnologyToSecurityPolicy, error) {
	err := r.record("AssignServerTecnologyToSecurityPolicy", policyID, req)
	return response.F5AssignServerTecnologyToSecurityPolicy{}, err
}

func (r *recordingF5Repo) SetLearningModePolicy(
	_ context.Context, policyID string, req request.F5SetLearningModePolicy,
) (response.F5SetLearningModePolicy, error) {
	return response.F5SetLearningModePolicy{}, r.record("SetLearningModePolicy", policyID, req)
}

func (r *recordingF5Repo) AttachBotDefenseandLogProfileToVS(
	_ context.Context, fullpath string, req request.F5AttachBotDefenseandLogProfileToVS,
) (response.F5AttachBotDefenseandLogProfileToVS, error) {
	return response.F5AttachBotDefenseandLogProfileToVS{}, r.record("AttachBotDefenseandLogProfileToVS", fullpath, req)
}

func (r *recordingF5Repo) AttachBotDefenseToVSProfile(
	_ context.Context, fullpath string, req request.F5VSProfile,
) (response.F5VSProfile, error) {
	return response.F5VSProfile{}, r.record("AttachBotDefenseToVSProfile", fullpath, req)
}

func (r *recordingF5Repo) ApplyPolicy(_ context.Context, req request.F5ApplyPolicy) (response.F5ApplyPolicy, error) {
	return response.F5ApplyPolicy{ID: "task-1", Status: applyPolicyCompleted}, r.record("ApplyPolicy", req)
}

func (r *recordingF5Repo) GetVS(_ context.Context, path string) (response.F5VS, error) {
	return response.F5VS{SecurityLogProfiles: r.logProfiles}, r.record("GetVS", path)
}

func (r *recordingF5Repo) PatchVSSecurity(_ context.Context, path string, req request.F5PatchVSSecurity) (response.F5VS, error) {
	return response.F5VS{}, r.record("PatchVSSecurity", path, req)
}
