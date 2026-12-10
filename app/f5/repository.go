package f5

import (
	"ai-dekawaf/helper"
	"ai-dekawaf/httpclient"
	"ai-dekawaf/request"
	"ai-dekawaf/response"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"
)

type Repository interface {
	Login(ctx context.Context) (err error)
	CreateNode(ctx context.Context, req request.F5CreateNode) (data response.F5CreateNode, err error)
	ListNode(ctx context.Context) (data response.F5ListNode, err error)
	CreatePool(ctx context.Context, req request.F5CreatePool) (data response.F5CreatePool, err error)
	GetMemberPool(ctx context.Context, poolFullPath, memberFullPath string) (data response.F5MemberPool, err error)
	ListMemberPool(ctx context.Context, poolFullPath string) (data response.F5ListMemberPool, err error)
	CreateSecurityPolicy(ctx context.Context, req request.F5CreateSecurityPolicy) (data response.F5CreateSecurityPolicy, err error)
	ListSecurityPolicy(ctx context.Context) (data response.F5ListSecurityPolicy, err error)
	ListServerTecnology(ctx context.Context) (data response.F5ListServerTecnology, err error)
	ListServerTecnologyInPolicy(ctx context.Context, policyID string) (data response.F5ListServerTecnologyInPolicy, err error)
	AssignSecurityPolicyToVS(ctx context.Context, policyID string, req request.F5AssignSecurityPolicyToVS) (data response.F5GetSecurityPolicy, err error)
	UpdatePolicyEnforcementMode(ctx context.Context, policyID string, req request.F5UpdatePolicyEnforcementMode) (data response.F5GetSecurityPolicy, err error)
	AssignServerTecnologyToSecurityPolicy(ctx context.Context, policyID string, req request.F5AssignServerTecnologyToSecurityPolicy) (data response.F5AssignServerTecnologyToSecurityPolicy, err error)
	SetLearningModePolicy(ctx context.Context, policyID string, req request.F5SetLearningModePolicy) (data response.F5SetLearningModePolicy, err error)
	GetLearningModePolicy(ctx context.Context, policyID string) (data response.F5GetLearningModePolicy, err error)
	GetSecurityPolicy(ctx context.Context, policyID string) (data response.F5GetSecurityPolicy, err error)
	ApplyPolicy(ctx context.Context, req request.F5ApplyPolicy) (data response.F5ApplyPolicy, err error)
	GetApplyPolicyTask(ctx context.Context, taskID string) (data response.F5ApplyPolicy, err error)
	GetBotDefense(ctx context.Context, fullpath string) (data response.F5BotDefense, err error)
	ListBotDefense(ctx context.Context) (data response.F5ListBotDefense, err error)
	GetLogProfile(ctx context.Context, fullpath string) (data response.F5LogProfile, err error)
	ListLogProfile(ctx context.Context) (data response.F5ListLogProfile, err error)
	AttachBotDefenseandLogProfileToVS(ctx context.Context, fullpath string, req request.F5AttachBotDefenseandLogProfileToVS) (data response.F5AttachBotDefenseandLogProfileToVS, err error)
	Upload(ctx context.Context, name string, fileReq *multipart.FileHeader) (data response.F5Upload, err error)
	InstallCertOrChain(ctx context.Context, req request.F5Install) (data response.F5Install, err error)
	InstallKey(ctx context.Context, req request.F5Install) (data response.F5Install, err error)
	ListCertAndChain(ctx context.Context) (data response.F5ListCertAndChain, err error)
	GetCertAndChain(ctx context.Context, fullpath string) (data response.F5CertAndChain, err error)
	ListKey(ctx context.Context) (data response.F5ListKey, err error)
	GetKey(ctx context.Context, fullpath string) (data response.F5Key, err error)
	CreateSslSecurityProfile(ctx context.Context, req request.F5CreateSslSecurityProfile) (data response.F5CreateSslSecurityProfile, err error)
	UpdateSslSecurityProfile(ctx context.Context, fullpath string, req request.F5UpdateSslSecurityProfile) (data response.F5CreateSslSecurityProfile, err error)
	ActiveSNI(ctx context.Context, fullpath string, req request.F5ActiveSNI) (data response.F5ActiveSNI, err error)
	ListSNI(ctx context.Context) (data response.F5ListSNI, err error)
	GetSNI(ctx context.Context, fullpath string) (data response.F5SNI, err error)
	CreateVS(ctx context.Context, req request.F5CreateVS) (data response.F5VS, err error)
	ListVS(ctx context.Context) (data response.F5ListVS, err error)
	GetVS(ctx context.Context, fullpath string) (data response.F5VS, err error)
	VerifySSLInVS(ctx context.Context, fullpath string) (data response.F5VerifySSLInVS, err error)
	ListVirtualAddress(ctx context.Context) (data response.F5ListVirtualAddress, err error)
	GetVirtualAddress(ctx context.Context, fullpath string) (data response.F5VirtualAddress, err error)
	AttachBotDefenseToVSProfile(ctx context.Context, fullpath string, req request.F5VSProfile) (data response.F5VSProfile, err error)
	DeleteVS(ctx context.Context, fullpath string) (err error)
	DeleteSecurityPolicy(ctx context.Context, policyID string) (err error)
	DeleteSslSecurityProfile(ctx context.Context, fullpath string) (err error)
	DeletePool(ctx context.Context, fullpath string) (err error)
	DeleteNode(ctx context.Context, fullpath string) (err error)
	DeleteCertOrChain(ctx context.Context, fullpath string) (err error)
	DeleteKey(ctx context.Context, fullpath string) (err error)

	// Whitelist IP (SRS FR-DWAF-0035).
	PatchVSSecurity(ctx context.Context, fullpath string, req request.F5PatchVSSecurity) (data response.F5VS, err error)
	ListASMEventRequests(ctx context.Context, query request.F5ASMEventQuery) (data response.F5ListASMEventRequests, err error)
	GetASMEventRequest(ctx context.Context, id string) (data response.F5ASMEventRequest, err error)
	CreateAddressList(ctx context.Context, req request.F5CreateAddressList) (data response.F5AddressList, err error)
	UpdateAddressList(ctx context.Context, fullpath string, req request.F5UpdateAddressList) (data response.F5AddressList, err error)
	DeleteAddressList(ctx context.Context, fullpath string) (err error)
	CreateFirewallPolicy(ctx context.Context, req request.F5CreateFirewallPolicy) (data response.F5FirewallPolicy, err error)
	DeleteFirewallPolicy(ctx context.Context, fullpath string) (err error)
}

// ErrNotFound is returned when F5 responds with 404 for the requested resource.
var ErrNotFound = errors.New("F5 resource not found")

type repository struct {
	loginMu      sync.Mutex
	refreshMu    sync.Mutex
	refreshTimer *time.Timer
}

func NewRepository() Repository {
	return &repository{}
}

var Token string

var tokenMu sync.RWMutex

const (
	tokenRefreshMaxLead    = time.Minute
	tokenRefreshRetryDelay = 5 * time.Second
)

func currentToken() string {
	tokenMu.RLock()
	defer tokenMu.RUnlock()
	return Token
}

func updateToken(token string) {
	tokenMu.Lock()
	defer tokenMu.Unlock()
	Token = token
}

const (
	headerContentType      = "Content-Type"
	headerContentRange     = "Content-Range"
	headerF5Auth           = "X-F5-Auth-Token"
	contentTypeJSON        = "application/json"
	contentTypeOctetStream = "application/octet-stream"
)

// F5 REST paths used by several methods.
const (
	pathASMPolicy        = "/mgmt/tm/asm/policies/%s"
	pathApplyPolicyTask  = "/mgmt/tm/asm/tasks/apply-policy"
	pathLTMVirtual       = "/mgmt/tm/ltm/virtual/%s"
	pathClientSSLProfile = "/mgmt/tm/ltm/profile/client-ssl/%s"
	pathASMEventRequests = "/mgmt/tm/asm/events/requests"
	pathAddressList      = "/mgmt/tm/security/firewall/address-list"
	pathFirewallPolicy   = "/mgmt/tm/security/firewall/policy"
)

// f5URL returns F5_URL followed by the formatted REST path.
func f5URL(format string, args ...any) string {
	return os.Getenv("F5_URL") + fmt.Sprintf(format, args...)
}

// jsonHeaders returns headers for an authenticated F5 JSON request.
// The token is read on every call so a refreshed token is always used.
func jsonHeaders() map[string]string {
	return map[string]string{headerContentType: contentTypeJSON, headerF5Auth: currentToken()}
}

func (r *repository) Login(ctx context.Context) (err error) {
	r.loginMu.Lock()
	defer r.loginMu.Unlock()

	var data response.F5Login
	loginRequest := request.F5Login{
		Username:          os.Getenv("F5_USERNAME"),
		Password:          os.Getenv("F5_PASSWORD"),
		LoginProviderName: "tmos",
	}

	res, err := httpclient.Post(ctx, f5URL("/mgmt/shared/authn/login"), map[string]string{
		headerContentType: contentTypeJSON,
	}, loginRequest)
	if err != nil {
		return err
	}

	if err := decodeF5Response(res, "login", &data); err != nil {
		return err
	}

	if data.Token.Token == "" {
		return fmt.Errorf("login response did not include token")
	}

	var expiresAt time.Time
	switch {
	case data.Token.ExpirationMicros > 0:
		expiresAt = time.UnixMicro(data.Token.ExpirationMicros)
	case data.Token.Timeout > 0:
		expiresAt = time.Now().Add(time.Duration(data.Token.Timeout) * time.Second)
	default:
		return fmt.Errorf("login response did not include token expiration")
	}

	updateToken(data.Token.Token)
	r.scheduleTokenRefresh(expiresAt)
	return nil
}

func (r *repository) scheduleTokenRefresh(expiresAt time.Time) {
	delay := time.Until(expiresAt)
	if delay <= 0 {
		delay = time.Second
	} else {
		lead := delay / 10
		if lead > tokenRefreshMaxLead {
			lead = tokenRefreshMaxLead
		}
		delay -= lead
	}
	r.scheduleLogin(delay)
}

func (r *repository) scheduleLogin(delay time.Duration) {
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()

	if r.refreshTimer != nil {
		r.refreshTimer.Stop()
	}
	r.refreshTimer = time.AfterFunc(delay, func() {
		if err := r.Login(context.Background()); err != nil {
			log.Printf("F5 token refresh failed; retrying in %s: %v", tokenRefreshRetryDelay, err)
			r.scheduleLogin(tokenRefreshRetryDelay)
		}
	})
}

func (r *repository) stopTokenRefresh() {
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()

	if r.refreshTimer != nil {
		r.refreshTimer.Stop()
		r.refreshTimer = nil
	}
}

func (r *repository) CreateNode(ctx context.Context, req request.F5CreateNode) (data response.F5CreateNode, err error) {
	res, err := httpclient.Post(ctx, f5URL("/mgmt/tm/ltm/node"), jsonHeaders(), req)
	if err != nil {
		return data, err
	}

	if err := decodeF5Response(res, "create node", &data); err != nil {
		return data, err
	}

	return data, nil
}

func (r *repository) ListNode(ctx context.Context) (data response.F5ListNode, err error) {
	res, err := httpclient.Get(ctx, f5URL("/mgmt/tm/ltm/node"), jsonHeaders())
	if err != nil {
		return data, err
	}
	err = decodeF5Response(res, "list node", &data)
	if err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) CreatePool(ctx context.Context, req request.F5CreatePool) (data response.F5CreatePool, err error) {
	res, err := httpclient.Post(ctx, f5URL("/mgmt/tm/ltm/pool"), jsonHeaders(), req)
	if err != nil {
		return data, err
	}

	if err := decodeF5Response(res, "create pool", &data); err != nil {
		return data, err
	}

	return data, nil
}

func (r *repository) GetMemberPool(ctx context.Context, poolFullPath, memberFullPath string) (data response.F5MemberPool, err error) {
	res, err := httpclient.Get(ctx, f5URL("/mgmt/tm/ltm/pool/%s/members/%s", helper.FormatF5Path(poolFullPath), helper.FormatF5Path(memberFullPath)), jsonHeaders())
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "get member pool", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) ListMemberPool(ctx context.Context, poolFullPath string) (data response.F5ListMemberPool, err error) {
	res, err := httpclient.Get(ctx, f5URL("/mgmt/tm/ltm/pool/%s/members", helper.FormatF5Path(poolFullPath)), jsonHeaders())
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "list member pool", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) CreateSecurityPolicy(ctx context.Context, req request.F5CreateSecurityPolicy) (data response.F5CreateSecurityPolicy, err error) {
	res, err := httpclient.Post(ctx, f5URL("/mgmt/tm/asm/policies"), jsonHeaders(), req)
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "create security policy", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) ListSecurityPolicy(ctx context.Context) (data response.F5ListSecurityPolicy, err error) {
	res, err := httpclient.Get(ctx, f5URL("/mgmt/tm/asm/policies"), jsonHeaders())
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "list security policy", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) ListServerTecnology(ctx context.Context) (data response.F5ListServerTecnology, err error) {
	res, err := httpclient.Get(ctx, f5URL("/mgmt/tm/asm/server-technologies"), jsonHeaders())
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "list server tecnology", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) ListServerTecnologyInPolicy(ctx context.Context, policyID string) (data response.F5ListServerTecnologyInPolicy, err error) {
	res, err := httpclient.Get(ctx, f5URL("/mgmt/tm/asm/policies/%s/server-technologies", url.PathEscape(policyID)), jsonHeaders())
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "list server tecnology in policy", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) AssignSecurityPolicyToVS(ctx context.Context, policyID string, req request.F5AssignSecurityPolicyToVS) (data response.F5GetSecurityPolicy, err error) {
	res, err := httpclient.Patch(ctx, f5URL(pathASMPolicy, url.PathEscape(policyID)), jsonHeaders(), req)
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "Assign security policy to vs", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) UpdatePolicyEnforcementMode(ctx context.Context, policyID string, req request.F5UpdatePolicyEnforcementMode) (data response.F5GetSecurityPolicy, err error) {
	res, err := httpclient.Patch(ctx, f5URL(pathASMPolicy, url.PathEscape(policyID)), jsonHeaders(), req)
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "Update enforcement mode ", &data); err != nil {
		return data, err
	}
	return data, nil
}

// ApplyPolicy starts an apply-policy task. F5 runs the task asynchronously:
// the response only says the task was accepted, so poll GetApplyPolicyTask
// until it reaches COMPLETED or FAILURE.
func (r *repository) ApplyPolicy(ctx context.Context, req request.F5ApplyPolicy) (data response.F5ApplyPolicy, err error) {
	res, err := httpclient.Post(ctx, f5URL(pathApplyPolicyTask), jsonHeaders(), req)
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "Apply policy", &data); err != nil {
		return data, err
	}
	return data, nil
}

// GetApplyPolicyTask returns the current state of an apply-policy task.
func (r *repository) GetApplyPolicyTask(ctx context.Context, taskID string) (data response.F5ApplyPolicy, err error) {
	res, err := httpclient.Get(ctx, f5URL(pathApplyPolicyTask+"/%s", url.PathEscape(taskID)), jsonHeaders())
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "Get apply policy task", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) AssignServerTecnologyToSecurityPolicy(ctx context.Context, policyID string, req request.F5AssignServerTecnologyToSecurityPolicy) (data response.F5AssignServerTecnologyToSecurityPolicy, err error) {
	res, err := httpclient.Post(ctx, f5URL("/mgmt/tm/asm/policies/%s/server-technologies", url.PathEscape(policyID)), jsonHeaders(), req)
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "Assign server tecnology to security policy", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) SetLearningModePolicy(ctx context.Context, policyID string, req request.F5SetLearningModePolicy) (data response.F5SetLearningModePolicy, err error) {
	res, err := httpclient.Patch(ctx, f5URL("/mgmt/tm/asm/policies/%s/policy-builder", url.PathEscape(policyID)), jsonHeaders(), req)
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "set learning mode policy", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) GetLearningModePolicy(ctx context.Context, policyID string) (data response.F5GetLearningModePolicy, err error) {
	res, err := httpclient.Get(ctx, f5URL("/mgmt/tm/asm/policies/%s/policy-builder", url.PathEscape(policyID)), jsonHeaders())
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "get learning mode policy", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) GetSecurityPolicy(ctx context.Context, policyID string) (data response.F5GetSecurityPolicy, err error) {
	res, err := httpclient.Get(ctx, f5URL(pathASMPolicy, url.PathEscape(policyID)), jsonHeaders())
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "get security policy", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) ListBotDefense(ctx context.Context) (data response.F5ListBotDefense, err error) {
	res, err := httpclient.Get(ctx, f5URL("/mgmt/tm/security/bot-defense/profile"), jsonHeaders())
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "get bot defense", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) GetBotDefense(ctx context.Context, fullpath string) (data response.F5BotDefense, err error) {
	res, err := httpclient.Get(ctx, f5URL("/mgmt/tm/security/bot-defense/profile/%s", helper.FormatF5Path(fullpath)), jsonHeaders())
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "get bot defense", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) ListLogProfile(ctx context.Context) (data response.F5ListLogProfile, err error) {
	res, err := httpclient.Get(ctx, f5URL("/mgmt/tm/security/log/profile"), jsonHeaders())
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "list log profile", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) GetLogProfile(ctx context.Context, fullpath string) (data response.F5LogProfile, err error) {
	res, err := httpclient.Get(ctx, f5URL("/mgmt/tm/security/log/profile/%s", helper.FormatF5Path(fullpath)), jsonHeaders())
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "get log profile", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) AttachBotDefenseandLogProfileToVS(ctx context.Context, fullpath string, req request.F5AttachBotDefenseandLogProfileToVS) (data response.F5AttachBotDefenseandLogProfileToVS, err error) {
	res, err := httpclient.Patch(ctx, f5URL(pathLTMVirtual, helper.FormatF5Path(fullpath)), jsonHeaders(), req)
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "attach bot defense and log profile to vs", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) Upload(ctx context.Context, name string, fileReq *multipart.FileHeader) (data response.F5Upload, err error) {
	if fileReq == nil {
		return data, fmt.Errorf("upload failed: file is nil")
	}

	file, err := fileReq.Open()
	if err != nil {
		return data, fmt.Errorf("open file: %w", err)
	}
	defer file.Close()

	// Read all file content to get actual size (multipart.FileHeader.Size may be inaccurate)
	fileContent, err := io.ReadAll(file)
	if err != nil {
		return data, fmt.Errorf("read file: %w", err)
	}
	fileSize := int64(len(fileContent))

	contentRange := fmt.Sprintf("0-%d/%d", fileSize-1, fileSize)
	fmt.Printf("Content-Range: %s\n", contentRange)

	res, err := httpclient.PostReader(ctx, f5URL("/mgmt/shared/file-transfer/uploads/%s", name),
		map[string]string{
			headerContentType:  contentTypeOctetStream,
			headerContentRange: contentRange,
			headerF5Auth:       currentToken(),
		},
		bytes.NewReader(fileContent),
		fileSize,
	)
	if err != nil {
		return data, err
	}

	if err := decodeF5Response(res, "upload", &data); err != nil {
		return data, err
	}

	return data, nil
}

func (r *repository) InstallCertOrChain(ctx context.Context, req request.F5Install) (data response.F5Install, err error) {
	res, err := httpclient.Post(ctx, f5URL("/mgmt/tm/sys/crypto/cert"), jsonHeaders(), req)
	if err != nil {
		return data, err
	}

	if err := decodeF5Response(res, "install cert or chain", &data); err != nil {
		return data, err
	}

	return data, nil
}

func (r *repository) InstallKey(ctx context.Context, req request.F5Install) (data response.F5Install, err error) {
	res, err := httpclient.Post(ctx, f5URL("/mgmt/tm/sys/crypto/key"), jsonHeaders(), req)
	if err != nil {
		return data, err
	}

	if err := decodeF5Response(res, "install key", &data); err != nil {
		return data, err
	}

	return data, nil
}

func (r *repository) ListCertAndChain(ctx context.Context) (data response.F5ListCertAndChain, err error) {
	res, err := httpclient.Get(ctx, f5URL("/mgmt/tm/sys/crypto/cert"), jsonHeaders())
	if err != nil {
		return data, err
	}

	if err := decodeF5Response(res, "list cert and chain", &data); err != nil {
		return data, err
	}

	return data, nil
}

func (r *repository) GetCertAndChain(ctx context.Context, fullpath string) (data response.F5CertAndChain, err error) {
	res, err := httpclient.Get(ctx, f5URL("/mgmt/tm/sys/crypto/cert/%s", helper.FormatF5Path(fullpath)), jsonHeaders())
	if err != nil {
		return data, err
	}

	if err := decodeF5Response(res, "get cert and chain", &data); err != nil {
		return data, err
	}

	return data, nil
}

func (r *repository) ListKey(ctx context.Context) (data response.F5ListKey, err error) {
	res, err := httpclient.Get(ctx, f5URL("/mgmt/tm/sys/crypto/key"), jsonHeaders())
	if err != nil {
		return data, err
	}

	if err := decodeF5Response(res, "list key", &data); err != nil {
		return data, err
	}

	return data, nil
}

func (r *repository) GetKey(ctx context.Context, fullpath string) (data response.F5Key, err error) {
	res, err := httpclient.Get(ctx, f5URL("/mgmt/tm/sys/crypto/key/%s", helper.FormatF5Path(fullpath)), jsonHeaders())
	if err != nil {
		return data, err
	}

	if err := decodeF5Response(res, "get key", &data); err != nil {
		return data, err
	}

	return data, nil
}

func (r *repository) CreateSslSecurityProfile(ctx context.Context, req request.F5CreateSslSecurityProfile) (data response.F5CreateSslSecurityProfile, err error) {
	res, err := httpclient.Post(ctx, f5URL("/mgmt/tm/ltm/profile/client-ssl"), jsonHeaders(), req)
	if err != nil {
		return data, err
	}

	if err := decodeF5Response(res, "create ssl security profile", &data); err != nil {
		return data, err
	}

	return data, nil
}

func (r *repository) UpdateSslSecurityProfile(ctx context.Context, fullpath string, req request.F5UpdateSslSecurityProfile) (data response.F5CreateSslSecurityProfile, err error) {
	res, err := httpclient.Patch(ctx, f5URL(pathClientSSLProfile, helper.FormatF5Path(fullpath)), jsonHeaders(), req)
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "update ssl security profile", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) ActiveSNI(ctx context.Context, fullpath string, req request.F5ActiveSNI) (data response.F5ActiveSNI, err error) {
	res, err := httpclient.Patch(ctx, f5URL(pathClientSSLProfile, helper.FormatF5Path(fullpath)), jsonHeaders(), req)
	if err != nil {
		return data, err
	}

	if err := decodeF5Response(res, "active sni", &data); err != nil {
		return data, err
	}

	return data, nil
}

func (r *repository) ListSNI(ctx context.Context) (data response.F5ListSNI, err error) {
	res, err := httpclient.Get(ctx, f5URL("/mgmt/tm/ltm/profile/client-ssl"), jsonHeaders())
	if err != nil {
		return data, err
	}

	if err := decodeF5Response(res, "list sni", &data); err != nil {
		return data, err
	}

	return data, nil
}

func (r *repository) GetSNI(ctx context.Context, fullpath string) (data response.F5SNI, err error) {
	res, err := httpclient.Get(ctx, f5URL(pathClientSSLProfile, helper.FormatF5Path(fullpath)), jsonHeaders())
	if err != nil {
		return data, err
	}

	if err := decodeF5Response(res, "get sni", &data); err != nil {
		return data, err
	}

	return data, nil
}

func (r *repository) CreateVS(ctx context.Context, req request.F5CreateVS) (data response.F5VS, err error) {
	res, err := httpclient.Post(ctx, f5URL("/mgmt/tm/ltm/virtual"), jsonHeaders(), req)
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "create vs", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) ListVS(ctx context.Context) (data response.F5ListVS, err error) {
	res, err := httpclient.Get(ctx, f5URL("/mgmt/tm/ltm/virtual"), jsonHeaders())
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "list vs", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) GetVS(ctx context.Context, fullpath string) (data response.F5VS, err error) {
	res, err := httpclient.Get(ctx, f5URL(pathLTMVirtual, helper.FormatF5Path(fullpath)), jsonHeaders())
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "get vs", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) VerifySSLInVS(ctx context.Context, fullpath string) (data response.F5VerifySSLInVS, err error) {
	res, err := httpclient.Get(ctx, f5URL("/mgmt/tm/ltm/virtual/%s/profiles", helper.FormatF5Path(fullpath)), jsonHeaders())
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "verify ssl in vs", &data); err != nil {
		return data, err
	}
	return data, nil
}

type notFoundError struct{ error }

func (e notFoundError) Unwrap() error { return ErrNotFound }

func wrapNotFound(status int, err error) error {
	if status == http.StatusNotFound {
		return notFoundError{err}
	}
	return err
}

func decodeF5Response(res *httpclient.Response, operation string, data interface{}) error {
	if res.StatusCode >= 400 {
		if res.StatusCode == http.StatusUnauthorized {
			return fmt.Errorf("F5 Unauthorized")
		}
		var f5Error response.F5Error
		if err := json.Unmarshal(res.Body, &f5Error); err != nil || f5Error.Message == "" {
			return wrapNotFound(res.StatusCode, fmt.Errorf("%s failed with status code: %d", operation, res.StatusCode))
		}
		return wrapNotFound(res.StatusCode, fmt.Errorf("%s failed: %s", operation, f5Error.Message))
	}
	if data == nil {
		return nil
	}
	if err := json.Unmarshal(res.Body, data); err != nil {
		return fmt.Errorf("failed to unmarshal %s response: %w", operation, err)
	}
	return nil
}

func (r *repository) ListVirtualAddress(ctx context.Context) (data response.F5ListVirtualAddress, err error) {
	res, err := httpclient.Get(ctx, f5URL("/mgmt/tm/ltm/virtual-address"), jsonHeaders())
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "list virtual address", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) GetVirtualAddress(ctx context.Context, fullpath string) (data response.F5VirtualAddress, err error) {
	res, err := httpclient.Get(ctx, f5URL("/mgmt/tm/ltm/virtual-address/%s", helper.FormatF5Path(fullpath)), jsonHeaders())
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "get virtual address", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) AttachBotDefenseToVSProfile(ctx context.Context, fullpath string, req request.F5VSProfile) (data response.F5VSProfile, err error) {
	res, err := httpclient.Post(ctx, f5URL("/mgmt/tm/ltm/virtual/%s/profiles", helper.FormatF5Path(fullpath)), jsonHeaders(), req)
	if err != nil {
		return data, err
	}
	if err := decodeF5Response(res, "attach bot defense to vs profile", &data); err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) DeleteVS(ctx context.Context, fullpath string) (err error) {
	res, err := httpclient.Delete(ctx, f5URL(pathLTMVirtual, helper.FormatF5Path(fullpath)), jsonHeaders())
	if err != nil {
		return err
	}
	if err := decodeF5Response(res, "delete virtual server", nil); err != nil {
		return err
	}
	return nil
}

func (r *repository) DeleteSecurityPolicy(ctx context.Context, policyID string) (err error) {
	res, err := httpclient.Delete(ctx, f5URL(pathASMPolicy, url.PathEscape(policyID)), jsonHeaders())
	if err != nil {
		return err
	}
	if err := decodeF5Response(res, "delete security policy", nil); err != nil {
		return err
	}
	return nil
}

func (r *repository) DeleteSslSecurityProfile(ctx context.Context, fullpath string) (err error) {
	res, err := httpclient.Delete(ctx, f5URL(pathClientSSLProfile, helper.FormatF5Path(fullpath)), jsonHeaders())
	if err != nil {
		return err
	}
	if err := decodeF5Response(res, "delete ssl security profile", nil); err != nil {
		return err
	}
	return nil
}

func (r *repository) DeletePool(ctx context.Context, fullpath string) (err error) {
	res, err := httpclient.Delete(ctx, f5URL("/mgmt/tm/ltm/pool/%s", helper.FormatF5Path(fullpath)), jsonHeaders())
	if err != nil {
		return err
	}
	if err := decodeF5Response(res, "delete pool", nil); err != nil {
		return err
	}
	return nil
}

func (r *repository) DeleteNode(ctx context.Context, fullpath string) (err error) {
	res, err := httpclient.Delete(ctx, f5URL("/mgmt/tm/ltm/node/%s", helper.FormatF5Path(fullpath)), jsonHeaders())
	if err != nil {
		return err
	}
	if err := decodeF5Response(res, "delete node", nil); err != nil {
		return err
	}
	return nil
}

func (r *repository) DeleteCertOrChain(ctx context.Context, fullpath string) (err error) {
	res, err := httpclient.Delete(ctx, f5URL("/mgmt/tm/sys/crypto/cert/%s", helper.FormatF5Path(fullpath)), jsonHeaders())
	if err != nil {
		return err
	}
	if err := decodeF5Response(res, "delete certificate or chain", nil); err != nil {
		return err
	}
	return nil
}

func (r *repository) DeleteKey(ctx context.Context, fullpath string) (err error) {
	res, err := httpclient.Delete(ctx, f5URL("/mgmt/tm/sys/crypto/key/%s", helper.FormatF5Path(fullpath)), jsonHeaders())
	if err != nil {
		return err
	}
	if err := decodeF5Response(res, "delete key", nil); err != nil {
		return err
	}
	return nil
}
