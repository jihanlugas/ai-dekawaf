package securityprofile

import (
	"ai-dekawaf/app/f5"
	"ai-dekawaf/config"
	"ai-dekawaf/constant"
	"ai-dekawaf/helper"
	"ai-dekawaf/model"
	"ai-dekawaf/request"
	"ai-dekawaf/response"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// copyCertificateFiles keeps uploaded files available after Gin cleans up the request.
func copyCertificateFiles(req request.UpdateSecurityProfileCertificate) (request.UpdateSecurityProfileCertificate, error) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	files := []struct {
		name   string
		header *multipart.FileHeader
	}{
		{"certificateFile", req.CertificateFile},
		{"keyFile", req.KeyFile},
		{"chainFile", req.ChainFile},
	}
	for _, file := range files {
		if file.header == nil {
			continue
		}
		src, err := file.header.Open()
		if err != nil {
			return request.UpdateSecurityProfileCertificate{}, fmt.Errorf(constant.ErrCertificateFileOpen, file.name, err)
		}
		dst, err := writer.CreateFormFile(file.name, file.header.Filename)
		if err == nil {
			_, err = io.Copy(dst, src)
		}
		closeErr := src.Close()
		if err != nil {
			return request.UpdateSecurityProfileCertificate{}, fmt.Errorf(constant.ErrCertificateFileCopy, file.name, err)
		}
		if closeErr != nil {
			return request.UpdateSecurityProfileCertificate{}, fmt.Errorf(constant.ErrCertificateFileClose, file.name, closeErr)
		}
	}
	if err := writer.Close(); err != nil {
		return request.UpdateSecurityProfileCertificate{}, err
	}
	form, err := multipart.NewReader(&body, writer.Boundary()).ReadForm(int64(body.Len()))
	if err != nil {
		return request.UpdateSecurityProfileCertificate{}, fmt.Errorf(constant.ErrCopyCertificateFiles, err)
	}
	result := request.UpdateSecurityProfileCertificate{
		CertificateFile: form.File["certificateFile"][0],
		KeyFile:         form.File["keyFile"][0],
	}
	if len(form.File["chainFile"]) > 0 {
		result.ChainFile = form.File["chainFile"][0]
	}
	return result, nil
}

func (u *usecase) deleteCertificateResources(c *gin.Context, profile model.SecurityProfile) error {
	var result error
	if profile.F5KeyPath != "" {
		result = errors.Join(result, deleteF5Resource("DeleteKey", profile.F5KeyPath, func() error {
			return u.f5Repo.DeleteKey(c, profile.F5KeyPath)
		}))
	}
	for _, path := range []string{profile.F5ChainPath, profile.F5CertificatePath} {
		if path != "" {
			result = errors.Join(result, deleteF5Resource("DeleteCertOrChain", path, func() error {
				return u.f5Repo.DeleteCertOrChain(c, path)
			}))
		}
	}
	return result
}

// uploadAndInstall uploads file to F5 as name and installs it with install,
// logging the requests as "Upload<label>" and "Install<label>".
func (u *usecase) uploadAndInstall(
	c *gin.Context,
	label, name string,
	file *multipart.FileHeader,
	install func(context.Context, request.F5Install) (response.F5Install, error),
) error {
	upload, err := helper.LogF5Request("Upload"+label, func() (response.F5Upload, error) {
		return u.f5Repo.Upload(c, name, file)
	})
	if err != nil {
		return err
	}
	_, err = helper.LogF5Request("Install"+label, func() (response.F5Install, error) {
		return install(c, request.F5Install{Command: "install", Name: name, FromLocalFile: upload.LocalFilePath})
	})
	return err
}

func (u *usecase) updateF5Certificate(c *gin.Context, profile model.SecurityProfile, req request.UpdateSecurityProfileCertificate) (model.SecurityProfile, error) {
	names := newCertificateNames(profile.Name)
	certName, keyName := names.cert, names.key
	chainName := ""
	installed := model.SecurityProfile{}
	fail := func(err error) (model.SecurityProfile, error) {
		return profile, errors.Join(err, u.deleteCertificateResources(c, installed))
	}
	err := u.uploadAndInstall(c, "Cert", certName, req.CertificateFile, u.f5Repo.InstallCertOrChain)
	if err != nil {
		return fail(err)
	}
	installed.F5CertificatePath = f5CommonPath(certName)
	if req.ChainFile != nil {
		chainName = names.chain
		err = u.uploadAndInstall(c, "Chain", chainName, req.ChainFile, u.f5Repo.InstallCertOrChain)
		if err != nil {
			return fail(err)
		}
		installed.F5ChainPath = f5CommonPath(chainName)
	}
	err = u.uploadAndInstall(c, "Key", keyName, req.KeyFile, u.f5Repo.InstallKey)
	if err != nil {
		return fail(err)
	}
	installed.F5KeyPath = f5CommonPath(keyName)

	update := request.F5UpdateSslSecurityProfile{CertKeyChain: []request.F5CertKeyChain{
		{Name: helper.Slugify(profile.Name), Cert: certName, Key: keyName, Chain: chainName},
	}}
	_, err = helper.LogF5Request("UpdateSslSecurityProfile", func() (response.F5CreateSslSecurityProfile, error) {
		return u.f5Repo.UpdateSslSecurityProfile(c, profile.F5ClientSSLFullPath, update)
	})
	if err != nil {
		// A failed request may still have been applied by F5; do not delete the new files.
		return profile, fmt.Errorf(constant.ErrF5ClientSSLUpdate,
			installed.F5CertificatePath, installed.F5KeyPath, installed.F5ChainPath, err)
	}
	profile.F5CertificatePath = installed.F5CertificatePath
	profile.F5KeyPath = installed.F5KeyPath
	profile.F5ChainPath = installed.F5ChainPath
	return profile, nil
}

// validateCertificateFiles checks the uploaded certificate, private key and
// optional chain before anything is sent to F5. A problem with the files
// themselves wraps constant.ErrInvalidCertificate so the handler can show the
// reason to the user; a file that cannot be opened or read is returned as is.
func validateCertificateFiles(certHeader, keyHeader, chainHeader *multipart.FileHeader) error {
	if certHeader == nil || keyHeader == nil {
		return fmt.Errorf(constant.ErrCertificateAndKeyRequired, constant.ErrInvalidCertificate)
	}

	certPEM, err := readCertificateFile(certHeader, "certificate", constant.CertificateFileExtensions)
	if err != nil {
		return err
	}
	keyPEM, err := readCertificateFile(keyHeader, "private key", constant.KeyFileExtensions)
	if err != nil {
		return err
	}
	var chainPEM []byte
	if chainHeader != nil {
		if chainPEM, err = readCertificateFile(chainHeader, "chain", constant.CertificateFileExtensions); err != nil {
			return err
		}
	}

	// tls.X509KeyPair ignores other blocks in the certificate file, so a private
	// key pasted into it would otherwise be uploaded to F5 as part of the certificate.
	if containsPrivateKey(certPEM) {
		return fmt.Errorf(constant.ErrCertificateFileHasKey, constant.ErrInvalidCertificate)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("%w: %v", constant.ErrInvalidCertificate, err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Errorf("%w: %v", constant.ErrInvalidCertificate, err)
	}
	now := time.Now()
	if !validAt(cert, now) {
		return fmt.Errorf(constant.ErrCertificateValidity, constant.ErrInvalidCertificate)
	}
	if chainHeader != nil {
		return validateChain(chainPEM, now)
	}
	return nil
}

// readCertificateFile reads one uploaded file after checking its extension and
// size. It reads at most one byte past the limit, so a header that understates
// the size cannot make it read an unbounded file.
func readCertificateFile(header *multipart.FileHeader, name string, extensions []string) ([]byte, error) {
	file, err := header.Open()
	if err != nil {
		return nil, fmt.Errorf(constant.ErrCertificateFileOpen, name, err)
	}
	defer file.Close()

	if !slices.Contains(extensions, strings.ToLower(filepath.Ext(header.Filename))) {
		return nil, fmt.Errorf(constant.ErrCertificateFileType, constant.ErrInvalidCertificate, name, strings.Join(extensions, ", "))
	}
	tooLarge := fmt.Errorf(constant.ErrCertificateFileTooLarge, constant.ErrInvalidCertificate, name, constant.MaxCertificateFileMB)
	if header.Size > constant.MaxCertificateFileSize {
		return nil, tooLarge
	}
	data, err := io.ReadAll(io.LimitReader(file, constant.MaxCertificateFileSize+1))
	if err != nil {
		return nil, fmt.Errorf(constant.ErrCertificateFileRead, name, err)
	}
	if len(data) > constant.MaxCertificateFileSize {
		return nil, tooLarge
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf(constant.ErrCertificateFileEmpty, constant.ErrInvalidCertificate, name)
	}
	return data, nil
}

func containsPrivateKey(data []byte) bool {
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if strings.HasSuffix(block.Type, "PRIVATE KEY") {
			return true
		}
	}
	return false
}

// validateChain requires the chain file to hold only PEM certificates, each
// parseable and currently valid; F5 would otherwise serve a broken chain.
func validateChain(chainPEM []byte, now time.Time) error {
	count := 0
	for block, rest := pem.Decode(chainPEM); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "CERTIFICATE" {
			return fmt.Errorf(constant.ErrChainNotCertificate, constant.ErrInvalidCertificate, block.Type)
		}
		count++
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf(constant.ErrChainParse, constant.ErrInvalidCertificate, count, err)
		}
		if !validAt(cert, now) {
			return fmt.Errorf(constant.ErrChainValidity, constant.ErrInvalidCertificate, count, cert.Subject.CommonName)
		}
	}
	if count == 0 {
		return fmt.Errorf(constant.ErrChainNoCertificate, constant.ErrInvalidCertificate)
	}
	return nil
}

func validAt(cert *x509.Certificate, now time.Time) bool {
	return !now.Before(cert.NotBefore) && !now.After(cert.NotAfter)
}

func (u *usecase) authorizeProject(c *gin.Context, projectID string, requireEditorAccess bool) error {
	if !u.permissionUsecase.CheckUserPermission(c, projectID, constant.PrivilegeDekaWaf, requireEditorAccess) {
		return fmt.Errorf(constant.ErrForbidden)
	}

	availability, err := u.projectRepo.ProjectAvailabilityStatus(projectID)
	if err != nil {
		return fmt.Errorf(constant.ErrCheckProjectAvailability)
	}
	if !availability {
		return fmt.Errorf(constant.ErrProjectNotAvailable)
	}

	return nil
}

// createF5SecurityProfile creates every F5 resource of a new security profile.
// Each step records the paths it creates on the returned profile as soon as they
// exist, so after a failure deleteF5SecurityProfile can still remove them.
func (u *usecase) createF5SecurityProfile(
	c *gin.Context, req request.CreateSecurityProfile, mSecurityProfile model.SecurityProfile,
) (model.SecurityProfile, error) {
	created := mSecurityProfile
	err := u.createF5Pool(c, req, &created)
	if err != nil {
		return created, err
	}
	names := newCertificateNames(req.Name)
	err = u.installF5Certificates(c, req, names, &created)
	if err != nil {
		return created, err
	}
	err = u.createF5ClientSSL(c, req, names, &created)
	if err != nil {
		return created, err
	}
	err = u.createF5VirtualServer(c, req, &created)
	if err != nil {
		return created, err
	}
	err = u.createF5Policy(c, req, &created)
	if err != nil {
		return created, err
	}
	if req.BotProtection {
		err = u.attachF5BotDefense(c, created.F5VirtualServerFullPath)
		if err != nil {
			return created, err
		}
	}
	created.WhitelistState = model.WhitelistStateNone
	logProfile := config.LearningLogProfile()
	if logProfile != "" {
		err = u.attachF5LearningLogProfile(c, created.F5VirtualServerFullPath, logProfile)
		if err != nil {
			return created, err
		}
		created.WhitelistState = model.WhitelistStateLearning
	}
	return created, nil
}

// attachF5LearningLogProfile starts the Whitelist IP learning period by adding
// the learning log profile to the virtual server, so F5 logs every request and
// the whitelist worker can record the client IPs (WI V2.0 D.2). PATCH replaces
// the whole list, so the profiles already attached (such as the bot defense log
// profile) are read first and sent again.
func (u *usecase) attachF5LearningLogProfile(c *gin.Context, virtualServerPath, logProfile string) error {
	vs, err := helper.LogF5Request("GetVS", func() (response.F5VS, error) {
		return u.f5Repo.GetVS(c, virtualServerPath)
	})
	if err != nil {
		return err
	}
	_, err = helper.LogF5Request("AttachLearningLogProfile", func() (response.F5VS, error) {
		return u.f5Repo.PatchVSSecurity(c, virtualServerPath, request.F5PatchVSSecurity{
			SecurityLogProfiles: helper.WithF5LogProfile(vs.SecurityLogProfiles, logProfile),
		})
	})
	return err
}

// certificateNames are the F5 object names of one profile's certificate files.
type certificateNames struct {
	cert, chain, key string
}

// newCertificateNames gives the certificate, chain and key one shared random
// suffix so they are recognisable as a set on F5.
func newCertificateNames(profileName string) certificateNames {
	base := fmt.Sprintf("%s-%s", helper.Slugify(profileName), helper.GenerateRandomStringUUID8())
	return certificateNames{cert: base + ".crt", chain: base + "-chain.crt", key: base + ".key"}
}

// f5NodeName is the F5 node name of the profile with the given name.
func f5NodeName(profileName string) string {
	return fmt.Sprintf("%s-node", helper.Slugify(profileName))
}

// f5PoolName is the F5 pool name of the profile with the given name.
func f5PoolName(profileName string) string {
	return fmt.Sprintf("%s-pool", helper.Slugify(profileName))
}

// nodeAddress strips the route domain suffix ("%1") F5 may add to an address.
func nodeAddress(address string) string {
	before, _, _ := strings.Cut(address, "%")
	return before
}

// findF5Node returns the F5 node that has the given address, if there is one.
func (u *usecase) findF5Node(c *gin.Context, address string) (node response.F5CreateNode, found bool, err error) {
	nodes, err := helper.LogF5Request("ListNode", func() (response.F5ListNode, error) {
		return u.f5Repo.ListNode(c)
	})
	if err != nil {
		return node, false, err
	}
	for _, item := range nodes.Items {
		if nodeAddress(item.Address) == address {
			return item, true, nil
		}
	}
	return node, false, nil
}

// ensureF5Node returns the node for the origin address, creating it when F5 has
// none. F5 allows only one node per address, and several profiles may use the
// same origin (for example domains on one shared hosting server), so an
// existing node is reused instead of failing with "address already exists".
func (u *usecase) ensureF5Node(c *gin.Context, req request.CreateSecurityProfile) (response.F5CreateNode, error) {
	node, found, err := u.findF5Node(c, req.Node)
	if err != nil {
		return node, err
	}
	if found {
		return node, nil
	}
	created, err := helper.LogF5Request("CreateNode", func() (response.F5CreateNode, error) {
		return u.f5Repo.CreateNode(c, request.F5CreateNode{
			Name:    f5NodeName(req.Name),
			Address: req.Node,
		})
	})
	if err == nil {
		return created, nil
	}
	// Another profile may have created a node for this address in the meantime.
	node, found, findErr := u.findF5Node(c, req.Node)
	if findErr == nil && found {
		return node, nil
	}
	return created, err
}

// createF5Pool gets the node of the origin server and creates a pool with that
// node as its member, on the origin port req.Port.
func (u *usecase) createF5Pool(c *gin.Context, req request.CreateSecurityProfile, p *model.SecurityProfile) error {
	node, err := u.ensureF5Node(c, req)
	if err != nil {
		return err
	}
	p.F5NodeFullPath = node.FullPath
	p.NodeName = node.Name

	pool, err := helper.LogF5Request("CreatePool", func() (response.F5CreatePool, error) {
		return u.f5Repo.CreatePool(c, request.F5CreatePool{
			Name: f5PoolName(req.Name),
			Members: []struct {
				Name string `json:"name"`
			}{
				{
					Name: fmt.Sprintf("%s:%s", node.FullPath, req.Port),
				},
			},
		})
	})
	if err != nil {
		return err
	}
	p.F5PoolFullPath = pool.FullPath
	return nil
}

// installF5Certificates uploads and installs the certificate, the optional chain and the key.
func (u *usecase) installF5Certificates(
	c *gin.Context, req request.CreateSecurityProfile, names certificateNames, p *model.SecurityProfile,
) error {
	err := u.uploadAndInstall(c, "Cert", names.cert, req.CertificateFile, u.f5Repo.InstallCertOrChain)
	if err != nil {
		return err
	}
	p.F5CertificatePath = f5CommonPath(names.cert)

	if req.ChainFile != nil {
		err = u.uploadAndInstall(c, "Chain", names.chain, req.ChainFile, u.f5Repo.InstallCertOrChain)
		if err != nil {
			return err
		}
		p.F5ChainPath = f5CommonPath(names.chain)
	}

	err = u.uploadAndInstall(c, "Key", names.key, req.KeyFile, u.f5Repo.InstallKey)
	if err != nil {
		return err
	}
	p.F5KeyPath = f5CommonPath(names.key)
	return nil
}

// createF5ClientSSL creates the client SSL profile for the installed certificate
// and makes it the default SNI profile for the domain.
func (u *usecase) createF5ClientSSL(
	c *gin.Context, req request.CreateSecurityProfile, names certificateNames, p *model.SecurityProfile,
) error {
	entry := request.F5CertKeyChain{Name: helper.Slugify(req.Name), Cert: names.cert, Key: names.key}
	if req.ChainFile != nil {
		entry.Chain = names.chain
	}
	ssl, err := helper.LogF5Request("CreateSslSecurityProfile", func() (response.F5CreateSslSecurityProfile, error) {
		return u.f5Repo.CreateSslSecurityProfile(c, request.F5CreateSslSecurityProfile{
			Name:         fmt.Sprintf("%s-client-ssl", helper.Slugify(req.Name)),
			DefaultsFrom: "clientssl",
			CertKeyChain: []request.F5CertKeyChain{entry},
		})
	})
	if err != nil {
		return err
	}
	p.F5ClientSSLFullPath = ssl.FullPath

	_, err = helper.LogF5Request("ActiveSNI", func() (response.F5ActiveSNI, error) {
		return u.f5Repo.ActiveSNI(c, ssl.FullPath, request.F5ActiveSNI{
			ServerName: req.Domain,
			SniDefault: "true",
		})
	})
	return err
}

// Virtual server settings shared by every security profile.
const (
	// f5VirtualServerPort is the port visitors connect to. The virtual server
	// always terminates HTTPS with the client SSL profile, so it listens on 443
	// whatever port the origin server uses.
	f5VirtualServerPort = "443"
	// f5OriginHTTPSPort is the origin port that needs TLS from F5 to the origin.
	f5OriginHTTPSPort = "443"
	// f5ServerSSLProfile re-encrypts traffic to an HTTPS origin (WI V2.0 A.6).
	// It does not verify the origin certificate, so origins with self-signed
	// certificates keep working.
	f5ServerSSLProfile = "/Common/serverssl-insecure-compatible"
	// f5SNATAutomap makes F5 use its own address towards the origin, so the
	// origin replies through F5 even when it is hosted outside the F5 network.
	f5SNATAutomap = "automap"
)

// f5VirtualServerProfiles lists the profiles of a profile's virtual server:
// TCP, HTTP (needed by the ASM security policy to inspect requests), the
// client SSL profile and, for an HTTPS origin, the server SSL profile.
func f5VirtualServerProfiles(clientSSLFullPath, originPort string) []request.F5VSProfile {
	profiles := []request.F5VSProfile{
		{Name: "tcp", Context: "all"},
		{Name: "http", Context: "all"},
		{Name: clientSSLFullPath, Context: "clientside"},
	}
	if originPort == f5OriginHTTPSPort {
		profiles = append(profiles, request.F5VSProfile{Name: f5ServerSSLProfile, Context: "serverside"})
	}
	return profiles
}

// createF5VirtualServer creates the HTTPS virtual server in front of the pool.
// req.Port is the origin port: it is used by the pool member, not by the
// virtual server, which always listens on f5VirtualServerPort.
func (u *usecase) createF5VirtualServer(
	c *gin.Context, req request.CreateSecurityProfile, p *model.SecurityProfile,
) error {
	vs, err := helper.LogF5Request("CreateVS", func() (response.F5VS, error) {
		return u.f5Repo.CreateVS(c, request.F5CreateVS{
			Name:                     fmt.Sprintf("%s-vs", helper.Slugify(req.Name)),
			Partition:                "Common",
			Destination:              fmt.Sprintf("%s:%s", req.Destination, f5VirtualServerPort),
			Mask:                     "255.255.255.255",
			IPProtocol:               "tcp",
			Pool:                     p.F5PoolFullPath,
			SourceAddressTranslation: request.F5SourceAddressTranslation{Type: f5SNATAutomap},
			Profiles:                 f5VirtualServerProfiles(p.F5ClientSSLFullPath, req.Port),
		})
	})
	if err != nil {
		return err
	}
	p.F5VirtualServerFullPath = vs.FullPath
	return nil
}

// createF5Policy creates the security policy, assigns it to the virtual server,
// adds the server technologies, turns on automatic learning and applies the
// policy, because ASM only enforces policy changes after an apply.
func (u *usecase) createF5Policy(c *gin.Context, req request.CreateSecurityProfile, p *model.SecurityProfile) error {
	if req.EnforcementMode != "blocking" && req.EnforcementMode != "transparent" {
		return fmt.Errorf("unsupported enforcement mode: %s", req.EnforcementMode)
	}
	reqF5 := request.F5CreateSecurityPolicy{
		Name:                 fmt.Sprintf("%s-policy", helper.Slugify(req.Name)),
		EnforcementMode:      req.EnforcementMode,
		ApplicationLanguage:  "auto-detect",
		CaseInsensitive:      false,
		ProtocolIndependent:  false,
		Active:               true,
		PolicyBuilderEnabled: true,
	}
	policy, err := helper.LogF5Request("CreateSecurityPolicy", func() (response.F5CreateSecurityPolicy, error) {
		return u.f5Repo.CreateSecurityPolicy(c, reqF5)
	})
	if err != nil {
		return err
	}
	p.F5PolicyFullPath = policy.FullPath
	p.F5PolicyID = policy.ID

	_, err = helper.LogF5Request("AssignSecurityPolicyToVS", func() (response.F5GetSecurityPolicy, error) {
		return u.f5Repo.AssignSecurityPolicyToVS(c, policy.ID, request.F5AssignSecurityPolicyToVS{
			VirtualServers: []string{
				p.F5VirtualServerFullPath,
			},
		})
	})
	if err != nil {
		return err
	}

	for _, serverTecnology := range req.ServerTecnologies {
		label := fmt.Sprintf("AssignServerTecnologyToSecurityPolicy-%s", serverTecnology)
		_, err = helper.LogF5Request(label, func() (response.F5AssignServerTecnologyToSecurityPolicy, error) {
			reqTechnology := request.F5AssignServerTecnologyToSecurityPolicy{
				ServerTechnologyReference: request.F5Link{
					Link: serverTecnology,
				},
			}
			return u.f5Repo.AssignServerTecnologyToSecurityPolicy(c, policy.ID, reqTechnology)
		})
		if err != nil {
			return err
		}
	}

	_, err = helper.LogF5Request("SetLearningModePolicy", func() (response.F5SetLearningModePolicy, error) {
		return u.f5Repo.SetLearningModePolicy(c, policy.ID, request.F5SetLearningModePolicy{
			LearningMode: "automatic",
		})
	})
	if err != nil {
		return err
	}

	return u.applyF5Policy(c, policy.ID, policy.SelfLink)
}

// attachF5BotDefense attaches the bot defense log profile and the bot defense
// profile to the virtual server.
func (u *usecase) attachF5BotDefense(c *gin.Context, virtualServerPath string) error {
	reqAttachBotDefense := request.F5AttachBotDefenseandLogProfileToVS{
		SecurityLogProfiles: []string{
			"/Common/local-bot-defense",
		},
	}
	attachLogProfile := func() (response.F5AttachBotDefenseandLogProfileToVS, error) {
		return u.f5Repo.AttachBotDefenseandLogProfileToVS(c, virtualServerPath, reqAttachBotDefense)
	}
	_, err := helper.LogF5Request("AttachBotDefenseandLogProfileToVS", attachLogProfile)
	if err != nil {
		return err
	}

	_, err = helper.LogF5Request("AttachBotDefenseProfileToVS", func() (response.F5VSProfile, error) {
		return u.f5Repo.AttachBotDefenseToVSProfile(c, virtualServerPath, request.F5VSProfile{
			Name:    "/Common/bot-defense",
			Context: "all",
		})
	})
	return err
}

func f5CommonPath(name string) string {
	return fmt.Sprintf("/Common/%s", name)
}

// deleteF5Resource skips empty paths and treats an already-missing resource as deleted.
func deleteF5Resource(name, path string, del func() error) error {
	if path == "" {
		return nil
	}
	_, err := helper.LogF5Request(name, func() (interface{}, error) {
		return nil, del()
	})
	if err != nil && !errors.Is(err, f5.ErrNotFound) {
		return err
	}
	return nil
}

// deleteF5NodeIfUnused deletes the profile's node unless another profile still
// uses it: profiles with the same origin address share one node (see ensureF5Node).
func (u *usecase) deleteF5NodeIfUnused(c *gin.Context, m *model.SecurityProfile) error {
	others, err := u.repo.CountOtherByNodeFullPath(m.F5NodeFullPath, m.ID)
	if err != nil {
		return err
	}
	if others > 0 {
		log.Printf("[F5] keep node %s: used by %d other security profile(s)", m.F5NodeFullPath, others)
		return nil
	}
	return u.f5Repo.DeleteNode(c, m.F5NodeFullPath)
}

// deleteF5SecurityProfile removes F5 resources in the reverse order of creation.
// The Virtual Server goes first because it holds the policy assignment.
// After each resource is deleted, its F5 path is cleared in the database so a
// failed delete can be retried from where it stopped.
// whitelistPathColumns are the columns of the F5 paths deleteF5SecurityProfile
// clears that Save does not write.
var whitelistPathColumns = map[string]string{
	"DeleteFirewallPolicy": "f5_firewall_policy_full_path",
	"DeleteAddressList":    "f5_address_list_full_path",
}

func (u *usecase) deleteF5SecurityProfile(c *gin.Context, m *model.SecurityProfile) (err error) {
	steps := []struct {
		name  string
		field *string
		del   func() error
	}{
		{"DeleteVS", &m.F5VirtualServerFullPath, func() error { return u.f5Repo.DeleteVS(c, m.F5VirtualServerFullPath) }},
		// The firewall policy refers to the address list, so it goes first. Both
		// are free to delete once the virtual server that enforced them is gone.
		{"DeleteFirewallPolicy", &m.F5FirewallPolicyFullPath, func() error { return u.f5Repo.DeleteFirewallPolicy(c, m.F5FirewallPolicyFullPath) }},
		{"DeleteAddressList", &m.F5AddressListFullPath, func() error { return u.f5Repo.DeleteAddressList(c, m.F5AddressListFullPath) }},
		{"DeleteSecurityPolicy", &m.F5PolicyID, func() error { return u.f5Repo.DeleteSecurityPolicy(c, m.F5PolicyID) }},
		{"DeleteSslSecurityProfile", &m.F5ClientSSLFullPath, func() error { return u.f5Repo.DeleteSslSecurityProfile(c, m.F5ClientSSLFullPath) }},
		{"DeleteKey", &m.F5KeyPath, func() error { return u.f5Repo.DeleteKey(c, m.F5KeyPath) }},
		{"DeleteChain", &m.F5ChainPath, func() error { return u.f5Repo.DeleteCertOrChain(c, m.F5ChainPath) }},
		{"DeleteCert", &m.F5CertificatePath, func() error { return u.f5Repo.DeleteCertOrChain(c, m.F5CertificatePath) }},
		{"DeletePool", &m.F5PoolFullPath, func() error { return u.f5Repo.DeletePool(c, m.F5PoolFullPath) }},
		{"DeleteNode", &m.F5NodeFullPath, func() error { return u.deleteF5NodeIfUnused(c, m) }},
	}
	for _, step := range steps {
		if *step.field == "" {
			continue
		}
		err = deleteF5Resource(step.name, *step.field, step.del)
		if err != nil {
			return err
		}
		*step.field = ""
		if step.name == "DeleteSecurityPolicy" {
			m.F5PolicyFullPath = ""
		}
		column, ok := whitelistPathColumns[step.name]
		if ok {
			// Save leaves the whitelist columns out.
			err = u.repo.UpdateWhitelistFields(m.ID, map[string]interface{}{column: ""})
			if err != nil {
				return err
			}
			continue
		}
		err = u.repo.Save(*m)
		if err != nil {
			return err
		}
	}
	return nil
}
