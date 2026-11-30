package securityprofile

import (
	"ai-dekawaf/app/f5"
	"ai-dekawaf/constant"
	"ai-dekawaf/helper"
	"ai-dekawaf/model"
	"ai-dekawaf/request"
	"ai-dekawaf/response"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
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

func (u *usecase) updateF5Certificate(c *gin.Context, profile model.SecurityProfile, req request.UpdateSecurityProfileCertificate) (model.SecurityProfile, error) {
	name := fmt.Sprintf("%s-%s", helper.Slugify(profile.Name), helper.GenerateRandomStringUUID8())
	certName, keyName := name+".crt", name+".key"
	chainName := ""
	installed := model.SecurityProfile{}
	fail := func(err error) (model.SecurityProfile, error) {
		return profile, errors.Join(err, u.deleteCertificateResources(c, installed))
	}
	installCert := func(label, name string, file *multipart.FileHeader) error {
		upload, err := helper.LogF5Request("Upload"+label, func() (response.F5Upload, error) {
			return u.f5Repo.Upload(c, name, file)
		})
		if err != nil {
			return err
		}
		_, err = helper.LogF5Request("Install"+label, func() (response.F5Install, error) {
			return u.f5Repo.InstallCertOrChain(c, request.F5Install{Command: "install", Name: name, FromLocalFile: upload.LocalFilePath})
		})
		return err
	}
	if err := installCert("Cert", certName, req.CertificateFile); err != nil {
		return fail(err)
	}
	installed.F5CertificatePath = f5CommonPath(certName)
	if req.ChainFile != nil {
		chainName = name + "-chain.crt"
		if err := installCert("Chain", chainName, req.ChainFile); err != nil {
			return fail(err)
		}
		installed.F5ChainPath = f5CommonPath(chainName)
	}
	upload, err := helper.LogF5Request("UploadKey", func() (response.F5Upload, error) {
		return u.f5Repo.Upload(c, keyName, req.KeyFile)
	})
	if err != nil {
		return fail(err)
	}
	_, err = helper.LogF5Request("InstallKey", func() (response.F5Install, error) {
		return u.f5Repo.InstallKey(c, request.F5Install{Command: "install", Name: keyName, FromLocalFile: upload.LocalFilePath})
	})
	if err != nil {
		return fail(err)
	}
	installed.F5KeyPath = f5CommonPath(keyName)

	update := request.F5UpdateSslSecurityProfile{}
	update.CertKeyChain = append(update.CertKeyChain, struct {
		Name  string `json:"name"`
		Cert  string `json:"cert"`
		Key   string `json:"key"`
		Chain string `json:"chain"`
	}{Name: helper.Slugify(profile.Name), Cert: certName, Key: keyName, Chain: chainName})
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

func validateCertificateAndKey(certHeader, keyHeader *multipart.FileHeader) error {
	if certHeader == nil || keyHeader == nil {
		return fmt.Errorf(constant.ErrCertificateAndKeyRequired, constant.ErrInvalidCertificate)
	}

	readFile := func(header *multipart.FileHeader, name string) ([]byte, error) {
		file, err := header.Open()
		if err != nil {
			return nil, fmt.Errorf(constant.ErrCertificateFileOpen, name, err)
		}
		defer file.Close()
		data, err := io.ReadAll(file)
		if err != nil {
			return nil, fmt.Errorf(constant.ErrCertificateFileRead, name, err)
		}
		return data, nil
	}

	certPEM, err := readFile(certHeader, "certificate")
	if err != nil {
		return err
	}
	keyPEM, err := readFile(keyHeader, "private key")
	if err != nil {
		return err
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
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return fmt.Errorf(constant.ErrCertificateValidity, constant.ErrInvalidCertificate)
	}
	return nil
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

func (u *usecase) createF5SecurityProfile(c *gin.Context, req request.CreateSecurityProfile, mSecurityProfile model.SecurityProfile) (mNewSecurityProfile model.SecurityProfile, err error) {
	mNewSecurityProfile = mSecurityProfile
	resNode, err := helper.LogF5Request("CreateNode", func() (response.F5CreateNode, error) {
		return u.f5Repo.CreateNode(c, request.F5CreateNode{
			Name:    req.Node,
			Address: helper.GetIP(c),
		})
	})
	if err != nil {
		return mNewSecurityProfile, err
	}
	mNewSecurityProfile.F5NodeFullPath = resNode.FullPath

	resPool, err := helper.LogF5Request("CreatePool", func() (response.F5CreatePool, error) {
		return u.f5Repo.CreatePool(c, request.F5CreatePool{
			Name: req.Pool,
			Members: []struct {
				Name string `json:"name"`
			}{
				{
					Name: fmt.Sprintf("%s:%s", resNode.FullPath, req.Port),
				},
			},
		})
	})
	if err != nil {
		return mNewSecurityProfile, err
	}
	mNewSecurityProfile.F5PoolFullPath = resPool.FullPath

	crtName := fmt.Sprintf("%s-%s.crt", helper.Slugify(req.Name), helper.GenerateRandomStringUUID8())
	resUploadCert, err := helper.LogF5Request("UploadCert", func() (response.F5Upload, error) {
		return u.f5Repo.Upload(c, crtName, req.CertificateFile)
	})
	if err != nil {
		return mNewSecurityProfile, err
	}

	_, err = helper.LogF5Request("InstallCert", func() (response.F5Install, error) {
		return u.f5Repo.InstallCertOrChain(c, request.F5Install{
			Command:       "install",
			Name:          crtName,
			FromLocalFile: resUploadCert.LocalFilePath,
		})
	})
	if err != nil {
		return mNewSecurityProfile, err
	}
	mNewSecurityProfile.F5CertificatePath = f5CommonPath(crtName)

	chainName := fmt.Sprintf("%s-%s-chain.crt", helper.Slugify(req.Name), helper.GenerateRandomStringUUID8())
	if req.ChainFile != nil {
		resUploadChain, err := helper.LogF5Request("UploadChain", func() (response.F5Upload, error) {
			return u.f5Repo.Upload(c, chainName, req.ChainFile)
		})
		if err != nil {
			return mNewSecurityProfile, err
		}
		_, err = helper.LogF5Request("InstallChain", func() (response.F5Install, error) {
			return u.f5Repo.InstallCertOrChain(c, request.F5Install{
				Command:       "install",
				Name:          chainName,
				FromLocalFile: resUploadChain.LocalFilePath,
			})
		})
		if err != nil {
			return mNewSecurityProfile, err
		}
		mNewSecurityProfile.F5ChainPath = f5CommonPath(chainName)
	}

	keyName := fmt.Sprintf("%s-%s.key", helper.Slugify(req.Name), helper.GenerateRandomStringUUID8())
	resUploadKey, err := helper.LogF5Request("UploadKey", func() (response.F5Upload, error) {
		return u.f5Repo.Upload(c, keyName, req.KeyFile)
	})
	if err != nil {
		return mNewSecurityProfile, err
	}
	_, err = helper.LogF5Request("InstallKey", func() (response.F5Install, error) {
		return u.f5Repo.InstallKey(c, request.F5Install{
			Command:       "install",
			Name:          keyName,
			FromLocalFile: resUploadKey.LocalFilePath,
		})
	})
	if err != nil {
		return mNewSecurityProfile, err
	}
	mNewSecurityProfile.F5KeyPath = f5CommonPath(keyName)

	var CertKeyChain []struct {
		Name  string `json:"name"`
		Cert  string `json:"cert"`
		Key   string `json:"key"`
		Chain string `json:"chain"`
	}
	CertKeyChain = append(CertKeyChain, struct {
		Name  string `json:"name"`
		Cert  string `json:"cert"`
		Key   string `json:"key"`
		Chain string `json:"chain"`
	}{
		Name:  helper.Slugify(req.Name),
		Cert:  crtName,
		Key:   keyName,
		Chain: chainName,
	})
	if req.ChainFile == nil {
		CertKeyChain[0].Chain = ""
	}
	resCreateSslSecurityProfile, err := helper.LogF5Request("CreateSslSecurityProfile", func() (response.F5CreateSslSecurityProfile, error) {
		return u.f5Repo.CreateSslSecurityProfile(c, request.F5CreateSslSecurityProfile{
			Name:         fmt.Sprintf("%s-client-ssl", helper.Slugify(req.Name)),
			DefaultsFrom: "clientssl",
			CertKeyChain: CertKeyChain,
		})
	})
	if err != nil {
		return mNewSecurityProfile, err
	}
	mNewSecurityProfile.F5ClientSSLFullPath = resCreateSslSecurityProfile.FullPath

	_, err = helper.LogF5Request("ActiveSNI", func() (response.F5ActiveSNI, error) {
		return u.f5Repo.ActiveSNI(c, resCreateSslSecurityProfile.FullPath, request.F5ActiveSNI{
			ServerName: req.Domain,
			SniDefault: "true",
		})
	})
	if err != nil {
		return mNewSecurityProfile, err
	}

	resCreateVS, err := helper.LogF5Request("CreateVS", func() (response.F5VS, error) {
		return u.f5Repo.CreateVS(c, request.F5CreateVS{
			Name:        fmt.Sprintf("%s-vs", helper.Slugify(req.Name)),
			Partition:   "Common",
			Destination: fmt.Sprintf("%s:%s", req.Destination, req.Port),
			Mask:        "255.255.255.255",
			IPProtocol:  "tcp",
			Pool:        resPool.FullPath,
			Profiles: []request.F5VSProfile{
				{
					Name:    "tcp",
					Context: "all",
				},
				{
					Name:    resCreateSslSecurityProfile.FullPath,
					Context: "clientside",
				},
			},
		})
	})
	if err != nil {
		return mNewSecurityProfile, err
	}
	mNewSecurityProfile.F5VirtualServerFullPath = resCreateVS.FullPath

	reqF5 := request.F5CreateSecurityPolicy{}
	switch req.EnforcementMode {
	case "blocking":
		reqF5 = request.F5CreateSecurityPolicy{
			Name:                 fmt.Sprintf("%s-policy", helper.Slugify(req.Name)),
			EnforcementMode:      "blocking",
			ApplicationLanguage:  "auto-detect",
			CaseInsensitive:      false,
			ProtocolIndependent:  false,
			Active:               true,
			PolicyBuilderEnabled: true,
		}
	case "transparent":
		reqF5 = request.F5CreateSecurityPolicy{
			Name:                 fmt.Sprintf("%s-policy", helper.Slugify(req.Name)),
			EnforcementMode:      "transparent",
			ApplicationLanguage:  "auto-detect",
			CaseInsensitive:      false,
			ProtocolIndependent:  false,
			Active:               true,
			PolicyBuilderEnabled: true,
		}
	default:
		return mNewSecurityProfile, fmt.Errorf("unsupported enforcement mode: %s", req.EnforcementMode)
	}

	resCreateSecurityPolicy, err := helper.LogF5Request("CreateSecurityPolicy", func() (response.F5CreateSecurityPolicy, error) {
		return u.f5Repo.CreateSecurityPolicy(c, reqF5)
	})
	if err != nil {
		return mNewSecurityProfile, err
	}
	mNewSecurityProfile.F5PolicyFullPath = resCreateSecurityPolicy.FullPath
	mNewSecurityProfile.F5PolicyID = resCreateSecurityPolicy.ID

	_, err = helper.LogF5Request("AssignSecurityPolicyToVS", func() (response.F5AssignSecurityPolicyToVS, error) {
		return u.f5Repo.AssignSecurityPolicyToVS(c, resCreateSecurityPolicy.ID, request.F5AssignSecurityPolicyToVS{
			VirtualServers: []string{
				resCreateVS.FullPath,
			},
		})
	})
	if err != nil {
		return mNewSecurityProfile, err
	}

	for _, serverTecnology := range req.ServerTecnologies {
		_, err = helper.LogF5Request(fmt.Sprintf("AssignServerTecnologyToSecurityPolicy-%s", serverTecnology), func() (response.F5AssignServerTecnologyToSecurityPolicy, error) {
			return u.f5Repo.AssignServerTecnologyToSecurityPolicy(c, resCreateSecurityPolicy.ID, request.F5AssignServerTecnologyToSecurityPolicy{
				ServerTechnologyReference: request.F5Link{
					Link: serverTecnology,
				},
			})
		})
		if err != nil {
			return mNewSecurityProfile, err
		}
	}

	_, err = helper.LogF5Request("SetLearningModePolicy", func() (response.F5SetLearningModePolicy, error) {
		return u.f5Repo.SetLearningModePolicy(c, resCreateSecurityPolicy.ID, request.F5SetLearningModePolicy{
			LearningMode: "automatic",
		})
	})
	if err != nil {
		return mNewSecurityProfile, err
	}

	if req.BotProtection {
		reqAttachBotDefense := request.F5AttachBotDefenseandLogProfileToVS{
			SecurityLogProfiles: []string{
				"/Common/local-bot-defense",
			},
		}

		_, err = helper.LogF5Request("AttachBotDefenseandLogProfileToVS", func() (response.F5AttachBotDefenseandLogProfileToVS, error) {
			return u.f5Repo.AttachBotDefenseandLogProfileToVS(c, resCreateVS.FullPath, reqAttachBotDefense)
		})
		if err != nil {
			return mNewSecurityProfile, err
		}

		_, err = helper.LogF5Request("AttachBotDefenseProfileToVS", func() (response.F5VSProfile, error) {
			return u.f5Repo.AttachBotDefenseToVSProfile(c, resCreateVS.FullPath, request.F5VSProfile{
				Name:    "/Common/bot-defense",
				Context: "all",
			})
		})
		if err != nil {
			return mNewSecurityProfile, err
		}
	}

	return mNewSecurityProfile, nil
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

// deleteF5SecurityProfile removes F5 resources in the reverse order of creation.
// The Virtual Server goes first because it holds the policy assignment.
// After each resource is deleted, its F5 path is cleared in the database so a
// failed delete can be retried from where it stopped.
func (u *usecase) deleteF5SecurityProfile(c *gin.Context, m *model.SecurityProfile) (err error) {
	steps := []struct {
		name  string
		field *string
		del   func() error
	}{
		{"DeleteVS", &m.F5VirtualServerFullPath, func() error { return u.f5Repo.DeleteVS(c, m.F5VirtualServerFullPath) }},
		{"DeleteSecurityPolicy", &m.F5PolicyID, func() error { return u.f5Repo.DeleteSecurityPolicy(c, m.F5PolicyID) }},
		{"DeleteSslSecurityProfile", &m.F5ClientSSLFullPath, func() error { return u.f5Repo.DeleteSslSecurityProfile(c, m.F5ClientSSLFullPath) }},
		{"DeleteKey", &m.F5KeyPath, func() error { return u.f5Repo.DeleteKey(c, m.F5KeyPath) }},
		{"DeleteChain", &m.F5ChainPath, func() error { return u.f5Repo.DeleteCertOrChain(c, m.F5ChainPath) }},
		{"DeleteCert", &m.F5CertificatePath, func() error { return u.f5Repo.DeleteCertOrChain(c, m.F5CertificatePath) }},
		{"DeletePool", &m.F5PoolFullPath, func() error { return u.f5Repo.DeletePool(c, m.F5PoolFullPath) }},
		{"DeleteNode", &m.F5NodeFullPath, func() error { return u.f5Repo.DeleteNode(c, m.F5NodeFullPath) }},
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
		err = u.repo.Save(*m)
		if err != nil {
			return err
		}
	}
	return nil
}
