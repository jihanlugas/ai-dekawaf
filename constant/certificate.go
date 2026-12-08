package constant

// Upload rules for the certificate, key and chain files of a security profile.
// ai-frontend (src/modules/deka-waf/helper.js) applies the same rules; change
// both together.
const (
	MaxCertificateFileMB   = 5
	MaxCertificateFileSize = MaxCertificateFileMB << 20
	// MaxCertificateRequestSize caps the whole multipart request: three files at
	// the maximum size plus room for the form fields and multipart headers.
	MaxCertificateRequestSize = 3*MaxCertificateFileSize + 1<<20
)

var (
	CertificateFileExtensions = []string{".pem", ".crt", ".cer"}
	KeyFileExtensions         = []string{".pem", ".key"}
)
