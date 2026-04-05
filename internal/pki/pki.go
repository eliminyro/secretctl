package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

const (
	caValidityYears     = 10
	certValidityYears   = 1
	keyFilePermissions  = 0600
	certFilePermissions = 0644
)

// Files holds the paths to all generated PKI files.
type Files struct {
	CACert     string
	CAKey      string
	ServerCert string
	ServerKey  string
	ClientCert string
	ClientKey  string
}

// EnsurePKI checks if certs exist in dir; if not, generates a full PKI.
// Returns the paths to all generated files.
// EnsurePKI checks if certs exist in dir; if not, generates a full PKI.
// sans specifies the DNS names for the server certificate.
func EnsurePKI(dir string, sans []string, clientCN string) (*Files, error) {
	files := &Files{
		CACert:     filepath.Join(dir, "ca.crt"),
		CAKey:      filepath.Join(dir, "ca.key"),
		ServerCert: filepath.Join(dir, "server.crt"),
		ServerKey:  filepath.Join(dir, "server.key"),
		ClientCert: filepath.Join(dir, "client.crt"),
		ClientKey:  filepath.Join(dir, "client.key"),
	}

	// If CA cert exists, assume PKI is already set up.
	if _, err := os.Stat(files.CACert); err == nil {
		return files, nil
	}

	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmt.Errorf("creating certs dir: %w", err)
	}

	caKey, caCert, caCertPEM, err := generateCA()
	if err != nil {
		return nil, fmt.Errorf("generating CA: %w", err)
	}

	if err := writeKeyPair(files.CACert, caCertPEM, files.CAKey, caKey, keyFilePermissions); err != nil {
		return nil, fmt.Errorf("writing CA: %w", err)
	}

	serverKey, serverCertPEM, err := generateSignedCert(caCert, caKey, "secretctl-postgres", true, sans)
	if err != nil {
		return nil, fmt.Errorf("generating server cert: %w", err)
	}
	if err := writeKeyPair(files.ServerCert, serverCertPEM, files.ServerKey, serverKey, 0640); err != nil {
		return nil, fmt.Errorf("writing server cert: %w", err)
	}

	clientKey, clientCertPEM, err := generateSignedCert(caCert, caKey, clientCN, false, nil)
	if err != nil {
		return nil, fmt.Errorf("generating client cert: %w", err)
	}
	if err := writeKeyPair(files.ClientCert, clientCertPEM, files.ClientKey, clientKey, keyFilePermissions); err != nil {
		return nil, fmt.Errorf("writing client cert: %w", err)
	}

	return files, nil
}

// RotateCerts regenerates server and client certs using the existing CA.
// The CA cert/key must already exist in dir.
func RotateCerts(dir string, sans []string, clientCN string) (*Files, error) {
	files := &Files{
		CACert:     filepath.Join(dir, "ca.crt"),
		CAKey:      filepath.Join(dir, "ca.key"),
		ServerCert: filepath.Join(dir, "server.crt"),
		ServerKey:  filepath.Join(dir, "server.key"),
		ClientCert: filepath.Join(dir, "client.crt"),
		ClientKey:  filepath.Join(dir, "client.key"),
	}

	caKey, caCert, err := loadCA(files.CAKey, files.CACert)
	if err != nil {
		return nil, fmt.Errorf("loading CA: %w", err)
	}

	serverKey, serverCertPEM, err := generateSignedCert(caCert, caKey, "secretctl-postgres", true, sans)
	if err != nil {
		return nil, fmt.Errorf("generating server cert: %w", err)
	}
	if err := writeKeyPair(files.ServerCert, serverCertPEM, files.ServerKey, serverKey, 0640); err != nil {
		return nil, fmt.Errorf("writing server cert: %w", err)
	}

	clientKey, clientCertPEM, err := generateSignedCert(caCert, caKey, clientCN, false, nil)
	if err != nil {
		return nil, fmt.Errorf("generating client cert: %w", err)
	}
	if err := writeKeyPair(files.ClientCert, clientCertPEM, files.ClientKey, clientKey, keyFilePermissions); err != nil {
		return nil, fmt.Errorf("writing client cert: %w", err)
	}

	return files, nil
}

func loadCA(keyPath, certPath string) (*ecdsa.PrivateKey, *x509.Certificate, error) {
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("reading CA key: %w", err)
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, nil, fmt.Errorf("no PEM block in CA key")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing CA key: %w", err)
	}

	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, fmt.Errorf("reading CA cert: %w", err)
	}
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, nil, fmt.Errorf("no PEM block in CA cert")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing CA cert: %w", err)
	}

	return key, cert, nil
}

func generateCA() (*ecdsa.PrivateKey, *x509.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, err
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "secretctl-ca"},
		NotBefore:             now,
		NotAfter:              now.AddDate(caValidityYears, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	return key, cert, certPEM, nil
}

func generateSignedCert(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, isServer bool, sans []string) (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now,
		NotAfter:     now.AddDate(certValidityYears, 0, 0),
	}

	if isServer {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = sans
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	return key, certPEM, nil
}

// postgresGID is the default GID for the postgres user in official PG images.
const postgresGID = 70

func writeKeyPair(certPath string, certPEM []byte, keyPath string, key *ecdsa.PrivateKey, keyPerm os.FileMode) error {
	if err := os.WriteFile(certPath, certPEM, certFilePermissions); err != nil {
		return fmt.Errorf("writing cert: %w", err)
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshaling key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(keyPath, keyPEM, keyPerm); err != nil {
		return fmt.Errorf("writing key: %w", err)
	}

	// If group-readable, chown to postgres GID so PG can read it.
	// Best-effort: fails silently on non-Linux or non-root.
	if keyPerm&0040 != 0 {
		_ = os.Chown(keyPath, -1, postgresGID)
	}

	return nil
}

func randomSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}
