package pki

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
)

func TestEnsurePKI_GeneratesAllFiles(t *testing.T) {
	dir := t.TempDir()

	files, err := EnsurePKI(dir, []string{"localhost", "testhost"}, "testuser")
	if err != nil {
		t.Fatalf("EnsurePKI: %v", err)
	}

	for _, path := range []string{
		files.CACert, files.CAKey,
		files.ServerCert, files.ServerKey,
		files.ClientCert, files.ClientKey,
	} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("expected file %s to exist: %v", filepath.Base(path), err)
		}
	}
}

func TestEnsurePKI_Idempotent(t *testing.T) {
	dir := t.TempDir()

	files1, err := EnsurePKI(dir, []string{"localhost", "testhost"}, "testuser")
	if err != nil {
		t.Fatalf("first call: %v", err)
	}

	stat1, _ := os.Stat(files1.CACert)

	files2, err := EnsurePKI(dir, []string{"localhost", "testhost"}, "testuser")
	if err != nil {
		t.Fatalf("second call: %v", err)
	}

	stat2, _ := os.Stat(files2.CACert)

	if !stat1.ModTime().Equal(stat2.ModTime()) {
		t.Error("second EnsurePKI should not regenerate existing certs")
	}
}

func TestEnsurePKI_ValidCertChain(t *testing.T) {
	dir := t.TempDir()

	files, err := EnsurePKI(dir, []string{"localhost", "testhost"}, "testuser")
	if err != nil {
		t.Fatalf("EnsurePKI: %v", err)
	}

	caCertPEM, _ := os.ReadFile(files.CACert)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caCertPEM) {
		t.Fatal("failed to parse CA cert")
	}

	// Server cert should be valid and signed by CA
	serverCert, err := tls.LoadX509KeyPair(files.ServerCert, files.ServerKey)
	if err != nil {
		t.Fatalf("loading server keypair: %v", err)
	}
	serverX509, err := x509.ParseCertificate(serverCert.Certificate[0])
	if err != nil {
		t.Fatalf("parsing server cert: %v", err)
	}
	if _, err := serverX509.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Errorf("server cert verification failed: %v", err)
	}

	// Client cert should be valid and signed by CA
	clientCert, err := tls.LoadX509KeyPair(files.ClientCert, files.ClientKey)
	if err != nil {
		t.Fatalf("loading client keypair: %v", err)
	}
	clientX509, err := x509.ParseCertificate(clientCert.Certificate[0])
	if err != nil {
		t.Fatalf("parsing client cert: %v", err)
	}
	if _, err := clientX509.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Errorf("client cert verification failed: %v", err)
	}
}
