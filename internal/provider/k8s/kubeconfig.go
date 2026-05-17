package k8s

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

// kubeConfig represents the relevant parts of a kubeconfig file.
type kubeConfig struct {
	CurrentContext string              `yaml:"current-context"`
	Clusters       []kubeConfigCluster `yaml:"clusters"`
	Contexts       []kubeConfigContext `yaml:"contexts"`
	Users          []kubeConfigUser    `yaml:"users"`
}

type kubeConfigCluster struct {
	Name    string `yaml:"name"`
	Cluster struct {
		Server                   string `yaml:"server"`
		CertificateAuthority     string `yaml:"certificate-authority"`
		CertificateAuthorityData string `yaml:"certificate-authority-data"`
		InsecureSkipTLSVerify    bool   `yaml:"insecure-skip-tls-verify"`
	} `yaml:"cluster"`
}

type kubeConfigContext struct {
	Name    string `yaml:"name"`
	Context struct {
		Cluster   string `yaml:"cluster"`
		User      string `yaml:"user"`
		Namespace string `yaml:"namespace"`
	} `yaml:"context"`
}

type kubeConfigUser struct {
	Name string `yaml:"name"`
	User struct {
		Token                 string          `yaml:"token"`
		ClientCertificate     string          `yaml:"client-certificate"`
		ClientCertificateData string          `yaml:"client-certificate-data"`
		ClientKey             string          `yaml:"client-key"`
		ClientKeyData         string          `yaml:"client-key-data"`
		Exec                  *kubeConfigExec `yaml:"exec"`
	} `yaml:"user"`
}

// kubeConfigExec maps the user.exec block used by credential plugins
// (GKE's gke-gcloud-auth-plugin, AWS's aws-iam-authenticator, etc.).
// Matches the kubectl ExecConfig type — only the fields we use.
type kubeConfigExec struct {
	APIVersion         string              `yaml:"apiVersion"`
	Command            string              `yaml:"command"`
	Args               []string            `yaml:"args"`
	Env                []kubeConfigExecEnv `yaml:"env"`
	ProvideClusterInfo bool                `yaml:"provideClusterInfo"`
}

type kubeConfigExecEnv struct {
	Name  string `yaml:"name"`
	Value string `yaml:"value"`
}

// resolvedKubeConfig holds the extracted values from a kubeconfig.
// TokenFunc, when non-nil, takes precedence over Token: it returns a
// freshly-minted bearer token from a credential plugin (e.g. GKE).
type resolvedKubeConfig struct {
	Server    string
	Namespace string
	Token     string
	TokenFunc func(context.Context) (string, error)
	TLSConfig *tls.Config
}

// loadKubeConfig reads and resolves a kubeconfig file.
// If kubeconfigPath is empty, uses $KUBECONFIG or ~/.kube/config.
// If contextName is empty, uses current-context.
func loadKubeConfig(kubeconfigPath, contextName string) (*resolvedKubeConfig, error) {
	path := kubeconfigPath
	if path == "" {
		path = os.Getenv("KUBECONFIG")
	}
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("k8s: cannot determine home dir: %w", err)
		}
		path = filepath.Join(home, ".kube", "config")
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("k8s: reading kubeconfig %s: %w", path, err)
	}

	var cfg kubeConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("k8s: parsing kubeconfig: %w", err)
	}

	// Resolve context
	ctxName := contextName
	if ctxName == "" {
		ctxName = cfg.CurrentContext
	}
	if ctxName == "" {
		return nil, fmt.Errorf("k8s: no context specified and no current-context in kubeconfig")
	}

	var kctx *kubeConfigContext
	for i := range cfg.Contexts {
		if cfg.Contexts[i].Name == ctxName {
			kctx = &cfg.Contexts[i]
			break
		}
	}
	if kctx == nil {
		return nil, fmt.Errorf("k8s: context %q not found in kubeconfig", ctxName)
	}

	// Resolve cluster
	var cluster *kubeConfigCluster
	for i := range cfg.Clusters {
		if cfg.Clusters[i].Name == kctx.Context.Cluster {
			cluster = &cfg.Clusters[i]
			break
		}
	}
	if cluster == nil {
		return nil, fmt.Errorf("k8s: cluster %q not found in kubeconfig", kctx.Context.Cluster)
	}

	// Resolve user
	var user *kubeConfigUser
	for i := range cfg.Users {
		if cfg.Users[i].Name == kctx.Context.User {
			user = &cfg.Users[i]
			break
		}
	}
	if user == nil {
		return nil, fmt.Errorf("k8s: user %q not found in kubeconfig", kctx.Context.User)
	}

	// Build TLS config
	tlsCfg := &tls.Config{
		InsecureSkipVerify: cluster.Cluster.InsecureSkipTLSVerify, //nolint:gosec // from kubeconfig
	}

	// Load CA certificate
	if cluster.Cluster.CertificateAuthorityData != "" {
		caData, err := base64.StdEncoding.DecodeString(cluster.Cluster.CertificateAuthorityData)
		if err != nil {
			return nil, fmt.Errorf("k8s: decoding CA data: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caData) {
			return nil, fmt.Errorf("k8s: invalid CA certificate data")
		}
		tlsCfg.RootCAs = pool
	} else if cluster.Cluster.CertificateAuthority != "" {
		caData, err := os.ReadFile(cluster.Cluster.CertificateAuthority)
		if err != nil {
			return nil, fmt.Errorf("k8s: reading CA file %s: %w", cluster.Cluster.CertificateAuthority, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caData) {
			return nil, fmt.Errorf("k8s: invalid CA certificate in %s", cluster.Cluster.CertificateAuthority)
		}
		tlsCfg.RootCAs = pool
	}

	// Load client certificate (mutual TLS)
	if user.User.ClientCertificateData != "" && user.User.ClientKeyData != "" {
		certData, err := base64.StdEncoding.DecodeString(user.User.ClientCertificateData)
		if err != nil {
			return nil, fmt.Errorf("k8s: decoding client cert: %w", err)
		}
		keyData, err := base64.StdEncoding.DecodeString(user.User.ClientKeyData)
		if err != nil {
			return nil, fmt.Errorf("k8s: decoding client key: %w", err)
		}
		cert, err := tls.X509KeyPair(certData, keyData)
		if err != nil {
			return nil, fmt.Errorf("k8s: loading client cert: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	} else if user.User.ClientCertificate != "" && user.User.ClientKey != "" {
		cert, err := tls.LoadX509KeyPair(user.User.ClientCertificate, user.User.ClientKey)
		if err != nil {
			return nil, fmt.Errorf("k8s: loading client cert files: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	ns := kctx.Context.Namespace
	if ns == "" {
		ns = "default"
	}

	resolved := &resolvedKubeConfig{
		Server:    cluster.Cluster.Server,
		Namespace: ns,
		Token:     user.User.Token,
		TLSConfig: tlsCfg,
	}

	// Wire credential plugin (e.g. GKE's gke-gcloud-auth-plugin). The plugin
	// is invoked lazily on each call to Token() with cache-until-expiry.
	if user.User.Exec != nil && user.User.Exec.Command != "" {
		src := newExecTokenSource(user.User.Exec, cluster.Cluster.Server, cluster.Cluster.CertificateAuthorityData)
		resolved.TokenFunc = src.Token
	}

	return resolved, nil
}

// newClientFromKubeConfig creates an HTTP client from resolved kubeconfig.
func newClientFromKubeConfig(tlsCfg *tls.Config) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
	}
}
