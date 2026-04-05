package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/eliminyro/secretctl/internal/pki"
)

var initCertsCmd = &cobra.Command{
	Use:   "init-certs",
	Short: "Generate mTLS certificates for PostgreSQL",
	Long:  "Generate CA, server, and client certificates for mTLS, plus pg_hba.conf and server-ssl.conf.",
	RunE:  runInitCerts,
}

func init() {
	initCertsCmd.Flags().String("certs-dir", "/config/certs", "directory for mTLS certificates")
	rootCmd.AddCommand(initCertsCmd)
}

func runInitCerts(cmd *cobra.Command, args []string) error {
	dir, _ := cmd.Flags().GetString("certs-dir")

	files, err := pki.EnsurePKI(dir)
	if err != nil {
		return fmt.Errorf("generating PKI: %w", err)
	}

	if err := pki.WritePGConfigs(dir, dir); err != nil {
		return fmt.Errorf("writing PG configs: %w", err)
	}

	fmt.Printf("PKI ready in %s\n", dir)
	fmt.Printf("  CA:     %s\n", files.CACert)
	fmt.Printf("  Server: %s / %s\n", files.ServerCert, files.ServerKey)
	fmt.Printf("  Client: %s / %s\n", files.ClientCert, files.ClientKey)
	return nil
}
