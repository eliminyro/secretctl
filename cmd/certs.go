package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/eliminyro/secretctl/internal/pki"
)

var certsCmd = &cobra.Command{
	Use:   "certs",
	Short: "Manage mTLS certificates for PostgreSQL",
}

var certsInitCmd = &cobra.Command{
	Use:   "init",
	Short: "Generate CA, server, and client certificates",
	Long:  "Generate a full PKI for mTLS plus pg_hba.conf and server-ssl.conf. Skips if certs already exist.",
	RunE:  runCertsInit,
}

var certsRotateCmd = &cobra.Command{
	Use:   "rotate",
	Short: "Regenerate server and client certificates",
	Long:  "Regenerate server and client certs signed by the existing CA. Does not touch the CA. PostgreSQL picks up new certs on reload (no restart needed).",
	RunE:  runCertsRotate,
}

func init() {
	certsCmd.PersistentFlags().String("certs-dir", "/config/certs", "directory for mTLS certificates")
	certsCmd.PersistentFlags().StringSlice("san", []string{"localhost", "secretctl-db"}, "DNS names for the server certificate")
	certsCmd.PersistentFlags().String("db-user", "secretctl", "database username (used as client certificate CN for cert auth)")
	certsCmd.AddCommand(certsInitCmd)
	certsCmd.AddCommand(certsRotateCmd)
	rootCmd.AddCommand(certsCmd)
}

func runCertsInit(cmd *cobra.Command, args []string) error {
	dir, _ := cmd.Flags().GetString("certs-dir")

	sans, _ := cmd.Flags().GetStringSlice("san")
	dbUser, _ := cmd.Flags().GetString("db-user")

	files, err := pki.EnsurePKI(dir, sans, dbUser)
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

func runCertsRotate(cmd *cobra.Command, args []string) error {
	dir, _ := cmd.Flags().GetString("certs-dir")

	sans, _ := cmd.Flags().GetStringSlice("san")
	dbUser, _ := cmd.Flags().GetString("db-user")

	files, err := pki.RotateCerts(dir, sans, dbUser)
	if err != nil {
		return err
	}

	fmt.Printf("Certificates rotated in %s\n", dir)
	fmt.Printf("  Server: %s\n", files.ServerCert)
	fmt.Printf("  Client: %s\n", files.ClientCert)
	fmt.Println("CA unchanged. Reload PostgreSQL to pick up new certs.")
	return nil
}
