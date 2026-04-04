package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"
)

var rotateCmd = &cobra.Command{
	Use:   "rotate <name>",
	Short: "Trigger rotation of a secret",
	Long:  "Rotates the specified secret using its configured provider and updates the store.",
	Args:  cobra.ExactArgs(1),
	RunE:  runRotate,
}

func init() {
	rootCmd.AddCommand(rotateCmd)
}

func runRotate(cmd *cobra.Command, args []string) error {
	name := args[0]

	// TODO: wire up real store + provider from config
	out := map[string]string{
		"error": "store not configured",
		"name":  name,
	}
	data, _ := json.MarshalIndent(out, "", "  ")
	_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(data))
	return nil
}
