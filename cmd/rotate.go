package cmd

import (
	"context"
	"fmt"

	"github.com/eliminyro/secretctl/internal/rotation"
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

	st, err := loadStore()
	if err != nil {
		return fmt.Errorf("loading store: %w", err)
	}
	defer func() { _ = st.Close() }()

	reg, err := loadProviders()
	if err != nil {
		return fmt.Errorf("loading providers: %w", err)
	}

	engine := rotation.NewEngine(st, reg)

	ctx := context.Background()
	if err := engine.RotateSecret(ctx, name); err != nil {
		return fmt.Errorf("rotating secret %q: %w", name, err)
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "secret %q rotated successfully\n", name)
	return nil
}
