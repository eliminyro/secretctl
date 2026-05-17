package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var (
	cfgFile     string
	debug       bool
	offlineFlag bool
)

// Version is injected at build time via -ldflags. Stays at "dev" for
// local builds.
var Version = "dev"

var rootCmd = &cobra.Command{
	Use:     "secretctl",
	Short:   "Secret lifecycle management",
	Long:    "Unified secret rotation, encrypted storage, cross-client sync, and runtime injection.",
	Version: Version,
}

func Execute() error {
	return rootCmd.Execute()
}

// debugf prints a debug message to stderr when --debug is enabled.
func debugf(format string, a ...any) {
	if debug {
		fmt.Fprintf(os.Stderr, "[secretctl debug] "+format+"\n", a...)
	}
}

func init() {
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file (default ~/.config/secretctl/config.yaml)")
	rootCmd.PersistentFlags().BoolVar(&debug, "debug", false, "enable debug output on stderr")
	rootCmd.PersistentFlags().BoolVar(&offlineFlag, "offline", false, "disable server features: no remote sync, no serve (also via SECRETCTL_OFFLINE=1)")

	rootCmd.AddCommand(versionCmd)
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version",
	Run: func(cmd *cobra.Command, args []string) {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "secretctl", Version)
	},
}
