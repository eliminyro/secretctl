package cmd

import (
	"fmt"
	"os"
	buildinfo "runtime/debug"

	"github.com/eliminyro/secretctl/internal/selfupdate"
	"github.com/spf13/cobra"
)

var (
	cfgFile string
	debug   bool
)

// Version is injected at build time via -ldflags. Without it, init takes a plain
// vX.Y.Z module version (go install, or a clean tagged checkout), else "dev".
var Version = "dev"

var rootCmd = &cobra.Command{
	Use:   "secretctl",
	Short: "Secret lifecycle management",
	Long:  "Resolve secret references and run commands with the values injected.",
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
	if info, ok := buildinfo.ReadBuildInfo(); ok {
		Version = selfupdate.ResolveVersion(Version, info.Main.Version)
	}
	rootCmd.Version = Version
	// No subcommand may define its own, or it would lose the update check.
	rootCmd.PersistentPreRun = func(cmd *cobra.Command, _ []string) { startBackgroundUpdate(cmd) }

	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file (default ~/.config/secretctl/config.yaml)")
	rootCmd.PersistentFlags().BoolVar(&debug, "debug", false, "enable debug output on stderr")

	rootCmd.AddCommand(versionCmd)
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version",
	Run: func(cmd *cobra.Command, args []string) {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "secretctl", Version)
	},
}
