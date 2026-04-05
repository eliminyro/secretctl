package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var (
	cfgFile string
	debug   bool
)

var rootCmd = &cobra.Command{
	Use:   "secretctl",
	Short: "Secret lifecycle management",
	Long:  "Unified secret rotation, encrypted storage, cross-client sync, and runtime injection.",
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

	rootCmd.AddCommand(versionCmd)
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println("secretctl v0.1.0-dev")
	},
}
