package cmd

import (
	"os"

	"github.com/danlafeir/dir/cmd/metrics"
	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "dir",
	Short: "Director CLI tools for cross-team metrics and reporting",
	Long:  `dir provides CLI tools for directors to generate metrics reports across multiple teams.`,
}

// Execute adds all child commands to the root command.
func Execute() {
	err := rootCmd.Execute()
	if err != nil {
		os.Exit(1)
	}
}

func init() {
	rootCmd.AddCommand(metrics.MetricsCmd)

	rootCmd.SetHelpCommand(&cobra.Command{Hidden: true})
	rootCmd.CompletionOptions.DisableDefaultCmd = true
}
