package metrics

import "github.com/spf13/cobra"

// MetricsCmd is the parent command for all metrics subcommands.
var MetricsCmd = &cobra.Command{
	Use:   "metrics",
	Short: "Cross-team metrics commands",
	Long:  `Generate metrics reports across all configured teams.`,
	Run: func(cmd *cobra.Command, args []string) {
		cmd.Help()
	},
}
