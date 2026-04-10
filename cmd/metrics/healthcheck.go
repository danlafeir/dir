package metrics

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/danlafeir/em/pkg/execreport"
	"github.com/danlafeir/em/pkg/jira"
	pkgmetrics "github.com/danlafeir/em/pkg/metrics"
	"github.com/danlafeir/em/pkg/snyk"
	"github.com/danlafeir/em/pkg/workflow"
)

var (
	fromFlag string
	toFlag   string
)

var healthcheckCmd = &cobra.Command{
	Use:   "healthcheck",
	Short: "Generate Executive Healthcheck across all configured teams",
	Long: `Fetch JIRA and Snyk data for every configured team and render
a combined Executive Healthcheck HTML page.

Required:
  dir metrics config`,
	RunE: runHealthcheck,
}

func init() {
	MetricsCmd.AddCommand(healthcheckCmd)
	healthcheckCmd.Flags().StringVar(&fromFlag, "from", "", "Start date (YYYY-MM-DD, default 90 days ago)")
	healthcheckCmd.Flags().StringVar(&toFlag, "to", "", "End date (YYYY-MM-DD, default today)")
}

func runHealthcheck(cmd *cobra.Command, args []string) error {
	initConfig()

	teams := getAllTeams()
	if len(teams) == 0 {
		return fmt.Errorf("no teams configured. Run: dir metrics config")
	}

	from, to, err := parseDateRange(fromFlag, toFlag, 90)
	if err != nil {
		return err
	}

	ctx := context.Background()

	jiraClient, jiraErr := getJiraClient()
	if jiraErr != nil {
		fmt.Fprintf(os.Stderr, "Warning: JIRA not configured (%v) — skipping JIRA data\n", jiraErr)
	} else if err := jiraClient.TestConnection(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: JIRA connection failed (%v) — skipping JIRA data\n", err)
		jiraClient = nil
	}

	snykClient, snykErr := getSnykClient()
	if snykErr != nil {
		fmt.Fprintf(os.Stderr, "Warning: Snyk not configured (%v) — skipping Snyk data\n", snykErr)
	} else if err := snykClient.TestConnection(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: Snyk connection failed (%v) — skipping Snyk data\n", err)
		snykClient = nil
	}

	// Fetch Snyk data once — it's org-level, not per-team.
	var snykData snykOpenCounts
	if snykClient != nil {
		fmt.Println("Fetching Snyk data...")
		snykData = fetchSnykOpenCounts(ctx, snykClient)
	}

	var healthchecks []execreport.ExecHealthcheck
	for _, team := range teams {
		fmt.Printf("Processing team: %s\n", team)
		hc := buildTeamHealthcheck(ctx, jiraClient, snykData, team, from, to)
		hc.Team = team
		healthchecks = append(healthchecks, hc)
	}

	outputPath := healthcheckOutputPath()
	if err := execreport.WriteHealthcheckPage(healthchecks, outputPath); err != nil {
		return fmt.Errorf("render: %w", err)
	}

	fmt.Printf("\nHealthcheck report: %s\n", outputPath)
	_ = openBrowser(outputPath)
	return nil
}

// buildTeamHealthcheck collects JIRA metrics for one team and merges with Snyk data.
func buildTeamHealthcheck(ctx context.Context, jiraClient *jira.Client, snykData snykOpenCounts, team string, from, to time.Time) execreport.ExecHealthcheck {
	hc := execreport.ExecHealthcheck{
		AvgDeployFreq: "—",
		HasDeployData: false,
	}

	if jiraClient != nil {
		jql, err := resolveTeamJQL(team)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  Warning: %v\n", err)
		} else {
			fillJIRAFields(ctx, jiraClient, team, jql, from, to, &hc)
		}
	}

	hc.TotalVulnerabilities = snykData.Critical + snykData.High + snykData.Medium + snykData.Low
	hc.ExploitableTotal = snykData.ExploitableTotal
	hc.ExploitableCritical = snykData.ExploitableCritical
	hc.ExploitableHigh = snykData.ExploitableHigh
	hc.HasSnykData = snykData.HasData

	return hc
}

// fillJIRAFields fetches JIRA data and fills the JIRA-related fields of hc.
func fillJIRAFields(ctx context.Context, client *jira.Client, team, jql string, from, to time.Time, hc *execreport.ExecHealthcheck) {
	completedJQL := jqlWithDateRange(
		fmt.Sprintf("(%s) AND issuetype in (Story, Spike, Bug, Defect)", jql),
		from.Format("2006-01-02"), to.Format("2006-01-02"),
	)

	issues, err := client.FetchIssuesWithHistory(ctx, completedJQL, func(current, total int) {
		fmt.Printf("\r  Fetching issues: %d/%d...", current, total)
	})
	fmt.Println()
	if err != nil {
		fmt.Fprintf(os.Stderr, "  Warning: JIRA fetch failed: %v\n", err)
		return
	}

	mapper := getWorkflowMapper()
	histories := make([]workflow.IssueHistory, len(issues))
	for i, issue := range issues {
		histories[i] = mapper.MapIssueHistory(issue)
	}

	ctCalc := pkgmetrics.NewCycleTimeCalculator(mapper)
	allResults := ctCalc.Calculate(histories)
	keptResults, _ := pkgmetrics.FilterCycleTimeOutliers(allResults)

	tpCalc := pkgmetrics.NewThroughputCalculator(pkgmetrics.FrequencyWeekly, mapper)
	throughput := tpCalc.Calculate(histories, from, to)

	avgCT := "—"
	if len(keptResults) > 0 {
		stats := pkgmetrics.CalculateStats(keptResults)
		days := stats.Mean.Hours() / 24
		if days < 1 {
			avgCT = "<1 day"
		} else {
			avgCT = fmt.Sprintf("%.1f days", days)
		}
	}
	avgTP := "—"
	if throughput.AvgCount > 0 {
		avgTP = fmt.Sprintf("%.1f", throughput.AvgCount)
	}

	activeEpics := countActiveEpics(ctx, client, jql, mapper)

	hc.AvgCycleTime = avgCT
	hc.AvgThroughput = avgTP
	hc.ActiveEpics = activeEpics
	hc.HasJIRAData = len(keptResults) > 0 || throughput.AvgCount > 0
}

// snykOpenCounts holds a snapshot of Snyk open vulnerability counts.
type snykOpenCounts struct {
	Critical        int
	High            int
	Medium          int
	Low             int
	ExploitableTotal    int
	ExploitableCritical int
	ExploitableHigh     int
	HasData         bool
}

// fetchSnykOpenCounts fetches the current open issue counts from Snyk.
func fetchSnykOpenCounts(ctx context.Context, client *snyk.Client) snykOpenCounts {
	counts, err := client.CountOpenIssues(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: Snyk fetch failed: %v\n", err)
		return snykOpenCounts{}
	}
	return snykOpenCounts{
		Critical:            counts.Critical,
		High:                counts.High,
		Medium:              counts.Medium,
		Low:                 counts.Low,
		ExploitableTotal:    counts.ExploitableCritical + counts.ExploitableHigh + counts.ExploitableMedium + counts.ExploitableLow,
		ExploitableCritical: counts.ExploitableCritical,
		ExploitableHigh:     counts.ExploitableHigh,
		HasData:             true,
	}
}

// countActiveEpics counts open epics with child issues that have reached the cycle start stage.
func countActiveEpics(ctx context.Context, client *jira.Client, baseJQL string, mapper *workflow.Mapper) int {
	epicJQL := fmt.Sprintf("(%s) AND issuetype = Epic AND resolution IS EMPTY", baseJQL)
	epics, err := client.SearchAllIssues(ctx, epicJQL, "summary", "")
	if err != nil || len(epics) == 0 {
		return 0
	}

	keys := make([]string, len(epics))
	for i, e := range epics {
		keys[i] = e.Key
	}

	childJQL := fmt.Sprintf("parent in (%s)", strings.Join(keys, ","))
	children, err := client.SearchAllIssues(ctx, childJQL, "parent", "changelog")
	if err != nil {
		return 0
	}

	startStage, _ := mapper.GetCycleTimeStages()
	startOrder := mapper.GetStageOrder(startStage)

	epicSet := make(map[string]bool, len(children))
	for _, issue := range children {
		if issue.Changelog == nil {
			continue
		}
		for _, entry := range issue.Changelog.Histories {
			for _, item := range entry.Items {
				if item.Field != "status" {
					continue
				}
				if mapper.GetStageOrder(mapper.GetStage(item.ToString)) >= startOrder {
					if p := issue.Fields.Parent; p != nil && p.Key != "" {
						epicSet[p.Key] = true
					}
				}
			}
		}
	}
	return len(epicSet)
}

// resolveTeamJQL returns the JQL for a team from config.
func resolveTeamJQL(team string) (string, error) {
	if jql := getTeamConfigString(team, "jql_filter_for_metrics"); jql != "" {
		return jql, nil
	}
	project := getTeamConfigString(team, "project")
	if project == "" {
		return "", fmt.Errorf("no jql_filter_for_metrics or project configured for team %q. Run: dir metrics config", team)
	}
	return fmt.Sprintf("project = %s", project), nil
}

// getWorkflowMapper creates a workflow mapper from the dir config.
func getWorkflowMapper() *workflow.Mapper {
	wfConfig := workflow.DefaultConfig()

	if started := getConfigString("workflow.cycle_time.started"); started != "" {
		wfConfig.Stages[0] = workflow.Stage{
			Name:     started,
			Statuses: prependUnique(started, wfConfig.Stages[0].Statuses),
			Category: "in_progress",
			Order:    0,
		}
		wfConfig.CycleTime.Started = started
	}
	if completed := getConfigString("workflow.cycle_time.completed"); completed != "" {
		wfConfig.Stages[1] = workflow.Stage{
			Name:     completed,
			Statuses: prependUnique(completed, wfConfig.Stages[1].Statuses),
			Category: "done",
			Order:    1,
		}
		wfConfig.CycleTime.Completed = completed
	}
	return workflow.NewMapper(wfConfig)
}

func prependUnique(s string, rest []string) []string {
	out := []string{s}
	for _, v := range rest {
		if !strings.EqualFold(v, s) {
			out = append(out, v)
		}
	}
	return out
}

// jqlWithDateRange appends a resolved date range constraint.
func jqlWithDateRange(base, from, to string) string {
	return fmt.Sprintf("%s AND resolved >= %q AND resolved <= %q", base, from, to)
}

// parseDateRange resolves the from/to flags, defaulting to the last `defaultDays` days.
func parseDateRange(from, to string, defaultDays int) (time.Time, time.Time, error) {
	now := time.Now()
	toTime := now
	fromTime := now.AddDate(0, 0, -defaultDays)

	if to != "" {
		t, err := time.Parse("2006-01-02", to)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid --to date %q: %w", to, err)
		}
		toTime = t
	}
	if from != "" {
		t, err := time.Parse("2006-01-02", from)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid --from date %q: %w", from, err)
		}
		fromTime = t
	}
	return fromTime, toTime, nil
}

func healthcheckOutputPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".dir", "healthcheck.html")
}

func openBrowser(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	var cmd string
	switch runtime.GOOS {
	case "darwin":
		cmd = "open"
	default:
		cmd = "xdg-open"
	}
	return exec.Command(cmd, abs).Start()
}
