package metrics

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/danlafeir/cli-go/pkg/config"
	"github.com/danlafeir/cli-go/pkg/secrets"
	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/danlafeir/em/pkg/jira"
	"github.com/danlafeir/em/pkg/snyk"
)

var configCmd = &cobra.Command{
	Use:   "config",
	Short: "Interactive configuration for metrics sources",
	Long: `Interactively configure JIRA and Snyk credentials and team settings.

Run once to set up a new team, or again to update an existing team's settings.`,
	RunE: runMetricsConfig,
}

func init() {
	MetricsCmd.AddCommand(configCmd)
}

func runMetricsConfig(cmd *cobra.Command, args []string) error {
	initConfig()
	reader := bufio.NewReader(os.Stdin)

	// --- Team selection / registration ---
	team, err := promptTeam(reader)
	if err != nil {
		return err
	}

	// --- JIRA credentials (global) ---
	fmt.Println()
	fmt.Println("=== JIRA ===")
	if err := configureJIRA(reader, team); err != nil {
		return err
	}

	// --- Snyk (global + org) ---
	fmt.Println()
	fmt.Println("=== Snyk ===")
	if err := configureSnyk(reader); err != nil {
		fmt.Printf("Warning: Snyk config failed: %v\n", err)
	}

	fmt.Println()
	fmt.Println("Configuration saved.")
	return nil
}

// promptTeam asks the user to select or create a team, registers it, and returns the name.
func promptTeam(reader *bufio.Reader) (string, error) {
	teams := getAllTeams()

	if len(teams) > 0 {
		fmt.Println("Configured teams:")
		for i, t := range teams {
			fmt.Printf("  %d) %s\n", i+1, t)
		}
		fmt.Printf("  n) Add a new team\n")
		fmt.Print("Select team to configure [1]: ")

		input, _ := reader.ReadString('\n')
		input = strings.TrimSpace(input)
		if input == "" {
			input = "1"
		}

		if input != "n" {
			choice, err := strconv.Atoi(input)
			if err != nil || choice < 1 || choice > len(teams) {
				return "", fmt.Errorf("invalid selection")
			}
			return teams[choice-1], nil
		}
	}

	fmt.Print("Team name: ")
	name, _ := reader.ReadString('\n')
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("team name cannot be empty")
	}
	if err := registerTeamIfNew(name); err != nil {
		return "", err
	}
	fmt.Printf("Added team: %s\n", name)
	return name, nil
}

func configureJIRA(reader *bufio.Reader, team string) error {
	// Global JIRA credentials
	currentDomain := getConfigString("jira.domain")
	domain, err := promptValue(reader, "JIRA domain (e.g. company.atlassian.net)", currentDomain)
	if err != nil {
		return err
	}
	if domain != currentDomain {
		config.SetConfigValue(configNamespace, "jira.domain", domain)
	}

	currentEmail := getConfigString("jira.email")
	email, err := promptValue(reader, "JIRA email", currentEmail)
	if err != nil {
		return err
	}
	if email != currentEmail {
		config.SetConfigValue(configNamespace, "jira.email", email)
	}

	existingToken, _ := secrets.Read("jira", "api_token")
	if existingToken != "" {
		fmt.Println("JIRA API token: configured")
		fmt.Print("Re-enter API token? [y/N]: ")
		input, _ := reader.ReadString('\n')
		if strings.TrimSpace(strings.ToLower(input)) == "y" {
			if err := promptAndStoreJIRAToken(); err != nil {
				return err
			}
		}
	} else {
		if err := promptAndStoreJIRAToken(); err != nil {
			return err
		}
	}

	// Team-specific JIRA config
	currentProject := getTeamConfigString(team, "project")
	project, err := promptValue(reader, fmt.Sprintf("JIRA project key for team %q", team), currentProject)
	if err != nil {
		return err
	}
	config.SetConfigValue(configNamespace, fmt.Sprintf("teams.%s.jira.project", team), project)
	fmt.Printf("Set teams.%s.jira.project = %s\n", team, project)

	// Offer board-based JQL selection
	if err := promptBoardJQL(reader, team, project); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not fetch boards: %v\n", err)
	}

	// Workflow stages
	currentStarted := getConfigString("workflow.cycle_time.started")
	if currentStarted == "" {
		currentStarted = "In Progress"
	}
	startedInput, err := promptValue(reader, "JIRA status name when work starts", currentStarted)
	if err != nil {
		return err
	}
	config.SetConfigValue(configNamespace, "workflow.cycle_time.started", startedInput)

	currentCompleted := getConfigString("workflow.cycle_time.completed")
	if currentCompleted == "" {
		currentCompleted = "Closed"
	}
	completedInput, err := promptValue(reader, "JIRA status name when work is done", currentCompleted)
	if err != nil {
		return err
	}
	config.SetConfigValue(configNamespace, "workflow.cycle_time.completed", completedInput)

	if err := config.WriteConfig(); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}
	fmt.Println("JIRA configuration saved.")
	return nil
}

func configureSnyk(reader *bufio.Reader) error {
	ctx := context.Background()

	currentSite := getConfigString("snyk.site")
	displaySite := currentSite
	if displaySite == "" {
		displaySite = "api.snyk.io"
	}
	fmt.Printf("Snyk site [%s]: ", displaySite)
	siteInput, _ := reader.ReadString('\n')
	siteInput = strings.TrimSpace(siteInput)
	if siteInput == "" {
		siteInput = displaySite
	}
	if siteInput == "api.snyk.io" {
		config.SetConfigValue(configNamespace, "snyk.site", "")
	} else if siteInput != currentSite {
		config.SetConfigValue(configNamespace, "snyk.site", siteInput)
	}

	existingToken, _ := secrets.Read("snyk", "api_token")
	if existingToken != "" {
		fmt.Println("Snyk API token: configured")
		fmt.Print("Re-enter API token? [y/N]: ")
		input, _ := reader.ReadString('\n')
		if strings.TrimSpace(strings.ToLower(input)) == "y" {
			if err := promptAndStoreSnykToken(); err != nil {
				return err
			}
		}
	} else {
		if err := promptAndStoreSnykToken(); err != nil {
			return err
		}
	}

	if err := config.WriteConfig(); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}

	token, _ := secrets.Read("snyk", "api_token")
	if token == "" {
		token = os.Getenv("SNYK_TOKEN")
	}
	authClient := snyk.NewAuthClient(token, siteInput)
	fmt.Println("Testing Snyk connection...")
	if err := authClient.TestConnection(ctx); err != nil {
		return fmt.Errorf("failed to connect to Snyk: %w", err)
	}
	fmt.Println("Connected successfully.")

	orgID, orgName, err := resolveSnykOrg(ctx, reader, authClient)
	if err != nil {
		return err
	}
	if orgID == "" {
		return fmt.Errorf("Snyk org ID is required")
	}
	config.SetConfigValue(configNamespace, "snyk.org_id", orgID)
	config.SetConfigValue(configNamespace, "snyk.org_name", orgName)
	if err := config.WriteConfig(); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}
	fmt.Println("Snyk configuration saved.")
	return nil
}

func resolveSnykOrg(ctx context.Context, reader *bufio.Reader, client *snyk.Client) (string, string, error) {
	existingID := getConfigString("snyk.org_id")
	existingName := getConfigString("snyk.org_name")
	if existingID != "" {
		if existingName != "" {
			fmt.Printf("Snyk org: %s (%s)\n", existingName, existingID)
		} else {
			fmt.Printf("Snyk org ID: %s\n", existingID)
		}
		fmt.Print("Change org? [y/N]: ")
		input, _ := reader.ReadString('\n')
		if strings.TrimSpace(strings.ToLower(input)) != "y" {
			return existingID, existingName, nil
		}
	}

	fmt.Println("Fetching Snyk organizations...")
	orgs, err := client.ListOrgs(ctx)
	if err != nil || len(orgs) == 0 {
		if err != nil {
			fmt.Printf("Could not fetch orgs: %v\n", err)
		} else {
			fmt.Println("No organizations found.")
		}
		fmt.Print("Enter Snyk org ID manually: ")
		input, _ := reader.ReadString('\n')
		return strings.TrimSpace(input), "", nil
	}

	fmt.Println("Snyk organizations:")
	for i, o := range orgs {
		fmt.Printf("  %d) %s (%s)\n", i+1, o.Name, o.ID)
	}
	fmt.Print("Select org [1]: ")
	input, _ := reader.ReadString('\n')
	input = strings.TrimSpace(input)
	if input == "" {
		input = "1"
	}
	choice, err := strconv.Atoi(input)
	if err != nil || choice < 1 || choice > len(orgs) {
		return "", "", fmt.Errorf("invalid selection")
	}
	org := orgs[choice-1]
	return org.ID, org.Name, nil
}

// promptBoardJQL queries JIRA for boards in the project and lets the user
// pick one to use its filter JQL as the team's jql_filter_for_metrics.
func promptBoardJQL(reader *bufio.Reader, team, projectKey string) error {
	client, err := getJiraClient()
	if err != nil {
		return err
	}

	ctx := context.Background()
	boards, err := client.ListBoards(ctx, projectKey)
	if err != nil {
		return err
	}

	if len(boards) == 0 {
		fmt.Println("No boards found for project", projectKey)
		return nil
	}

	fmt.Println("\nBoards found:")
	for i, b := range boards {
		fmt.Printf("  %d) %s (%s)\n", i+1, b.Name, b.Type)
	}
	fmt.Printf("  0) Skip — don't set default JQL\n")
	fmt.Print("Select board [0]: ")

	input, _ := reader.ReadString('\n')
	input = strings.TrimSpace(input)
	if input == "" || input == "0" {
		return nil
	}

	choice, err := strconv.Atoi(input)
	if err != nil || choice < 1 || choice > len(boards) {
		fmt.Println("Invalid selection, skipping board JQL.")
		return nil
	}

	board := boards[choice-1]
	return fetchAndStoreBoardJQL(ctx, client, team, board)
}

// fetchAndStoreBoardJQL retrieves the board's filter JQL and stores it as the team's jql_filter_for_metrics.
func fetchAndStoreBoardJQL(ctx context.Context, client *jira.Client, team string, board jira.Board) error {
	boardCfg, err := client.GetBoardConfiguration(ctx, board.ID)
	if err != nil {
		return fmt.Errorf("getting board config: %w", err)
	}

	filter, err := client.GetFilter(ctx, boardCfg.Filter.ID)
	if err != nil {
		return fmt.Errorf("getting filter: %w", err)
	}

	key := fmt.Sprintf("teams.%s.jira.jql_filter_for_metrics", team)
	jql, _ := splitOrderBy(filter.JQL)
	config.SetConfigValue(configNamespace, key, jql)
	fmt.Printf("Set %s = %s\n", key, jql)
	return nil
}

// splitOrderBy strips the ORDER BY clause from a JQL string.
func splitOrderBy(jql string) (filter, orderBy string) {
	upper := strings.ToUpper(jql)
	idx := strings.LastIndex(upper, "ORDER BY")
	if idx < 0 {
		return jql, ""
	}
	return strings.TrimSpace(jql[:idx]), strings.TrimSpace(jql[idx:])
}

// promptValue shows the current value and prompts for a new one.
func promptValue(reader *bufio.Reader, label, current string) (string, error) {
	if current != "" {
		fmt.Printf("%s [%s]: ", label, current)
	} else {
		fmt.Printf("%s: ", label)
	}
	input, err := reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	input = strings.TrimSpace(input)
	if input == "" {
		if current == "" {
			return "", fmt.Errorf("%s is required", label)
		}
		return current, nil
	}
	return input, nil
}

func promptAndStoreJIRAToken() error {
	return promptAndStoreSecret("JIRA API token", "jira", "api_token")
}

func promptAndStoreSnykToken() error {
	return promptAndStoreSecret("Snyk API token", "snyk", "api_token")
}

func promptAndStoreSecret(label, namespace, key string) error {
	fmt.Printf("Enter %s: ", label)
	var token string
	if term.IsTerminal(int(syscall.Stdin)) {
		byteValue, err := term.ReadPassword(int(syscall.Stdin))
		fmt.Println()
		if err != nil {
			return fmt.Errorf("failed to read token: %w", err)
		}
		token = string(byteValue)
	} else {
		reader := bufio.NewReader(os.Stdin)
		input, err := reader.ReadString('\n')
		if err != nil {
			return fmt.Errorf("failed to read token: %w", err)
		}
		token = strings.TrimSpace(input)
	}
	if token == "" {
		return fmt.Errorf("%s is required", label)
	}
	if err := secrets.Write(namespace, key, token); err != nil {
		return fmt.Errorf("failed to store %s: %w", label, err)
	}
	fmt.Printf("%s stored in keychain.\n", label)
	return nil
}
