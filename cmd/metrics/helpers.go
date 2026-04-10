package metrics

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/danlafeir/cli-go/pkg/config"
	"github.com/danlafeir/cli-go/pkg/secrets"

	"github.com/danlafeir/em/pkg/jira"
	"github.com/danlafeir/em/pkg/snyk"
)

const configNamespace = "dir"

func dirConfigDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".dir"
	}
	return filepath.Join(home, ".dir")
}

func initConfig() {
	config.InitConfig(dirConfigDir()) //nolint:errcheck
}

func getConfigString(key string) string {
	initConfig()
	val, ok := config.GetConfigValue(configNamespace, key)
	if !ok {
		return ""
	}
	s, _ := val.(string)
	return s
}

func getConfigAny(key string) any {
	initConfig()
	val, _ := config.GetConfigValue(configNamespace, key)
	return val
}

// dirConfigSchema lists all valid config keys under the "dir" namespace.
var dirConfigSchema = config.ConfigSchema{
	"team_names",
	"jira.domain",
	"jira.email",
	"workflow.cycle_time.started",
	"workflow.cycle_time.completed",
	"teams.*",
	"teams.*.jira.project",
	"teams.*.jira.work_threads",
	"teams.*.jira.jql_filter_for_metrics",
	"snyk.org_id",
	"snyk.org_name",
	"snyk.site",
}

// getAllTeams returns all team names registered in config.
func getAllTeams() []string {
	seen := make(map[string]bool)

	if raw := getConfigAny("team_names"); raw != nil {
		switch v := raw.(type) {
		case []any:
			for _, item := range v {
				if s, ok := item.(string); ok && s != "" {
					seen[s] = true
				}
			}
		case string:
			if v != "" {
				seen[v] = true
			}
		}
	}

	slugToName := make(map[string]string, len(seen))
	for name := range seen {
		slugToName[strings.ToLower(name)] = name
	}

	if raw := getConfigAny("teams"); raw != nil {
		if rawMap, ok := raw.(map[string]any); ok {
			for slug := range rawMap {
				if original, ok := slugToName[slug]; ok {
					seen[original] = true
				} else {
					seen[slug] = true
				}
			}
		}
	}

	teams := make([]string, 0, len(seen))
	for name := range seen {
		teams = append(teams, name)
	}
	sort.Strings(teams)
	return teams
}

// registerTeamIfNew adds the team to team_names if it isn't already there.
func registerTeamIfNew(team string) error {
	existing := getAllTeams()
	for _, t := range existing {
		if t == team {
			return nil
		}
	}
	updated := make([]any, 0, len(existing)+1)
	for _, t := range existing {
		updated = append(updated, t)
	}
	updated = append(updated, team)
	config.SetConfigValue(configNamespace, "team_names", updated)
	if err := config.WriteConfig(); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}
	return nil
}

func getTeamConfigString(team, key string) string {
	return getConfigString(fmt.Sprintf("teams.%s.jira.%s", team, key))
}

// getJiraClient creates a JIRA client from configuration.
func getJiraClient() (*jira.Client, error) {
	domain := getConfigString("jira.domain")
	email := getConfigString("jira.email")

	token, err := secrets.Read("jira", "api_token")
	if err != nil || token == "" {
		token = os.Getenv("JIRA_API_TOKEN")
	}

	if domain == "" {
		return nil, fmt.Errorf("JIRA domain not configured. Run: dir metrics config")
	}
	if email == "" {
		return nil, fmt.Errorf("JIRA email not configured. Run: dir metrics config")
	}
	if token == "" {
		return nil, fmt.Errorf("JIRA API token not configured. Run: dir metrics config")
	}

	creds := jira.Credentials{
		Domain:   domain,
		Email:    email,
		APIToken: token,
	}
	if override := os.Getenv("JIRA_BASE_URL"); override != "" {
		creds.BaseURLOverride = override
	}
	return jira.NewClient(creds), nil
}

// getSnykClient creates a Snyk client from configuration.
func getSnykClient() (*snyk.Client, error) {
	token, err := secrets.Read("snyk", "api_token")
	if err != nil || token == "" {
		token = os.Getenv("SNYK_TOKEN")
	}
	if token == "" {
		return nil, fmt.Errorf("Snyk API token not configured. Run: dir metrics config")
	}

	orgID := getConfigString("snyk.org_id")
	if orgID == "" {
		return nil, fmt.Errorf("Snyk org ID not configured. Run: dir metrics config")
	}

	site := getConfigString("snyk.site")
	if site == "" {
		site = "api.snyk.io"
	}

	return snyk.NewClient(snyk.Credentials{
		Token: token,
		OrgID: orgID,
		Site:  site,
	}), nil
}
