package main

import (
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"ephor-tui/internal/api"
	"ephor-tui/internal/ui"
)

var version = "dev"

func main() {
	server := flag.String("server", env("EPHOR_SERVER", "http://localhost:8080"), "Ephor API base URL (env EPHOR_SERVER)")
	tokenCmd := flag.String("token-cmd", os.Getenv("EPHOR_TOKEN_CMD"),
		`command printing a bearer token, e.g. "oc whoami -t" (env EPHOR_TOKEN_CMD)`)
	headers := http.Header{}
	flag.Func("header", `extra request header "Name: value", repeatable`, func(h string) error {
		name, value, ok := strings.Cut(h, ":")
		if !ok || strings.TrimSpace(name) == "" {
			return fmt.Errorf("want \"Name: value\", got %q", h)
		}
		headers.Add(strings.TrimSpace(name), strings.TrimSpace(value))
		return nil
	})
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	token, err := resolveToken(*tokenCmd)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ephor-tui:", err)
		os.Exit(1)
	}

	client := api.NewClient(*server, token)
	client.Header = headers
	if _, err := tea.NewProgram(ui.New(client, *server), tea.WithAltScreen()).Run(); err != nil {
		fmt.Fprintln(os.Stderr, "ephor-tui:", err)
		os.Exit(1)
	}
}

// a token command keeps short-lived tokens fresh
func resolveToken(tokenCmd string) (string, error) {
	if t := os.Getenv("EPHOR_TOKEN"); t != "" {
		return t, nil
	}
	if tokenCmd == "" {
		return "", nil
	}
	fields := strings.Fields(tokenCmd)
	out, err := exec.Command(fields[0], fields[1:]...).Output()
	if err != nil {
		return "", fmt.Errorf("token command %q: %w", tokenCmd, err)
	}
	return strings.TrimSpace(string(out)), nil
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
