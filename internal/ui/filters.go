package ui

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"ephor-tui/internal/api"
)

var defaultStatuses = []string{"open", "triaged"}

type Filters struct {
	Search       string
	Severity     []string
	Status       []string
	SortBy       string
	KevOnly      bool
	DeployedOnly bool
	FixableOnly  bool
	MinEpss      float64
}

func DefaultFilters() Filters {
	return Filters{Status: slices.Clone(defaultStatuses), SortBy: "priority"}
}

func (f Filters) Query(namespace string, page, limit int) api.Query {
	return api.Query{
		Namespace: namespace, Search: f.Search, Severity: f.Severity, Status: f.Status,
		SortBy: f.SortBy, KevOnly: f.KevOnly, DeployedOnly: f.DeployedOnly,
		FixableOnly: f.FixableOnly, MinEpss: f.MinEpss, Page: page, Limit: limit,
	}
}

func (f Filters) Summary() string {
	var parts []string
	if len(f.Status) > 0 {
		parts = append(parts, "status:"+strings.Join(f.Status, ","))
	} else {
		parts = append(parts, "status:all")
	}
	if len(f.Severity) > 0 {
		parts = append(parts, "sev:"+strings.ToLower(strings.Join(f.Severity, ",")))
	}
	if f.KevOnly {
		parts = append(parts, "KEV")
	}
	if f.DeployedOnly {
		parts = append(parts, "running")
	}
	if f.FixableOnly {
		parts = append(parts, "fixable")
	}
	if f.MinEpss > 0 {
		parts = append(parts, fmt.Sprintf("epss≥%g", f.MinEpss))
	}
	if f.Search != "" {
		parts = append(parts, fmt.Sprintf("search:%q", f.Search))
	}
	parts = append(parts, "sort:"+f.SortBy)
	return strings.Join(parts, "  ")
}

type Command struct {
	Name    string
	Filters Filters
	Arg     string
}

const (
	cmdFilter  = "filter"
	cmdQuit    = "quit"
	cmdMark    = "mark"
	cmdNs      = "ns"
	cmdComment = "comment"
	cmdRefresh = "refresh"
	cmdHelp    = "help"
	cmdLog     = "log"

	cmdNewSession      = "session.new"
	cmdStartSession    = "session.start"
	cmdCompleteSession = "session.complete"
	cmdCancelSession   = "session.cancel"
)

var severityAliases = map[string]string{
	"c": "CRITICAL", "crit": "CRITICAL", "critical": "CRITICAL",
	"h": "HIGH", "high": "HIGH",
	"m": "MEDIUM", "med": "MEDIUM", "medium": "MEDIUM",
	"l": "LOW", "low": "LOW",
	"u": "UNKNOWN", "unknown": "UNKNOWN",
}

var statusAliases = map[string]string{
	"open": "open", "o": "open",
	"triaged": "triaged", "t": "triaged",
	"accepted": "accepted_risk", "accepted_risk": "accepted_risk", "a": "accepted_risk",
	"fp": "false_positive", "false_positive": "false_positive", "f": "false_positive",
	"resolved": "resolved", "r": "resolved",
}

var CommandHelp = [][2]string{
	{":sev crit,high", "severity filter (no args: clear)"},
	{":status open,fp", "status filter (all: no filter)"},
	{":kev  :running  :fixable", "toggle exploit / runtime filters"},
	{":epss 0.1", "minimum EPSS (0: clear)"},
	{":search text", "server-side search (no args: clear)"},
	{":sort epss", "sort: " + strings.Join(api.SortKeys, ", ")},
	{":clear", "reset all filters"},
	{":ns name", "jump to namespace"},
	{":mark triaged", "set status of selection"},
	{":comment text", "comment on selection"},
	{":log", "messages and errors of this run, with details"},
	{":refresh  :help  :q", ""},
}

var TriageHelp = [][2]string{
	{"␣t", "switch findings / triage sessions"},
	{":new [2026-12-24]", "new session (default today), then pick findings"},
	{"a", "on a preparing session: pick findings for it"},
	{"t  V  *  then a", "tag findings and add them to the session"},
	{"esc", "back to the session when done adding"},
	{"p  c  d d", "flag, note, remove a prepared finding"},
	{":start", "start deciding the selected session"},
	{"⏎  then r a f", "decide: remediate, accept risk, false positive"},
	{":complete[!]", "close it (! with findings undecided)"},
	{":cancel", "cancel the selected session"},
}

func ParseCommand(line string, f Filters) (Command, error) {
	fields := strings.Fields(strings.TrimSpace(strings.TrimPrefix(line, ":")))
	if len(fields) == 0 {
		return Command{}, fmt.Errorf("empty command")
	}
	name, args := fields[0], fields[1:]
	rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(line, ":")), name))
	filter := func() (Command, error) { return Command{Name: cmdFilter, Filters: f}, nil }

	switch name {
	case "q", "quit", "q!", "qa":
		return Command{Name: cmdQuit}, nil
	case "refresh", "r", "e":
		return Command{Name: cmdRefresh}, nil
	case "help", "h":
		return Command{Name: cmdHelp}, nil
	case "log", "messages", "mes":
		return Command{Name: cmdLog}, nil
	case "sev", "severity":
		f.Severity = nil
		for _, a := range splitList(args) {
			s, ok := severityAliases[strings.ToLower(a)]
			if !ok {
				return Command{}, fmt.Errorf("unknown severity %q", a)
			}
			f.Severity = append(f.Severity, s)
		}
		return filter()
	case "status", "st":
		list := splitList(args)
		if len(list) == 1 && list[0] == "all" {
			f.Status = nil
			return filter()
		}
		if len(list) == 0 {
			f.Status = slices.Clone(defaultStatuses)
			return filter()
		}
		f.Status = nil
		for _, a := range list {
			s, ok := statusAliases[strings.ToLower(a)]
			if !ok {
				return Command{}, fmt.Errorf("unknown status %q", a)
			}
			f.Status = append(f.Status, s)
		}
		return filter()
	case "kev":
		f.KevOnly = !f.KevOnly
		return filter()
	case "running", "deployed":
		f.DeployedOnly = !f.DeployedOnly
		return filter()
	case "fixable":
		f.FixableOnly = !f.FixableOnly
		return filter()
	case "epss":
		if len(args) != 1 {
			return Command{}, fmt.Errorf("usage: :epss 0.1")
		}
		v, err := strconv.ParseFloat(args[0], 64)
		if err != nil || v < 0 || v > 1 {
			return Command{}, fmt.Errorf("epss must be between 0 and 1")
		}
		f.MinEpss = v
		return filter()
	case "search", "s":
		f.Search = rest
		return filter()
	case "sort":
		if len(args) != 1 || !slices.Contains(api.SortKeys, args[0]) {
			return Command{}, fmt.Errorf("sort by one of: %s", strings.Join(api.SortKeys, ", "))
		}
		f.SortBy = args[0]
		return filter()
	case "clear", "noh":
		return Command{Name: cmdFilter, Filters: DefaultFilters()}, nil
	case "ns", "namespace":
		return Command{Name: cmdNs, Arg: rest}, nil
	case "mark":
		if len(args) != 1 {
			return Command{}, fmt.Errorf("usage: :mark open|triaged|accepted|fp|resolved")
		}
		s, ok := statusAliases[strings.ToLower(args[0])]
		if !ok {
			return Command{}, fmt.Errorf("unknown status %q", args[0])
		}
		return Command{Name: cmdMark, Arg: s}, nil
	case "new":
		date := time.Now().Format(time.DateOnly)
		if rest != "" {
			if _, err := time.Parse(time.DateOnly, rest); err != nil {
				return Command{}, fmt.Errorf("usage: :new [YYYY-MM-DD]")
			}
			date = rest
		}
		return Command{Name: cmdNewSession, Arg: date}, nil
	case "start":
		return Command{Name: cmdStartSession}, nil
	case "complete", "complete!":
		return Command{Name: cmdCompleteSession, Arg: strings.TrimPrefix(name, "complete")}, nil
	case "cancel":
		return Command{Name: cmdCancelSession}, nil
	case "comment", "c":
		if rest == "" {
			return Command{}, fmt.Errorf("usage: :comment text")
		}
		return Command{Name: cmdComment, Arg: rest}, nil
	}
	return Command{}, fmt.Errorf("unknown command %q", name)
}

func splitList(args []string) []string {
	var out []string
	for _, a := range args {
		for _, p := range strings.Split(a, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}
