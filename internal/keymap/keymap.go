package keymap

import "strings"

type Action string

const (
	Up           Action = "cursor.up"
	Down         Action = "cursor.down"
	Top          Action = "cursor.top"
	Bottom       Action = "cursor.bottom"
	HalfPageDown Action = "cursor.half_page_down"
	HalfPageUp   Action = "cursor.half_page_up"
	FocusLeft    Action = "panel.focus_left"
	FocusRight   Action = "panel.focus_right"
	SwapFocus    Action = "panel.swap_focus"
	Open         Action = "item.open"
	Back         Action = "item.back"
	NextP0       Action = "finding.next_p0"
	PrevP0       Action = "finding.prev_p0"

	Search      Action = "filter.search"
	NextMatch   Action = "filter.next_match"
	PrevMatch   Action = "filter.prev_match"
	CommandLine Action = "command.line"

	SetStatus Action = "triage.status"
	Comment   Action = "triage.comment"
	Tag       Action = "tag.toggle"
	Visual    Action = "tag.visual"
	TagAll    Action = "tag.all"
	Untag     Action = "tag.clear"

	ToggleKev      Action = "filter.kev"
	ToggleDeployed Action = "filter.deployed"
	ToggleFixable  Action = "filter.fixable"
	ToggleOpenOnly Action = "filter.open_only"
	ClearFilters   Action = "filter.clear"

	SortPriority Action = "sort.priority"
	SortSeverity Action = "sort.severity"
	SortEpss     Action = "sort.epss"
	SortLastSeen Action = "sort.last_seen"

	TriageScreen Action = "triage.screen"
	PrepAdd      Action = "triage.prep_add"
	PrepRemove   Action = "triage.prep_remove"
	PrepFlag     Action = "triage.prep_flag"

	YankCve Action = "yank.cve"
	YankPkg Action = "yank.package"
	Refresh Action = "app.refresh"
	Log     Action = "app.log"
	Help    Action = "app.help"
	Quit    Action = "app.quit"
	ForceQ  Action = "app.force_quit"
)

// Bubble Tea reports space as " "; the UI maps it to this name
const Leader = "space"

type Binding struct {
	// space-separated sequence, e.g. "g g"
	Keys   []string
	Action Action
	Desc   string
}

type Group struct {
	Prefix string
	Name   string
}

var Groups = []Group{
	{"f", "filter"},
	{"o", "order"},
	{"y", "yank"},
}

var Bindings = []Binding{
	{[]string{"j", "down"}, Down, "down"},
	{[]string{"k", "up"}, Up, "up"},
	{[]string{"g g", "home"}, Top, "top"},
	{[]string{"G", "end"}, Bottom, "bottom"},
	{[]string{"ctrl+d", "pgdown"}, HalfPageDown, "half page down"},
	{[]string{"ctrl+u", "pgup"}, HalfPageUp, "half page up"},
	{[]string{"h", "left"}, FocusLeft, "focus left panel"},
	{[]string{"l", "right"}, FocusRight, "focus right panel"},
	{[]string{"tab"}, SwapFocus, "switch panel"},
	{[]string{"enter"}, Open, "open"},
	{[]string{"esc", "q"}, Back, "close / back"},
	{[]string{"] p"}, NextP0, "next P0"},
	{[]string{"[ p"}, PrevP0, "previous P0"},

	{[]string{"/"}, Search, "search"},
	{[]string{"n"}, NextMatch, "next match"},
	{[]string{"N"}, PrevMatch, "previous match"},
	{[]string{":"}, CommandLine, "command line"},

	{[]string{"s"}, SetStatus, "set status"},
	{[]string{"c"}, Comment, "comment"},
	{[]string{"t", "insert"}, Tag, "tag / untag"},
	{[]string{"V"}, Visual, "visual tag range"},
	{[]string{"*"}, TagAll, "tag all loaded"},
	{[]string{"u"}, Untag, "untag all"},

	{[]string{"space t"}, TriageScreen, "triage sessions"},
	{[]string{"a"}, PrepAdd, "add to session in preparation"},
	{[]string{"p"}, PrepFlag, "cycle prep priority flag"},
	{[]string{"d d"}, PrepRemove, "remove from session"},

	{[]string{"space f k"}, ToggleKev, "KEV only"},
	{[]string{"space f d"}, ToggleDeployed, "running only"},
	{[]string{"space f x"}, ToggleFixable, "fixable only"},
	{[]string{"space f o"}, ToggleOpenOnly, "open + triaged only"},
	{[]string{"space f c"}, ClearFilters, "clear filters"},

	{[]string{"space o p"}, SortPriority, "by priority"},
	{[]string{"space o s"}, SortSeverity, "by severity"},
	{[]string{"space o e"}, SortEpss, "by EPSS"},
	{[]string{"space o l"}, SortLastSeen, "by last seen"},

	{[]string{"space y c"}, YankCve, "CVE id"},
	{[]string{"space y p"}, YankPkg, "package@version"},
	{[]string{"space r"}, Refresh, "refresh"},
	{[]string{"space l"}, Log, "message log"},
	{[]string{"space ?", "?"}, Help, "help"},
	{[]string{"space q"}, Quit, "quit"},
	{[]string{"ctrl+c"}, ForceQ, "quit"},
}

type Match int

const (
	None    Match = iota // no binding starts with the sequence
	Partial              // a longer binding starts with it: wait for more keys
	Full                 // exactly one binding
)

func Lookup(seq []string) (Action, Match) {
	s := join(seq)
	partial := false
	for _, b := range Bindings {
		for _, k := range b.Keys {
			if k == s {
				return b.Action, Full
			}
			if strings.HasPrefix(k, s+" ") {
				partial = true
			}
		}
	}
	if partial {
		return "", Partial
	}
	return "", None
}

type Continuation struct {
	Key  string
	Desc string
}

func Continuations(seq []string) []Continuation {
	prefix := join(seq) + " "
	var out []Continuation
	seen := map[string]bool{}
	for _, b := range Bindings {
		for _, k := range b.Keys {
			if !strings.HasPrefix(k, prefix) {
				continue
			}
			rest := strings.Split(strings.TrimPrefix(k, prefix), " ")
			next := rest[0]
			if seen[next] {
				continue
			}
			seen[next] = true
			desc := b.Desc
			if len(rest) > 1 {
				desc = groupName(join(append(append([]string{}, seq...), next))) + "…"
			}
			out = append(out, Continuation{Key: next, Desc: desc})
		}
	}
	return out
}

func groupName(seq string) string {
	for _, g := range Groups {
		if seq == Leader+" "+g.Prefix {
			return g.Name
		}
	}
	return "more"
}

func Display(keys string) string {
	parts := strings.Split(keys, " ")
	for i, p := range parts {
		if p == Leader {
			parts[i] = "␣"
		}
	}
	return strings.Join(parts, " ")
}

func join(seq []string) string { return strings.Join(seq, " ") }
