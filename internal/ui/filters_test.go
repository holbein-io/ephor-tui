package ui

import (
	"slices"
	"testing"
)

func TestParseFilterCommands(t *testing.T) {
	base := DefaultFilters()

	cmd, err := ParseCommand(":sev crit, h", base)
	if err != nil || !slices.Equal(cmd.Filters.Severity, []string{"CRITICAL", "HIGH"}) {
		t.Errorf("sev: %+v %v", cmd, err)
	}

	cmd, _ = ParseCommand(":status all", base)
	if cmd.Filters.Status != nil {
		t.Errorf("status all: %v", cmd.Filters.Status)
	}

	cmd, _ = ParseCommand(":status fp,accepted", base)
	if !slices.Equal(cmd.Filters.Status, []string{"false_positive", "accepted_risk"}) {
		t.Errorf("status: %v", cmd.Filters.Status)
	}

	cmd, _ = ParseCommand(":kev", base)
	if !cmd.Filters.KevOnly {
		t.Error("kev not toggled on")
	}
	cmd, _ = ParseCommand(":kev", cmd.Filters)
	if cmd.Filters.KevOnly {
		t.Error("kev not toggled off")
	}

	cmd, _ = ParseCommand(":search xz utils", base)
	if cmd.Filters.Search != "xz utils" {
		t.Errorf("search = %q", cmd.Filters.Search)
	}

	cmd, _ = ParseCommand(":clear", cmd.Filters)
	if cmd.Filters.Search != "" || cmd.Filters.SortBy != "priority" {
		t.Errorf("clear: %+v", cmd.Filters)
	}
}

func TestParseActionCommands(t *testing.T) {
	cmd, err := ParseCommand(":mark fp", DefaultFilters())
	if err != nil || cmd.Name != cmdMark || cmd.Arg != "false_positive" {
		t.Errorf("mark: %+v %v", cmd, err)
	}
	cmd, _ = ParseCommand(":comment mitigated by netpol", DefaultFilters())
	if cmd.Name != cmdComment || cmd.Arg != "mitigated by netpol" {
		t.Errorf("comment: %+v", cmd)
	}
}

func TestParseErrors(t *testing.T) {
	for _, line := range []string{":", ":sev x", ":epss 2", ":sort nope", ":mark", ":bogus"} {
		if _, err := ParseCommand(line, DefaultFilters()); err == nil {
			t.Errorf("%q: expected error", line)
		}
	}
}
