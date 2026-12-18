package api

import (
	"context"
	"fmt"
	"net/http"
)

const (
	SessionPreparing = "PREPARING"
	SessionActive    = "ACTIVE"
	SessionCompleted = "COMPLETED"
	SessionCancelled = "CANCELLED"

	DecisionRemediate     = "needs_remediation"
	DecisionAcceptedRisk  = "accepted_risk"
	DecisionFalsePositive = "false_positive"
)

var PriorityFlags = []string{"low", "medium", "high"}

var RemediationPriorities = []string{"critical", "high", "medium", "low"}

type Session struct {
	ID                int64  `json:"id"`
	SessionDate       string `json:"session_date"`
	Status            string `json:"status"`
	PrepLead          string `json:"prep_lead"`
	PreparationsCount int    `json:"preparations_count"`
	DecisionsCount    int    `json:"decisions_count"`
}

type Preparation struct {
	ID              int64  `json:"id"`
	VulnerabilityID int64  `json:"vulnerability_id"`
	PrepNotes       string `json:"prep_notes"`
	PriorityFlag    string `json:"priority_flag"`
	PrepBy          string `json:"prep_by"`
	CveID           string `json:"cve_id"`
	PackageName     string `json:"package_name"`
	PackageVersion  string `json:"package_version"`
	Severity        string `json:"severity"`
	Title           string `json:"title"`
}

type Decision struct {
	ID              int64  `json:"id"`
	VulnerabilityID int64  `json:"vulnerability_id"`
	Status          string `json:"status"`
	Notes           string `json:"notes"`
	DecidedBy       string `json:"decided_by"`
	AssignedTo      string `json:"assigned_to"`
	TargetDate      string `json:"target_date"`
	Priority        string `json:"priority"`
}

type NewDecision struct {
	SessionID       int64  `json:"session_id"`
	VulnerabilityID int64  `json:"vulnerability_id"`
	Status          string `json:"status"`
	Notes           string `json:"notes,omitempty"`
	DecidedBy       string `json:"decided_by"`
	AssignedTo      string `json:"assigned_to,omitempty"`
	TargetDate      string `json:"target_date,omitempty"`
	Priority        string `json:"priority,omitempty"`
}

func (c *Client) Sessions(ctx context.Context) ([]Session, error) {
	var out []Session
	return out, c.do(ctx, http.MethodGet, "/triage/sessions", nil, nil, &out)
}

func (c *Client) CreateSession(ctx context.Context, date, lead string) (Session, error) {
	var out Session
	body := map[string]any{"session_date": date, "prep_lead": lead}
	return out, c.do(ctx, http.MethodPost, "/triage/sessions", nil, body, &out)
}

func (c *Client) SetSessionStatus(ctx context.Context, id int64, status, user string) error {
	body := map[string]any{"status": status, "user": user}
	return c.do(ctx, http.MethodPatch, fmt.Sprintf("/triage/sessions/%d/status", id), nil, body, nil)
}

func (c *Client) Preparations(ctx context.Context, sessionID int64) ([]Preparation, error) {
	var out []Preparation
	return out, c.do(ctx, http.MethodGet, fmt.Sprintf("/triage/sessions/%d/preparations", sessionID), nil, nil, &out)
}

func (c *Client) AddPreparation(ctx context.Context, sessionID, vulnID int64, by string) error {
	body := map[string]any{"session_id": sessionID, "vulnerability_id": vulnID, "prep_by": by}
	return c.do(ctx, http.MethodPost, "/triage/preparations", nil, body, nil)
}

// empty fields are left unchanged by the API
func (c *Client) UpdatePreparation(ctx context.Context, id int64, notes, flag string) error {
	body := map[string]any{}
	if notes != "" {
		body["prep_notes"] = notes
	}
	if flag != "" {
		body["priority_flag"] = flag
	}
	return c.do(ctx, http.MethodPatch, fmt.Sprintf("/triage/preparations/%d", id), nil, body, nil)
}

func (c *Client) DeletePreparation(ctx context.Context, id int64) error {
	return c.do(ctx, http.MethodDelete, fmt.Sprintf("/triage/preparations/%d", id), nil, nil, nil)
}

func (c *Client) Decisions(ctx context.Context, sessionID int64) ([]Decision, error) {
	var out []Decision
	return out, c.do(ctx, http.MethodGet, fmt.Sprintf("/triage/sessions/%d/decisions", sessionID), nil, nil, &out)
}

func (c *Client) CreateDecision(ctx context.Context, d NewDecision) error {
	return c.do(ctx, http.MethodPost, "/triage/decisions", nil, d, nil)
}
