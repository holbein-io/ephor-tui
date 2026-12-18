package ui

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"ephor-tui/internal/api"
	"ephor-tui/internal/keymap"
)

const defaultDueDays = 30

type triageState struct {
	sessions []api.Session
	sCursor  int
	sOffset  int
	selID    int64

	itemsFor  int64
	preps     []api.Preparation
	decisions map[int64]api.Decision
	pCursor   int
	pOffset   int

	// move the card on once the decision is reloaded
	advance bool
	draft   *decisionDraft

	adding     int64
	members    map[int64]bool
	membersFor int64
}

type decisionDraft struct {
	status   string
	assignee string
	due      string
	priority string
}

type sessionsMsg struct {
	items []api.Session
	err   error
}

type triageItemsMsg struct {
	session   int64
	preps     []api.Preparation
	decisions []api.Decision
	err       error
}

type triageActionMsg struct {
	text     string
	err      error
	findings bool
	advance  bool
	created  int64
}

type membersMsg struct {
	session int64
	ids     map[int64]bool
	err     error
}

func (t triageState) selected() *api.Session {
	if t.sCursor < 0 || t.sCursor >= len(t.sessions) {
		return nil
	}
	return &t.sessions[t.sCursor]
}

func (t triageState) target() *api.Session {
	for i := range t.sessions {
		if t.sessions[i].ID == t.adding && t.sessions[i].Status == api.SessionPreparing {
			return &t.sessions[i]
		}
	}
	if s := t.selected(); s != nil && s.Status == api.SessionPreparing {
		return s
	}
	for i := range t.sessions {
		if t.sessions[i].Status == api.SessionPreparing {
			return &t.sessions[i]
		}
	}
	return nil
}

func (t triageState) addingTo() *api.Session {
	if t.adding == 0 {
		return nil
	}
	return t.target()
}

func (t triageState) inTarget(id int64) bool {
	s := t.target()
	return s != nil && t.membersFor == s.ID && t.members[id]
}

func (t triageState) currentPrep() *api.Preparation {
	if t.pCursor < 0 || t.pCursor >= len(t.preps) {
		return nil
	}
	return &t.preps[t.pCursor]
}

func (t triageState) decided(p api.Preparation) bool {
	_, ok := t.decisions[p.VulnerabilityID]
	return ok
}

func (t triageState) nextUndecided(from int) int {
	for i := 0; i < len(t.preps); i++ {
		idx := (from + i) % len(t.preps)
		if !t.decided(t.preps[idx]) {
			return idx
		}
	}
	return -1
}

func (t triageState) pending() int {
	n := 0
	for _, p := range t.preps {
		if !t.decided(p) {
			n++
		}
	}
	return n
}

func (m Model) loadSessions() tea.Cmd {
	c := m.client
	return func() tea.Msg {
		items, err := c.Sessions(context.Background())
		return sessionsMsg{items: items, err: err}
	}
}

func (m Model) loadTriageItems(id int64) tea.Cmd {
	c := m.client
	return func() tea.Msg {
		ctx := context.Background()
		preps, err := c.Preparations(ctx, id)
		if err != nil {
			return triageItemsMsg{session: id, err: err}
		}
		decisions, err := c.Decisions(ctx, id)
		return triageItemsMsg{session: id, preps: preps, decisions: decisions, err: err}
	}
}

func (m Model) loadMembers() tea.Cmd {
	s := m.tri.target()
	if s == nil {
		return nil
	}
	c, id := m.client, s.ID
	return func() tea.Msg {
		preps, err := c.Preparations(context.Background(), id)
		ids := map[int64]bool{}
		for _, p := range preps {
			ids[p.VulnerabilityID] = true
		}
		return membersMsg{session: id, ids: ids, err: err}
	}
}

func (m Model) onMembers(msg membersMsg) (tea.Model, tea.Cmd) {
	if msg.err != nil {
		m.flash(msg.err)
		return m, nil
	}
	m.tri.members, m.tri.membersFor = msg.ids, msg.session
	return m, nil
}

func (m *Model) startAdding(id int64) tea.Cmd {
	m.tri.adding = id
	m.screen, m.focus = screenFindings, focusFindings
	return m.loadMembers()
}

func (m *Model) stopAdding() tea.Cmd {
	m.tri.selID, m.tri.adding = m.tri.adding, 0
	m.screen, m.focus = screenTriage, focusFindings
	return m.loadSessions()
}

func (m Model) triageCall(text string, findings, advance bool, call func(context.Context, *api.Client) error) tea.Cmd {
	c := m.client
	return func() tea.Msg {
		if err := call(context.Background(), c); err != nil {
			return triageActionMsg{err: err}
		}
		return triageActionMsg{text: text, findings: findings, advance: advance}
	}
}

func (m Model) createSession(date string) tea.Cmd {
	c, user := m.client, m.user
	return func() tea.Msg {
		s, err := c.CreateSession(context.Background(), date, user)
		if err != nil {
			return triageActionMsg{err: err}
		}
		return triageActionMsg{text: "session " + s.SessionDate + " created", created: s.ID}
	}
}

// the API accepts duplicates, so skip findings already in the session
func (m Model) addPreparations(s api.Session, ids []int64) tea.Cmd {
	c, user := m.client, m.user
	return func() tea.Msg {
		ctx := context.Background()
		existing, err := c.Preparations(ctx, s.ID)
		if err != nil {
			return triageActionMsg{err: err}
		}
		have := map[int64]bool{}
		for _, p := range existing {
			have[p.VulnerabilityID] = true
		}
		added := 0
		for _, id := range ids {
			if have[id] {
				continue
			}
			if err := c.AddPreparation(ctx, s.ID, id, user); err != nil {
				return triageActionMsg{err: fmt.Errorf("after %d added: %w", added, err)}
			}
			added++
		}
		text := fmt.Sprintf("%d added to session %s", added, s.SessionDate)
		if skipped := len(ids) - added; skipped > 0 {
			text += fmt.Sprintf(" (%d already in it)", skipped)
		}
		return triageActionMsg{text: text}
	}
}

func (m Model) onSessions(msg sessionsMsg) (tea.Model, tea.Cmd) {
	if msg.err != nil {
		m.flash(msg.err)
		return m, nil
	}
	items := msg.items
	slices.SortStableFunc(items, func(a, b api.Session) int {
		if c := strings.Compare(b.SessionDate, a.SessionDate); c != 0 {
			return c
		}
		return int(b.ID - a.ID)
	})
	m.tri.sessions = items
	m.tri.sCursor = 0
	for i, s := range items {
		if s.ID == m.tri.selID {
			m.tri.sCursor = i
		}
	}
	m.clampAll()
	return m, tea.Batch(m.syncTriageItems(true), m.loadMembers())
}

func (m *Model) syncTriageItems(force bool) tea.Cmd {
	s := m.tri.selected()
	if s == nil {
		m.tri.selID, m.tri.itemsFor, m.tri.preps = 0, 0, nil
		return nil
	}
	if s.ID != m.tri.selID {
		m.tri.pCursor, m.tri.pOffset = 0, 0
	}
	m.tri.selID = s.ID
	if !force && m.tri.itemsFor == s.ID {
		return nil
	}
	return m.loadTriageItems(s.ID)
}

func (m Model) onTriageItems(msg triageItemsMsg) (tea.Model, tea.Cmd) {
	if msg.session != m.tri.selID {
		return m, nil
	}
	if msg.err != nil {
		m.flash(msg.err)
		return m, nil
	}
	var keep int64
	if p := m.tri.currentPrep(); p != nil && m.tri.itemsFor == msg.session {
		keep = p.ID
	}
	// the API returns preparations in no stable order
	slices.SortFunc(msg.preps, func(a, b api.Preparation) int { return cmp.Compare(a.ID, b.ID) })
	m.tri.itemsFor = msg.session
	m.tri.preps = msg.preps
	for i, p := range msg.preps {
		if p.ID == keep {
			m.tri.pCursor = i
		}
	}
	m.tri.decisions = map[int64]api.Decision{}
	for _, d := range msg.decisions {
		m.tri.decisions[d.VulnerabilityID] = d
	}
	m.clampAll()
	if !m.tri.advance || m.overlay != overlayDecision {
		return m, nil
	}
	m.tri.advance = false
	next := m.tri.nextUndecided(m.tri.pCursor)
	if next < 0 {
		m.overlay, m.detail = overlayNone, nil
		m.say("all findings decided — :complete closes the session")
		return m, nil
	}
	m.tri.pCursor = next
	m.clampAll()
	return m, m.openCard()
}

func (m Model) onTriageAction(msg triageActionMsg) (tea.Model, tea.Cmd) {
	if msg.err != nil {
		m.flash(msg.err)
		return m, nil
	}
	m.say(msg.text)
	if msg.created != 0 {
		m.tri.selID, m.tri.adding = msg.created, msg.created
		m.screen, m.focus = screenFindings, focusFindings
	}
	m.tri.advance = msg.advance
	cmds := []tea.Cmd{m.loadSessions()}
	if msg.findings {
		cmds = append(cmds, m.reload(), m.loadNamespaces())
	}
	return m, tea.Batch(cmds...)
}

func (m *Model) openCard() tea.Cmd {
	p := m.tri.currentPrep()
	if p == nil {
		return nil
	}
	m.overlay = overlayDecision
	m.detail = &detailState{id: p.VulnerabilityID}
	return m.loadDetail(p.VulnerabilityID)
}

func (m Model) updateTriage(a keymap.Action) (tea.Model, tea.Cmd) {
	s, p := m.tri.selected(), m.tri.currentPrep()
	if a == keymap.PrepAdd {
		switch {
		case s == nil:
			m.flash(fmt.Errorf("no session — :new creates one"))
		case s.Status != api.SessionPreparing:
			m.flash(fmt.Errorf("findings can only be added while the session is preparing"))
		default:
			return m, m.startAdding(s.ID)
		}
		return m, nil
	}
	if m.focus == focusNs {
		prev := m.tri.sCursor
		switch a {
		case keymap.Down:
			m.tri.sCursor++
		case keymap.Up:
			m.tri.sCursor--
		case keymap.Top:
			m.tri.sCursor = 0
		case keymap.Bottom:
			m.tri.sCursor = len(m.tri.sessions) - 1
		case keymap.Open:
			m.focus = focusFindings
		}
		m.clampAll()
		if m.tri.sCursor != prev {
			return m, m.syncTriageItems(false)
		}
		return m, nil
	}

	switch a {
	case keymap.Down:
		m.tri.pCursor++
	case keymap.Up:
		m.tri.pCursor--
	case keymap.Top:
		m.tri.pCursor = 0
	case keymap.Bottom:
		m.tri.pCursor = len(m.tri.preps) - 1
	case keymap.HalfPageDown:
		m.tri.pCursor += m.bodyHeight() / 2
	case keymap.HalfPageUp:
		m.tri.pCursor -= m.bodyHeight() / 2
	case keymap.Open:
		if p == nil {
			break
		}
		if s.Status == api.SessionActive && !m.tri.decided(*p) {
			return m, m.openCard()
		}
		m.overlay = overlayDetail
		m.detail = &detailState{id: p.VulnerabilityID}
		return m, m.loadDetail(p.VulnerabilityID)
	case keymap.PrepFlag:
		if p == nil || !editablePrep(s) {
			break
		}
		id, flag := p.ID, nextFlag(p.PriorityFlag)
		return m, m.triageCall(p.CveID+" flagged "+flag, false, false, func(ctx context.Context, c *api.Client) error {
			return c.UpdatePreparation(ctx, id, "", flag)
		})
	case keymap.Comment:
		if p != nil && editablePrep(s) {
			return m, m.startInput(inputPrepNote, "prep note: ", p.PrepNotes)
		}
	case keymap.PrepRemove:
		if p == nil {
			break
		}
		if s.Status != api.SessionPreparing {
			m.flash(fmt.Errorf("findings can only be removed while the session is preparing"))
			break
		}
		id := p.ID
		return m, m.triageCall(p.CveID+" removed", false, false, func(ctx context.Context, c *api.Client) error {
			return c.DeletePreparation(ctx, id)
		})
	case keymap.YankCve:
		if p != nil {
			return m, yank(p.CveID)
		}
	}
	m.clampAll()
	return m, nil
}

func editablePrep(s *api.Session) bool {
	return s != nil && (s.Status == api.SessionPreparing || s.Status == api.SessionActive)
}

func nextFlag(f string) string {
	i := slices.Index(api.PriorityFlags, f)
	return api.PriorityFlags[(i+1)%len(api.PriorityFlags)]
}

func (m Model) addToSession() (tea.Model, tea.Cmd) {
	s := m.tri.target()
	if s == nil {
		m.flash(fmt.Errorf("no session in preparation — :new creates one"))
		return m, nil
	}
	ids := m.selection()
	if len(ids) == 0 {
		return m, nil
	}
	m.visual = false
	m.tagged = map[int64]bool{}
	return m, m.addPreparations(*s, ids)
}

func (m Model) updateCard(a keymap.Action, key string) (tea.Model, tea.Cmd, bool) {
	switch a {
	case keymap.FocusRight, keymap.FocusLeft:
		dir := 1
		if a == keymap.FocusLeft {
			dir = -1
		}
		n := len(m.tri.preps)
		for i := 1; i < n; i++ {
			idx := ((m.tri.pCursor+dir*i)%n + n) % n
			if !m.tri.decided(m.tri.preps[idx]) {
				m.tri.pCursor = idx
				m.clampAll()
				return m, m.openCard(), true
			}
		}
		return m, nil, true
	case keymap.SetStatus:
		return m, nil, true
	}
	return m.updateDetail(a, key)
}

func (m Model) startDecision(status string) (tea.Model, tea.Cmd) {
	p := m.tri.currentPrep()
	if p == nil {
		return m, nil
	}
	m.tri.draft = &decisionDraft{status: status}
	if status == api.DecisionRemediate {
		return m, m.startInput(inputAssignee, "assignee: ", m.user)
	}
	return m, m.startInput(inputDecisionNote, decisionLabel(status)+" note: ", "")
}

func defaultPriority(flag string) string {
	if slices.Contains(api.RemediationPriorities, flag) {
		return flag
	}
	return "medium"
}

func (m Model) submitDecisionInput(kind inputKind, value string) (tea.Model, tea.Cmd) {
	d, p := m.tri.draft, m.tri.currentPrep()
	if d == nil || p == nil {
		return m, nil
	}
	value = strings.TrimSpace(value)
	switch kind {
	case inputAssignee:
		if value == "" {
			return m, m.startInput(inputAssignee, "assignee (required): ", m.user)
		}
		d.assignee = value
		due := time.Now().AddDate(0, 0, defaultDueDays).Format(time.DateOnly)
		return m, m.startInput(inputDue, "target date: ", due)
	case inputDue:
		if _, err := time.Parse(time.DateOnly, value); err != nil {
			return m, m.startInput(inputDue, "target date (YYYY-MM-DD): ", value)
		}
		d.due = value
		prompt := "priority (" + strings.Join(api.RemediationPriorities, "/") + "): "
		return m, m.startInput(inputPriority, prompt, defaultPriority(p.PriorityFlag))
	case inputPriority:
		if !slices.Contains(api.RemediationPriorities, value) {
			return m, m.startInput(inputPriority, m.input.Prompt, value)
		}
		d.priority = value
		return m, m.startInput(inputDecisionNote, "remediation note: ", "")
	case inputDecisionNote:
		m.tri.draft = nil
		req := api.NewDecision{
			SessionID:       m.tri.selID,
			VulnerabilityID: p.VulnerabilityID,
			Status:          d.status,
			Notes:           value,
			DecidedBy:       m.user,
			AssignedTo:      d.assignee,
			TargetDate:      d.due,
			Priority:        d.priority,
		}
		text := p.CveID + " → " + decisionLabel(d.status)
		return m, m.triageCall(text, true, true, func(ctx context.Context, c *api.Client) error {
			return c.CreateDecision(ctx, req)
		})
	}
	return m, nil
}

func decisionLabel(status string) string {
	switch status {
	case api.DecisionRemediate:
		return "remediate"
	case api.DecisionAcceptedRisk:
		return "accepted risk"
	case api.DecisionFalsePositive:
		return "false positive"
	}
	return status
}

var decisionKeys = map[string]string{
	"r": api.DecisionRemediate,
	"a": api.DecisionAcceptedRisk,
	"f": api.DecisionFalsePositive,
}

func (m Model) sessionCommand(c Command) (tea.Model, tea.Cmd) {
	if c.Name == cmdNewSession {
		return m, m.createSession(c.Arg)
	}
	s := m.tri.selected()
	if m.screen != screenTriage || s == nil {
		m.flash(fmt.Errorf("select a session on the triage screen (␣t) first"))
		return m, nil
	}
	var target string
	switch c.Name {
	case cmdStartSession:
		if s.Status != api.SessionPreparing {
			m.flash(fmt.Errorf("only a preparing session can be started"))
			return m, nil
		}
		if s.PreparationsCount == 0 {
			m.flash(fmt.Errorf("session has no findings — a picks findings to add"))
			return m, nil
		}
		target = api.SessionActive
	case cmdCompleteSession:
		if s.Status != api.SessionActive {
			m.flash(fmt.Errorf("only an active session can be completed"))
			return m, nil
		}
		if n := m.tri.pending(); n > 0 && c.Arg != "!" {
			m.flash(fmt.Errorf("%d finding(s) undecided — :complete! to close anyway", n))
			return m, nil
		}
		target = api.SessionCompleted
	case cmdCancelSession:
		if s.Status != api.SessionPreparing && s.Status != api.SessionActive {
			m.flash(fmt.Errorf("session is already closed"))
			return m, nil
		}
		target = api.SessionCancelled
	}
	id, user := s.ID, m.user
	text := "session " + s.SessionDate + " → " + strings.ToLower(target)
	return m, m.triageCall(text, false, false, func(ctx context.Context, c *api.Client) error {
		return c.SetSessionStatus(ctx, id, target, user)
	})
}
