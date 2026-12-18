package ui

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/aymanbagabas/go-osc52/v2"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"ephor-tui/internal/api"
	"ephor-tui/internal/keymap"
)

const (
	pageSize       = 200
	prefetchMargin = 30
	// debounce namespace scrolling
	nsSettleDelay = 150 * time.Millisecond
)

type focus int

const (
	focusNs focus = iota
	focusFindings
)

type overlayKind int

const (
	overlayNone overlayKind = iota
	overlayHelp
	overlayDetail
	overlayStatus
	overlayDecision
	overlayLog
	overlayLogEntry
)

type screenKind int

const (
	screenFindings screenKind = iota
	screenTriage
)

type inputKind int

const (
	inputNone inputKind = iota
	inputCommand
	inputFind
	inputComment
	inputPrepNote
	inputAssignee
	inputDue
	inputPriority
	inputDecisionNote
)

const allNamespaces = ""

type Model struct {
	client *api.Client
	server string
	user   string

	width, height int
	focus         focus
	screen        screenKind

	namespaces []api.NamespacePriority
	nsCursor   int
	nsOffset   int
	nsGen      int

	filters   Filters
	findings  []api.Vulnerability
	total     int64
	page      int
	hasNext   bool
	loading   bool
	reqID     int
	fCursor   int
	fOffset   int
	tagged    map[int64]bool
	visual    bool
	visualPin int

	tri triageState
	log logState

	seq []string

	overlay      overlayKind
	helpScroll   int
	helpReturn   overlayKind
	detail       *detailState
	statusCursor int

	input     textinput.Model
	inputKind inputKind
	lastFind  string

	msg    string
	msgErr bool
}

type detailState struct {
	id       int64
	vuln     *api.VulnerabilityDetail
	comments []api.Comment
	scroll   int
	err      error
}

func New(client *api.Client, server string) Model {
	ti := textinput.New()
	ti.CharLimit = 2000
	return Model{
		client:  client,
		server:  server,
		filters: DefaultFilters(),
		tagged:  map[int64]bool{},
		input:   ti,
		loading: true,
		reqID:   1,
	}
}

type meMsg struct{ user string }
type namespacesMsg struct {
	items []api.NamespacePriority
	err   error
}
type findingsMsg struct {
	reqID int
	page  api.VulnerabilityPage
	err   error
}
type detailMsg struct {
	id       int64
	vuln     api.VulnerabilityDetail
	comments []api.Comment
	err      error
}
type actionMsg struct {
	text   string
	err    error
	reload bool
}
type nsSettledMsg struct{ gen int }

func (m Model) Init() tea.Cmd {
	// value receiver can't bump reqID, so New starts at 1
	return tea.Batch(m.loadMe(), m.loadNamespaces(), m.fetchFindings(1), m.loadSessions())
}

func (m Model) loadMe() tea.Cmd {
	c := m.client
	return func() tea.Msg {
		me, err := c.Me(context.Background())
		if err != nil || !me.Authenticated || me.User == nil {
			return meMsg{user: "anonymous"}
		}
		return meMsg{user: me.User.Username}
	}
}

func (m Model) loadNamespaces() tea.Cmd {
	c := m.client
	return func() tea.Msg {
		items, err := c.NamespacePriority(context.Background())
		return namespacesMsg{items: items, err: err}
	}
}

func (m *Model) loadFindings(page int) tea.Cmd {
	m.reqID++
	m.loading = true
	return m.fetchFindings(page)
}

func (m Model) fetchFindings(page int) tea.Cmd {
	id, c := m.reqID, m.client
	q := m.filters.Query(m.namespace(), page, pageSize)
	return func() tea.Msg {
		p, err := c.Vulnerabilities(context.Background(), q)
		return findingsMsg{reqID: id, page: p, err: err}
	}
}

func (m Model) loadDetail(id int64) tea.Cmd {
	c := m.client
	return func() tea.Msg {
		ctx := context.Background()
		v, err := c.Vulnerability(ctx, id)
		if err != nil {
			return detailMsg{id: id, err: err}
		}
		comments, err := c.Comments(ctx, id)
		return detailMsg{id: id, vuln: v, comments: comments, err: err}
	}
}

func (m Model) setStatus(ids []int64, status string) tea.Cmd {
	c := m.client
	return func() tea.Msg {
		for i, id := range ids {
			if err := c.UpdateStatus(context.Background(), id, status); err != nil {
				return actionMsg{err: fmt.Errorf("after %d of %d: %w", i, len(ids), err), reload: i > 0}
			}
		}
		return actionMsg{text: fmt.Sprintf("%d finding(s) → %s", len(ids), status), reload: true}
	}
}

func (m Model) addComment(ids []int64, text string) tea.Cmd {
	c := m.client
	return func() tea.Msg {
		for i, id := range ids {
			if err := c.AddComment(context.Background(), id, text); err != nil {
				return actionMsg{err: fmt.Errorf("after %d of %d: %w", i, len(ids), err)}
			}
		}
		return actionMsg{text: fmt.Sprintf("commented on %d finding(s)", len(ids))}
	}
}

// stderr, so OSC 52 doesn't interleave with the renderer
func yank(text string) tea.Cmd {
	return func() tea.Msg {
		if _, err := osc52.New(text).WriteTo(os.Stderr); err != nil {
			return actionMsg{err: err}
		}
		return actionMsg{text: "yanked " + text}
	}
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.clampAll()
		return m, nil

	case meMsg:
		m.user = msg.user
		return m, nil

	case namespacesMsg:
		if msg.err != nil {
			m.flash(msg.err)
			return m, nil
		}
		m.namespaces = msg.items
		m.clampAll()
		return m, nil

	case findingsMsg:
		if msg.reqID != m.reqID {
			return m, nil
		}
		m.loading = false
		if msg.err != nil {
			m.flash(msg.err)
			return m, nil
		}
		if msg.page.Pagination.Page <= 1 {
			m.findings = msg.page.Data
		} else {
			m.findings = append(m.findings, msg.page.Data...)
		}
		m.page = max(1, msg.page.Pagination.Page)
		m.total = msg.page.Pagination.Total
		m.hasNext = msg.page.Pagination.HasNext
		m.clampAll()
		return m, nil

	case detailMsg:
		if m.detail == nil || m.detail.id != msg.id {
			return m, nil
		}
		m.detail.err = msg.err
		if msg.err == nil || msg.vuln.ID != 0 {
			v := msg.vuln
			m.detail.vuln = &v
			m.detail.comments = msg.comments
		}
		return m, nil

	case actionMsg:
		if msg.err != nil {
			m.flash(msg.err)
		} else {
			m.say(msg.text)
		}
		var cmds []tea.Cmd
		if msg.reload {
			m.tagged = map[int64]bool{}
			cmds = append(cmds, m.reload(), m.loadNamespaces())
		}
		if m.detail != nil {
			cmds = append(cmds, m.loadDetail(m.detail.id))
		}
		return m, tea.Batch(cmds...)

	case sessionsMsg:
		return m.onSessions(msg)

	case triageItemsMsg:
		return m.onTriageItems(msg)

	case triageActionMsg:
		return m.onTriageAction(msg)

	case membersMsg:
		return m.onMembers(msg)

	case nsSettledMsg:
		if msg.gen != m.nsGen {
			return m, nil
		}
		m.fCursor, m.fOffset = 0, 0
		m.tagged = map[int64]bool{}
		return m, m.loadFindings(1)

	case tea.KeyMsg:
		if m.inputKind != inputNone {
			return m.updateInput(msg)
		}
		// fast typing can batch several runes into one event
		if msg.Type == tea.KeyRunes && len(msg.Runes) > 1 && !msg.Paste {
			var model tea.Model = m
			var cmds []tea.Cmd
			for _, r := range msg.Runes {
				var cmd tea.Cmd
				model, cmd = model.(Model).handleKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
				cmds = append(cmds, cmd)
			}
			return model, tea.Batch(cmds...)
		}
		return m.handleKey(msg)
	}
	return m, nil
}

func (m *Model) reload() tea.Cmd {
	return m.loadFindings(1)
}

func keyName(msg tea.KeyMsg) string {
	if msg.Type == tea.KeySpace || msg.String() == " " {
		return keymap.Leader
	}
	return msg.String()
}

func (m Model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := keyName(msg)
	// status letters win over the keymap ("t" is also tag)
	if m.overlay == overlayStatus && len(m.seq) == 0 {
		for _, s := range api.Statuses {
			if statusKey(s) == key {
				return m.applyStatus(s)
			}
		}
	}
	if m.overlay == overlayDecision && len(m.seq) == 0 {
		if status, ok := decisionKeys[key]; ok {
			return m.startDecision(status)
		}
	}
	m.seq = append(m.seq, key)
	action, match := keymap.Lookup(m.seq)
	switch match {
	case keymap.Partial:
		return m, nil
	case keymap.None:
		seq := m.seq
		m.seq = nil
		if len(seq) > 1 {
			m.say("no binding for " + keymap.Display(strings.Join(seq, " ")))
		}
		return m, nil
	}
	m.seq = nil
	return m.dispatch(action, key)
}

func (m Model) dispatch(a keymap.Action, key string) (tea.Model, tea.Cmd) {
	if a == keymap.ForceQ {
		return m, tea.Quit
	}
	switch m.overlay {
	case overlayHelp:
		return m.updateHelp(a, key)
	case overlayStatus:
		return m.updateStatusPicker(a)
	case overlayDetail:
		if mm, cmd, ok := m.updateDetail(a, key); ok {
			return mm, cmd
		}
	case overlayLog:
		return m.updateLog(a)
	case overlayLogEntry:
		return m.updateLogEntry(a)
	case overlayDecision:
		if mm, cmd, ok := m.updateCard(a, key); ok {
			return mm, cmd
		}
	}

	switch a {
	case keymap.Quit:
		return m, tea.Quit
	case keymap.Back:
		if m.visual {
			m.visual = false
			return m, nil
		}
		if m.tri.adding != 0 {
			return m, m.stopAdding()
		}
		if key == "q" {
			return m, tea.Quit
		}
		m.msg = ""
		return m, nil
	case keymap.Help:
		m.openHelp()
		return m, nil
	case keymap.Refresh:
		return m, tea.Batch(m.reload(), m.loadNamespaces(), m.loadSessions())
	case keymap.Log:
		m.openLog()
		return m, nil
	case keymap.TriageScreen:
		if m.tri.adding != 0 {
			return m, m.stopAdding()
		}
		if m.screen == screenTriage {
			m.screen = screenFindings
			return m, m.loadMembers()
		}
		m.screen, m.focus = screenTriage, focusNs
		return m, m.loadSessions()
	case keymap.CommandLine:
		return m, m.startInput(inputCommand, ":", "")
	case keymap.Search:
		m.focus = focusFindings
		return m, m.startInput(inputFind, "/", "")
	case keymap.NextMatch:
		m.findNext(m.lastFind, m.fCursor+1, 1)
		return m, nil
	case keymap.PrevMatch:
		m.findNext(m.lastFind, m.fCursor-1, -1)
		return m, nil
	case keymap.FocusLeft:
		m.focus = focusNs
		return m, nil
	case keymap.FocusRight:
		m.focus = focusFindings
		return m, nil
	case keymap.SwapFocus:
		m.focus = 1 - m.focus
		return m, nil
	}

	if m.screen == screenTriage {
		return m.updateTriage(a)
	}

	if f, ok := filterToggle(a, m.filters); ok {
		return m.applyFilters(f)
	}

	if m.focus == focusNs {
		return m.updateNs(a)
	}
	return m.updateFindings(a)
}

func filterToggle(a keymap.Action, f Filters) (Filters, bool) {
	switch a {
	case keymap.ToggleKev:
		f.KevOnly = !f.KevOnly
	case keymap.ToggleDeployed:
		f.DeployedOnly = !f.DeployedOnly
	case keymap.ToggleFixable:
		f.FixableOnly = !f.FixableOnly
	case keymap.ToggleOpenOnly:
		if len(f.Status) == 0 {
			f.Status = append([]string{}, defaultStatuses...)
		} else {
			f.Status = nil
		}
	case keymap.ClearFilters:
		f = DefaultFilters()
	case keymap.SortPriority:
		f.SortBy = "priority"
	case keymap.SortSeverity:
		f.SortBy = "severity"
	case keymap.SortEpss:
		f.SortBy = "epss"
	case keymap.SortLastSeen:
		f.SortBy = "last_seen"
	default:
		return f, false
	}
	return f, true
}

func (m Model) applyFilters(f Filters) (tea.Model, tea.Cmd) {
	m.filters = f
	m.fCursor, m.fOffset = 0, 0
	m.visual = false
	m.tagged = map[int64]bool{}
	return m, m.loadFindings(1)
}

func (m Model) nsCount() int { return len(m.namespaces) + 1 }

func (m Model) namespace() string {
	if m.nsCursor == 0 || m.nsCursor > len(m.namespaces) {
		return allNamespaces
	}
	return m.namespaces[m.nsCursor-1].Namespace
}

func (m Model) updateNs(a keymap.Action) (tea.Model, tea.Cmd) {
	prev := m.nsCursor
	switch a {
	case keymap.Down:
		m.nsCursor++
	case keymap.Up:
		m.nsCursor--
	case keymap.Top:
		m.nsCursor = 0
	case keymap.Bottom:
		m.nsCursor = m.nsCount() - 1
	case keymap.HalfPageDown:
		m.nsCursor += m.bodyHeight() / 2
	case keymap.HalfPageUp:
		m.nsCursor -= m.bodyHeight() / 2
	case keymap.Open:
		m.focus = focusFindings
		return m, nil
	}
	m.clampAll()
	if m.nsCursor != prev {
		m.nsGen++
		gen := m.nsGen
		return m, tea.Tick(nsSettleDelay, func(time.Time) tea.Msg { return nsSettledMsg{gen: gen} })
	}
	return m, nil
}

func (m *Model) jumpToNamespace(name string) tea.Cmd {
	if name == "" || name == "all" {
		m.nsCursor = 0
	} else {
		found := false
		for i, ns := range m.namespaces {
			if ns.Namespace == name {
				m.nsCursor, found = i+1, true
				break
			}
		}
		if !found {
			for i, ns := range m.namespaces {
				if strings.Contains(ns.Namespace, name) {
					m.nsCursor, found = i+1, true
					break
				}
			}
		}
		if !found {
			m.flash(fmt.Errorf("no namespace matching %q", name))
			return nil
		}
	}
	m.clampAll()
	m.fCursor, m.fOffset = 0, 0
	m.tagged = map[int64]bool{}
	return m.loadFindings(1)
}

func (m Model) current() *api.Vulnerability {
	if m.fCursor < 0 || m.fCursor >= len(m.findings) {
		return nil
	}
	return &m.findings[m.fCursor]
}

func (m Model) selection() []int64 {
	if m.visual {
		lo, hi := min(m.visualPin, m.fCursor), max(m.visualPin, m.fCursor)
		var ids []int64
		for i := lo; i <= hi && i < len(m.findings); i++ {
			ids = append(ids, m.findings[i].ID)
		}
		return ids
	}
	if len(m.tagged) > 0 {
		var ids []int64
		for _, f := range m.findings {
			if m.tagged[f.ID] {
				ids = append(ids, f.ID)
			}
		}
		return ids
	}
	if c := m.current(); c != nil {
		return []int64{c.ID}
	}
	return nil
}

func (m Model) updateFindings(a keymap.Action) (tea.Model, tea.Cmd) {
	switch a {
	case keymap.Down:
		m.fCursor++
	case keymap.Up:
		m.fCursor--
	case keymap.Top:
		m.fCursor = 0
	case keymap.Bottom:
		m.fCursor = len(m.findings) - 1
	case keymap.HalfPageDown:
		m.fCursor += m.bodyHeight() / 2
	case keymap.HalfPageUp:
		m.fCursor -= m.bodyHeight() / 2
	case keymap.NextP0:
		m.jumpTier(1)
	case keymap.PrevP0:
		m.jumpTier(-1)
	case keymap.Open:
		if c := m.current(); c != nil {
			m.overlay = overlayDetail
			m.detail = &detailState{id: c.ID}
			return m, m.loadDetail(c.ID)
		}
	case keymap.Tag:
		if m.visual {
			m.commitVisual()
		} else if c := m.current(); c != nil {
			if m.tagged[c.ID] {
				delete(m.tagged, c.ID)
			} else {
				m.tagged[c.ID] = true
			}
			m.fCursor++
		}
	case keymap.Visual:
		if m.visual {
			m.commitVisual()
		} else if len(m.findings) > 0 {
			m.visual, m.visualPin = true, m.fCursor
		}
	case keymap.TagAll:
		for _, f := range m.findings {
			m.tagged[f.ID] = true
		}
	case keymap.Untag:
		m.tagged = map[int64]bool{}
		m.visual = false
	case keymap.SetStatus:
		if len(m.selection()) > 0 {
			m.overlay, m.statusCursor = overlayStatus, 0
		}
	case keymap.Comment:
		if len(m.selection()) > 0 {
			return m, m.startInput(inputComment, "comment: ", "")
		}
	case keymap.PrepAdd:
		return m.addToSession()
	case keymap.YankCve:
		if c := m.current(); c != nil {
			return m, yank(c.CveID)
		}
	case keymap.YankPkg:
		if c := m.current(); c != nil {
			return m, yank(c.PackageName + "@" + c.PackageVersion)
		}
	}
	m.clampAll()
	if m.hasNext && !m.loading && m.fCursor >= len(m.findings)-prefetchMargin {
		return m, m.loadFindings(m.page + 1)
	}
	return m, nil
}

func (m *Model) commitVisual() {
	for _, id := range m.selection() {
		m.tagged[id] = true
	}
	m.visual = false
}

func (m *Model) jumpTier(dir int) {
	for i := m.fCursor + dir; i >= 0 && i < len(m.findings); i += dir {
		if m.findings[i].PriorityTier == "P0" {
			m.fCursor = i
			return
		}
	}
	m.say("no more P0 in loaded rows")
}

func (m *Model) findNext(term string, from, dir int) {
	if term == "" {
		return
	}
	term = strings.ToLower(term)
	n := len(m.findings)
	for i := 0; i < n; i++ {
		idx := ((from+dir*i)%n + n) % n
		f := m.findings[idx]
		hay := strings.ToLower(f.CveID + " " + f.PackageName + " " + f.Title)
		if strings.Contains(hay, term) {
			m.fCursor = idx
			m.clampAll()
			return
		}
	}
	m.flash(fmt.Errorf("pattern not found: %s", term))
}

func (m Model) updateStatusPicker(a keymap.Action) (tea.Model, tea.Cmd) {
	switch a {
	case keymap.Down:
		m.statusCursor = min(m.statusCursor+1, len(api.Statuses)-1)
	case keymap.Up:
		m.statusCursor = max(m.statusCursor-1, 0)
	case keymap.Open:
		return m.applyStatus(api.Statuses[m.statusCursor])
	case keymap.Back:
		m.closeStatusPicker()
	}
	return m, nil
}

func (m *Model) closeStatusPicker() {
	if m.detail != nil {
		m.overlay = overlayDetail
	} else {
		m.overlay = overlayNone
	}
}

func (m Model) applyStatus(status string) (tea.Model, tea.Cmd) {
	ids := m.selection()
	if m.detail != nil {
		ids = []int64{m.detail.id}
	}
	m.closeStatusPicker()
	m.visual = false
	return m, m.setStatus(ids, status)
}

func statusKey(s string) string { return s[:1] }

func (m Model) updateDetail(a keymap.Action, key string) (tea.Model, tea.Cmd, bool) {
	switch a {
	case keymap.Back:
		m.overlay, m.detail = overlayNone, nil
		return m, nil, true
	case keymap.Down:
		m.detail.scroll++
	case keymap.Up:
		m.detail.scroll = max(0, m.detail.scroll-1)
	case keymap.HalfPageDown:
		m.detail.scroll += m.height / 4
	case keymap.HalfPageUp:
		m.detail.scroll = max(0, m.detail.scroll-m.height/4)
	case keymap.Top:
		m.detail.scroll = 0
	case keymap.SetStatus:
		m.overlay, m.statusCursor = overlayStatus, 0
	case keymap.Comment:
		return m, m.startInput(inputComment, "comment: ", ""), true
	case keymap.YankCve:
		if m.detail.vuln != nil {
			return m, yank(m.detail.vuln.CveID), true
		}
	case keymap.Refresh:
		return m, m.loadDetail(m.detail.id), true
	case keymap.Help, keymap.Quit, keymap.CommandLine:
		return m, nil, false
	default:
		return m, nil, true
	}
	return m, nil, true
}

func (m Model) updateHelp(a keymap.Action, key string) (tea.Model, tea.Cmd) {
	switch a {
	case keymap.Down:
		m.helpScroll++
	case keymap.Up:
		m.helpScroll = max(0, m.helpScroll-1)
	case keymap.HalfPageDown:
		m.helpScroll += m.height / 4
	case keymap.HalfPageUp:
		m.helpScroll = max(0, m.helpScroll-m.height/4)
	case keymap.Back, keymap.Help:
		m.overlay = m.helpReturn
	case keymap.Quit:
		return m, tea.Quit
	}
	return m, nil
}

func (m *Model) openHelp() {
	if m.overlay != overlayHelp {
		m.helpReturn = m.overlay
	}
	m.overlay, m.helpScroll = overlayHelp, 0
}

func (m *Model) startInput(kind inputKind, prompt, value string) tea.Cmd {
	m.inputKind = kind
	m.input.Prompt = prompt
	m.input.SetValue(value)
	m.input.CursorEnd()
	m.msg = ""
	return m.input.Focus()
}

func (m Model) updateInput(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyEsc:
		m.inputKind = inputNone
		m.input.Blur()
		m.tri.draft = nil
		return m, nil
	case tea.KeyEnter:
		kind, value := m.inputKind, m.input.Value()
		m.inputKind = inputNone
		m.input.Blur()
		return m.submitInput(kind, value)
	case tea.KeyCtrlC:
		return m, tea.Quit
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	if m.inputKind == inputFind && m.input.Value() != "" {
		m.findNext(m.input.Value(), m.fCursor, 1)
		m.msg = ""
	}
	return m, cmd
}

func (m Model) submitInput(kind inputKind, value string) (tea.Model, tea.Cmd) {
	switch kind {
	case inputFind:
		if value != "" {
			m.lastFind = value
			m.findNext(value, m.fCursor, 1)
		}
		return m, nil
	case inputComment:
		if strings.TrimSpace(value) == "" {
			return m, nil
		}
		ids := m.selection()
		if m.detail != nil {
			ids = []int64{m.detail.id}
		}
		m.visual = false
		return m, m.addComment(ids, value)
	case inputAssignee, inputDue, inputPriority, inputDecisionNote:
		return m.submitDecisionInput(kind, value)
	case inputPrepNote:
		p := m.tri.currentPrep()
		if p == nil || strings.TrimSpace(value) == "" {
			return m, nil
		}
		id := p.ID
		return m, m.triageCall(p.CveID+" prep note saved", false, false, func(ctx context.Context, c *api.Client) error {
			return c.UpdatePreparation(ctx, id, value, "")
		})
	case inputCommand:
		if strings.TrimSpace(value) == "" {
			return m, nil
		}
		cmd, err := ParseCommand(value, m.filters)
		if err != nil {
			m.flash(err)
			return m, nil
		}
		return m.runCommand(cmd)
	}
	return m, nil
}

func (m Model) runCommand(c Command) (tea.Model, tea.Cmd) {
	switch c.Name {
	case cmdQuit:
		return m, tea.Quit
	case cmdFilter:
		return m.applyFilters(c.Filters)
	case cmdRefresh:
		return m, tea.Batch(m.reload(), m.loadNamespaces())
	case cmdHelp:
		m.openHelp()
		return m, nil
	case cmdLog:
		m.openLog()
		return m, nil
	case cmdNs:
		return m, m.jumpToNamespace(c.Arg)
	case cmdMark:
		ids := m.selection()
		if m.detail != nil {
			ids = []int64{m.detail.id}
		}
		m.visual = false
		return m, m.setStatus(ids, c.Arg)
	case cmdNewSession, cmdStartSession, cmdCompleteSession, cmdCancelSession:
		return m.sessionCommand(c)
	case cmdComment:
		ids := m.selection()
		if m.detail != nil {
			ids = []int64{m.detail.id}
		}
		m.visual = false
		return m, m.addComment(ids, c.Arg)
	}
	return m, nil
}

func (m *Model) flash(err error) {
	m.msg, m.msgErr = err.Error(), true
	m.record(m.msg, err)
}

func (m *Model) say(s string) {
	m.msg, m.msgErr = s, false
	m.record(s, nil)
}

func (m Model) bodyHeight() int {
	return max(1, m.height-3-2-1-2)
}

func (m *Model) clampAll() {
	h := m.bodyHeight()
	m.nsCursor = clamp(m.nsCursor, 0, m.nsCount()-1)
	m.nsOffset = scrollInto(m.nsOffset, m.nsCursor, h)
	m.fCursor = clamp(m.fCursor, 0, max(0, len(m.findings)-1))
	m.fOffset = scrollInto(m.fOffset, m.fCursor, h)
	m.tri.sCursor = clamp(m.tri.sCursor, 0, max(0, len(m.tri.sessions)-1))
	m.tri.sOffset = scrollInto(m.tri.sOffset, m.tri.sCursor, h)
	m.tri.pCursor = clamp(m.tri.pCursor, 0, max(0, len(m.tri.preps)-1))
	m.tri.pOffset = scrollInto(m.tri.pOffset, m.tri.pCursor, h)
}

func clamp(v, lo, hi int) int { return max(lo, min(v, hi)) }

func scrollInto(offset, cursor, h int) int {
	if cursor < offset {
		return cursor
	}
	if cursor >= offset+h {
		return cursor - h + 1
	}
	return offset
}
