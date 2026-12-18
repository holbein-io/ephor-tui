package ui

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"ephor-tui/internal/api"
	"ephor-tui/internal/keymap"
)

func (m Model) View() string {
	if m.width < 60 || m.height < 12 {
		return "terminal too small (need 60x12)"
	}

	nsW := clamp(m.width/3, 28, 44)
	fW := m.width - nsW
	panelH := m.height - 3

	var panels string
	if m.screen == screenTriage {
		panels = lipgloss.JoinHorizontal(lipgloss.Top,
			m.viewSessions(nsW, panelH),
			m.viewPreps(fW, panelH))
	} else {
		panels = lipgloss.JoinHorizontal(lipgloss.Top,
			m.viewNamespaces(nsW, panelH),
			m.viewFindings(fW, panelH))
	}

	screen := strings.Join([]string{m.viewTopBar(), panels, m.viewCommandLine(), m.viewKeyBar()}, "\n")

	switch m.overlay {
	case overlayHelp:
		screen = overlay(screen, m.viewHelp(), m.width, m.height)
	case overlayDetail:
		screen = overlay(screen, m.viewDetail(), m.width, m.height)
	case overlayStatus:
		if m.detail != nil {
			screen = overlay(screen, m.viewDetail(), m.width, m.height)
		}
		screen = overlay(screen, m.viewStatusPicker(), m.width, m.height)
	case overlayDecision:
		screen = overlay(screen, m.viewCard(), m.width, m.height)
	case overlayLog:
		screen = overlay(screen, m.viewLog(), m.width, m.height)
	case overlayLogEntry:
		screen = overlay(screen, m.viewLogEntry(), m.width, m.height)
	}

	if len(m.seq) > 0 {
		screen = overlayAt(screen, m.viewLeader(), m.height-2, m.width)
	}
	return screen
}

func (m Model) viewTopBar() string {
	user := m.user
	if user == "" {
		user = "…"
	}
	left := fmt.Sprintf(" Ephor  %s  %s", user, m.server)
	right := m.filters.Summary() + " "
	if t := m.tri.target(); t != nil {
		right = fmt.Sprintf("preparing %s (%d)  %s", t.SessionDate, t.PreparationsCount, right)
	}
	if m.screen == screenTriage {
		right = m.sessionSummary() + " "
	}
	gap := m.width - ansi.StringWidth(left) - ansi.StringWidth(right)
	if gap < 1 {
		return sTopBar.Render(fit(left+"  "+right, m.width))
	}
	return sTopBar.Render(left + strings.Repeat(" ", gap) + right)
}

func titleStyle(active bool) lipgloss.Style {
	if active {
		return sTitleAct
	}
	return sTitle
}

func (m Model) viewNamespaces(w, h int) string {
	inner := w - 2
	cntW := 4
	nameW := inner - 4*cntW - 1
	header := sHeader.Render(fit("Namespace", nameW) + " " +
		fitRight("P0", cntW) + fitRight("P1", cntW) + fitRight("P2", cntW) + fitRight("P3", cntW))

	body := []string{header}
	var total api.NamespacePriority
	for _, ns := range m.namespaces {
		total.P0 += ns.P0
		total.P1 += ns.P1
		total.P2 += ns.P2
		total.P3 += ns.P3
	}
	rows := append([]api.NamespacePriority{{Namespace: "/ all namespaces", P0: total.P0, P1: total.P1, P2: total.P2, P3: total.P3}}, m.namespaces...)

	bh := m.bodyHeight()
	for i := m.nsOffset; i < len(rows) && i < m.nsOffset+bh; i++ {
		r := rows[i]
		style := sPanel
		if i == m.nsCursor {
			style = sCursorOff
			if m.focus == focusNs {
				style = sCursor
			}
		}
		p0 := style
		if r.P0 > 0 && i != m.nsCursor {
			p0 = style.Foreground(cRed).Bold(true)
		}
		body = append(body, style.Render(fit(r.Namespace, nameW)+" ")+p0.Render(fitRight(count(r.P0), cntW))+
			style.Render(fitRight(count(r.P1), cntW)+fitRight(count(r.P2), cntW)+fitRight(count(r.P3), cntW)))
	}

	footer := fmt.Sprintf(" %d namespaces", len(m.namespaces))
	return box("Namespaces", titleStyle(m.focus == focusNs), w, h, body, footer, sBorder, sPanel)
}

func count(n int64) string {
	if n == 0 {
		return "·"
	}
	if n > 999 {
		return fmt.Sprintf("%dk", n/1000)
	}
	return fmt.Sprint(n)
}

type column struct {
	title string
	width int
	right bool
	cell  func(api.Vulnerability) string
}

func findingColumns(inner int) []column {
	cols := []column{
		{"", 1, false, nil},
		{"Tier", 4, false, func(v api.Vulnerability) string { return v.PriorityTier }},
		{"CVE", 17, false, func(v api.Vulnerability) string { return v.CveID }},
		{"Package", 0, false, func(v api.Vulnerability) string { return v.PackageName }},
		{"Version", 14, false, func(v api.Vulnerability) string { return v.PackageVersion }},
		{"Sev", 4, false, func(v api.Vulnerability) string { return sevShort(v.Severity) }},
		{"EPSS", 5, true, func(v api.Vulnerability) string { return pct(v.EpssScore) }},
		{"KEV", 4, false, func(v api.Vulnerability) string {
			if v.KevListed {
				return " ●"
			}
			return ""
		}},
		{"WL", 4, true, func(v api.Vulnerability) string { return fmt.Sprint(v.AffectedWorkloads) }},
		{"Status", 10, false, func(v api.Vulnerability) string { return statusShort(v.Status) }},
	}
	fixed := len(cols) - 1 // one space between columns
	for _, c := range cols {
		fixed += c.width
	}
	pkg := inner - fixed
	if pkg < 10 {
		for i := range cols {
			if cols[i].title == "Version" {
				pkg += cols[i].width + 1
				cols = append(cols[:i], cols[i+1:]...)
				break
			}
		}
	}
	for i := range cols {
		if cols[i].title == "Package" {
			cols[i].width = max(6, pkg)
		}
	}
	return cols
}

func (m Model) viewFindings(w, h int) string {
	inner := w - 2
	cols := findingColumns(inner)

	var hdr []string
	for _, c := range cols {
		if c.right {
			hdr = append(hdr, fitRight(c.title, c.width))
		} else {
			hdr = append(hdr, fit(c.title, c.width))
		}
	}
	body := []string{sHeader.Render(fit(strings.Join(hdr, " "), inner))}

	vlo, vhi := -1, -1
	if m.visual {
		vlo, vhi = min(m.visualPin, m.fCursor), max(m.visualPin, m.fCursor)
	}

	bh := m.bodyHeight()
	for i := m.fOffset; i < len(m.findings) && i < m.fOffset+bh; i++ {
		v := m.findings[i]
		tagged := m.tagged[v.ID] || (i >= vlo && i <= vhi)
		cursor := i == m.fCursor && m.focus == focusFindings

		base := sPanel
		switch {
		case cursor && tagged:
			base = sTagCursor
		case cursor:
			base = sCursor
		case tagged:
			base = sTagged
		case i == m.fCursor:
			base = sCursorOff
		}

		var cells []string
		for _, c := range cols {
			text := ""
			switch {
			case c.cell != nil:
				text = c.cell(v)
			case tagged:
				text = "*"
			case m.tri.inTarget(v.ID):
				text = "◆"
			}
			if c.right {
				text = fitRight(text, c.width)
			} else {
				text = fit(text, c.width)
			}
			st := base
			if c.title == "Tier" && !cursor && !tagged {
				if col, ok := tierColor[v.PriorityTier]; ok {
					st = st.Foreground(col).Bold(v.PriorityTier == "P0")
				}
			}
			if c.title == "KEV" && v.KevListed && !cursor {
				st = st.Foreground(cRed).Bold(true)
			}
			cells = append(cells, st.Render(text))
		}
		body = append(body, strings.Join(cells, base.Render(" ")))
	}

	if len(m.findings) == 0 {
		msg := "no findings match"
		if m.loading {
			msg = "loading…"
		}
		body = append(body, sInfo.Render(fit("  "+msg, inner)))
	}

	title := "Findings: " + nsLabel(m.namespace())
	if t := m.tri.addingTo(); t != nil {
		title = "Add to session " + t.SessionDate + ": " + nsLabel(m.namespace())
	}
	return box(title, titleStyle(m.focus == focusFindings), w, h, body, m.findingsFooter(), sBorder, sPanel)
}

func nsLabel(ns string) string {
	if ns == allNamespaces {
		return "all namespaces"
	}
	return ns
}

func (m Model) findingsFooter() string {
	pos := fmt.Sprintf(" %d/%d", min(m.fCursor+1, len(m.findings)), m.total)
	if len(m.findings) < int(m.total) {
		pos += fmt.Sprintf(" (%d loaded)", len(m.findings))
	}
	if n := len(m.tagged); n > 0 {
		pos += fmt.Sprintf("  %d tagged", n)
	}
	if m.visual {
		pos += "  -- VISUAL --"
	}
	if m.loading {
		pos += "  loading…"
	}
	if c := m.current(); c != nil && c.Title != "" {
		pos += "  " + c.Title
	}
	return pos
}

func sevShort(s string) string {
	switch s {
	case "CRITICAL":
		return "CRIT"
	case "MEDIUM":
		return "MED"
	case "UNKNOWN":
		return "?"
	}
	return s
}

func statusShort(s string) string {
	switch s {
	case "accepted_risk":
		return "accepted"
	case "false_positive":
		return "false-pos"
	}
	return s
}

func pct(p *float64) string {
	if p == nil {
		return "-"
	}
	return fmt.Sprintf("%.2f", *p)
}

func (m Model) viewCommandLine() string {
	if m.inputKind != inputNone {
		return fit(m.input.View(), m.width)
	}
	if len(m.seq) > 0 {
		return sMsg.Render(fit(" "+keymap.Display(strings.Join(m.seq, " "))+" …", m.width))
	}
	if m.msg != "" && m.msgErr {
		hint := "  ␣l log "
		return sMsgErr.Render(fit(" "+m.msg, m.width-ansi.StringWidth(hint)) + hint)
	}
	t := m.tri.addingTo()
	if t == nil {
		if m.msg != "" {
			return sMsg.Render(fit(" "+m.msg, m.width))
		}
		return strings.Repeat(" ", m.width)
	}
	hint := fmt.Sprintf(" adding to %s (%d) — t tag  a add  esc done ", t.SessionDate, t.PreparationsCount)
	if m.msg == "" {
		return sBanner.Render(fit(hint, m.width))
	}
	return sMsg.Render(fit(" "+m.msg, m.width-ansi.StringWidth(hint))) + sBanner.Render(hint)
}

var keyBar = [][2]string{
	{"␣", "Leader"}, {"⏎", "Open"}, {"s", "Status"}, {"c", "Comment"}, {"t", "Tag"},
	{"a", "Add"}, {"/", "Find"}, {":", "Cmd"}, {"?", "Help"}, {"q", "Quit"},
}

var addKeyBar = [][2]string{
	{"␣", "Leader"}, {"⏎", "Open"}, {"t", "Tag"}, {"V", "Visual"}, {"*", "TagAll"}, {"u", "Untag"},
	{"a", "Add"}, {"/", "Find"}, {":", "Cmd"}, {"?", "Help"}, {"esc", "Session"},
}

var triageKeyBar = [][2]string{
	{"␣", "Leader"}, {"⏎", "Decide"}, {"a", "Add"}, {"p", "Flag"}, {"c", "Note"}, {"dd", "Remove"},
	{"␣t", "Findings"}, {":", "Cmd"}, {"?", "Help"}, {"q", "Quit"},
}

func (m Model) viewKeyBar() string {
	keyBar := keyBar
	switch {
	case m.screen == screenTriage:
		keyBar = triageKeyBar
	case m.tri.adding != 0:
		keyBar = addKeyBar
	}
	slot := m.width / len(keyBar)
	var b strings.Builder
	for i, k := range keyBar {
		w := slot
		if i == len(keyBar)-1 {
			w = m.width - slot*(len(keyBar)-1)
		}
		num := k[0]
		b.WriteString(sKeyNum.Render(num))
		b.WriteString(sKeyName.Render(fit(k[1], w-ansi.StringWidth(num))))
	}
	return b.String()
}

func dialog(title string, w, h int, body []string, footer string) string {
	return box(title, sDialogTitle, w, h, body, footer, sDialogBorder, sDialog)
}

func (m Model) viewLeader() string {
	conts := keymap.Continuations(m.seq)
	sort.Slice(conts, func(i, j int) bool { return conts[i].Key < conts[j].Key })
	w := 30
	var body []string
	for _, c := range conts {
		key := keymap.Display(c.Key)
		body = append(body, sDialogKey.Render(" "+fit(key, 3))+sDialog.Render(fit(c.Desc, w-6)))
	}
	title := keymap.Display(strings.Join(m.seq, " "))
	return dialog(title, w, len(body)+2, body, "")
}

func (m Model) viewStatusPicker() string {
	n := len(m.selection())
	if m.detail != nil {
		n = 1
	}
	var body []string
	for i, s := range api.Statuses {
		line := sDialogKey.Render(" "+statusKey(s)+"  ") + sDialog.Render(fit(s, 20))
		if i == m.statusCursor {
			line = sDialogSel.Render(" " + statusKey(s) + "  " + fit(s, 20))
		}
		body = append(body, line)
	}
	return dialog(fmt.Sprintf("Set status (%d)", n), 28, len(body)+4, body, " ⏎ apply  esc cancel")
}

var triageActions = []keymap.Action{keymap.TriageScreen, keymap.PrepAdd, keymap.PrepFlag, keymap.PrepRemove}

func (m Model) viewHelp() string {
	w := min(m.width-4, 72)
	h := m.height - 3
	inner := w - 2
	var lines []string
	section := func(t string) {
		if len(lines) > 0 {
			lines = append(lines, "")
		}
		lines = append(lines, sDialogTitle.Render(" "+t))
	}
	row := func(k, d string) {
		lines = append(lines, sDialogKey.Render(" "+fit(k, 18))+sDialog.Render(fit(d, inner-19)))
	}

	section("Triage")
	for _, r := range TriageHelp {
		row(r[0], r[1])
	}
	section("Keys")
	for _, b := range keymap.Bindings {
		if slices.Contains(triageActions, b.Action) {
			continue
		}
		var ks []string
		for _, k := range b.Keys {
			ks = append(ks, keymap.Display(k))
		}
		row(strings.Join(ks, "  "), b.Desc)
	}
	section("Commands")
	for _, c := range CommandHelp {
		row(c[0], c[1])
	}
	section("Selection")
	lines = append(lines, sDialog.Render(" Status and comments apply to the visual range, else the"),
		sDialog.Render(" tagged rows, else the row under the cursor."))

	bodyH := h - 4
	scroll := clamp(m.helpScroll, 0, max(0, len(lines)-bodyH))
	end := min(len(lines), scroll+bodyH)
	return dialog("Help", w, h, lines[scroll:end], " j/k scroll  esc close")
}

func (m Model) viewDetail() string {
	return m.detailDialog("", nil, " j/k scroll  s status  c comment  ␣yc yank  esc close")
}

func (m Model) detailDialog(titlePrefix string, head []string, footer string) string {
	w := min(m.width-4, 110)
	h := m.height - 3
	inner := w - 2
	d := m.detail

	lines := slices.Clone(head)
	add := func(s string) { lines = append(lines, s) }
	field := func(k, v string) {
		if v == "" {
			return
		}
		add(sDialogKey.Render(" "+fit(k, 14)) + sDialog.Render(fit(v, inner-15)))
	}
	wrap := func(s string) {
		for _, l := range strings.Split(ansi.Wordwrap(s, inner-2, ""), "\n") {
			add(sDialog.Render(" " + l))
		}
	}

	title := titlePrefix + "Finding"
	switch {
	case d.err != nil && d.vuln == nil:
		add(sDialog.Render(" " + d.err.Error()))
	case d.vuln == nil:
		add(sDialog.Render(" loading…"))
	default:
		v := d.vuln
		title = titlePrefix + v.CveID
		field("Package", v.PackageName+" "+v.PackageVersion)
		field("Fixed in", v.FixedVersion)
		field("Severity", v.Severity+cvss(v.CvssV3Score))
		field("EPSS", epssLine(v.EpssScore, v.EpssPercentile))
		if v.KevListed {
			field("KEV", "listed — known exploited")
		}
		field("Status", v.Status+statusCounts(v.StatusCounts))
		field("Detected", dateRange(v.FirstDetected, v.LastSeen))
		field("Link", v.PrimaryURL)
		add("")
		if v.Title != "" {
			add(sDialogTitle.Render(" " + v.Title))
		}
		wrap(v.Description)
		add("")
		add(sDialogTitle.Render(fmt.Sprintf(" Workloads (%d)", len(v.Workloads))))
		for _, wl := range v.Workloads {
			add(sDialog.Render(fit(fmt.Sprintf(" %-10s %-20s %s/%s", statusShort(wl.Status), wl.Kind, wl.Namespace, wl.Name), inner)))
		}
		add("")
		add(sDialogTitle.Render(fmt.Sprintf(" Comments (%d)", len(d.comments))))
		for _, c := range d.comments {
			add(sDialogDim.Render(fmt.Sprintf(" %s  %s", c.CreatedAt.Local().Format("2006-01-02 15:04"), c.CreatedBy)))
			wrap(c.Body)
		}
		if d.err != nil {
			add(sMsgErr.Render(" " + d.err.Error()))
		}
	}

	bodyH := h - 4
	scroll := clamp(d.scroll, 0, max(0, len(lines)-bodyH))
	end := min(len(lines), scroll+bodyH)
	return dialog(title, w, h, lines[scroll:end], footer)
}

func cvss(s *float64) string {
	if s == nil {
		return ""
	}
	return fmt.Sprintf("  CVSS %.1f", *s)
}

func epssLine(score, percentile *float64) string {
	if score == nil {
		return ""
	}
	if percentile == nil {
		return fmt.Sprintf("%.3f", *score)
	}
	return fmt.Sprintf("%.3f  (percentile %.0f%%)", *score, *percentile*100)
}

func statusCounts(c map[string]int64) string {
	if len(c) <= 1 {
		return ""
	}
	keys := make([]string, 0, len(c))
	for k := range c {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %d", statusShort(k), c[k]))
	}
	return "  (" + strings.Join(parts, ", ") + ")"
}

func dateRange(first, last *time.Time) string {
	f := func(t *time.Time) string {
		if t == nil {
			return "?"
		}
		return t.Local().Format("2006-01-02")
	}
	return "first " + f(first) + "  last seen " + f(last)
}
