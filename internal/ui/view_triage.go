package ui

import (
	"fmt"
	"strings"

	"ephor-tui/internal/api"
)

func (m Model) sessionSummary() string {
	s := m.tri.selected()
	if s == nil {
		return "no triage sessions"
	}
	out := fmt.Sprintf("session %s  %s", s.SessionDate, s.Status)
	if m.tri.itemsFor == s.ID {
		out += fmt.Sprintf("  %d/%d decided", len(m.tri.preps)-m.tri.pending(), len(m.tri.preps))
	}
	return out
}

func sessionStatusShort(s string) string {
	switch s {
	case api.SessionPreparing:
		return "prep"
	case api.SessionActive:
		return "ACTIVE"
	case api.SessionCompleted:
		return "done"
	case api.SessionCancelled:
		return "cancel"
	}
	return s
}

func (m Model) viewSessions(w, h int) string {
	inner := w - 2
	cntW := 5
	dateW := inner - 6 - 1 - 2*cntW
	header := sHeader.Render(fit("Date", dateW) + " " + fit("Stage", 6) + fitRight("Prep", cntW) + fitRight("Dec", cntW))
	body := []string{header}

	bh := m.bodyHeight()
	for i := m.tri.sOffset; i < len(m.tri.sessions) && i < m.tri.sOffset+bh; i++ {
		s := m.tri.sessions[i]
		style := sPanel
		if i == m.tri.sCursor {
			style = sCursorOff
			if m.focus == focusNs {
				style = sCursor
			}
		}
		stage := style
		if s.Status == api.SessionActive && i != m.tri.sCursor {
			stage = style.Foreground(cYellow).Bold(true)
		}
		body = append(body, style.Render(fit(s.SessionDate, dateW)+" ")+stage.Render(fit(sessionStatusShort(s.Status), 6))+
			style.Render(fitRight(fmt.Sprint(s.PreparationsCount), cntW)+fitRight(fmt.Sprint(s.DecisionsCount), cntW)))
	}
	if len(m.tri.sessions) == 0 {
		body = append(body, sInfo.Render(fit("  :new creates one", inner)))
	}

	footer := fmt.Sprintf(" %d sessions", len(m.tri.sessions))
	if s := m.tri.selected(); s != nil && s.PrepLead != "" {
		footer += "  lead " + s.PrepLead
	}
	return box("Triage sessions", titleStyle(m.focus == focusNs), w, h, body, footer, sBorder, sPanel)
}

func (m Model) decisionCell(p api.Preparation) string {
	d, ok := m.tri.decisions[p.VulnerabilityID]
	if !ok {
		return "pending"
	}
	if d.Status == api.DecisionRemediate {
		return "fix→" + d.AssignedTo
	}
	return statusShort(d.Status)
}

func (m Model) viewPreps(w, h int) string {
	inner := w - 2
	flagW, cveW, verW, sevW, decW := 6, 17, 14, 4, 16
	pkgW := max(6, inner-flagW-cveW-verW-sevW-decW-5)
	header := sHeader.Render(fit(fit("Flag", flagW)+" "+fit("CVE", cveW)+" "+fit("Package", pkgW)+" "+
		fit("Version", verW)+" "+fit("Sev", sevW)+" "+fit("Decision", decW), inner))
	body := []string{header}

	bh := m.bodyHeight()
	for i := m.tri.pOffset; i < len(m.tri.preps) && i < m.tri.pOffset+bh; i++ {
		p := m.tri.preps[i]
		cursor := i == m.tri.pCursor && m.focus == focusFindings
		style := sPanel
		switch {
		case cursor:
			style = sCursor
		case i == m.tri.pCursor:
			style = sCursorOff
		}
		flag := style
		if p.PriorityFlag == "high" && !cursor {
			flag = style.Foreground(cRed).Bold(true)
		}
		dec := style
		if !m.tri.decided(p) && !cursor {
			dec = style.Foreground(cYellow)
		}
		body = append(body, flag.Render(fit(p.PriorityFlag, flagW))+style.Render(" "+fit(p.CveID, cveW)+" "+
			fit(p.PackageName, pkgW)+" "+fit(p.PackageVersion, verW)+" "+fit(sevShort(p.Severity), sevW)+" ")+
			dec.Render(fit(m.decisionCell(p), decW)))
	}
	if len(m.tri.preps) == 0 {
		msg := "no findings yet — select them on the findings screen (␣t) and press a"
		if s := m.tri.selected(); s == nil || s.Status != api.SessionPreparing {
			msg = "no findings"
		}
		body = append(body, sInfo.Render(fit("  "+msg, inner)))
	}

	title := "Session"
	if s := m.tri.selected(); s != nil {
		title = "Session " + s.SessionDate + " " + strings.ToLower(s.Status)
	}
	return box(title, titleStyle(m.focus == focusFindings), w, h, body, m.prepsFooter(), sBorder, sPanel)
}

func (m Model) prepsFooter() string {
	footer := fmt.Sprintf(" %d/%d  %d pending", min(m.tri.pCursor+1, len(m.tri.preps)), len(m.tri.preps), m.tri.pending())
	p := m.tri.currentPrep()
	if p == nil {
		return footer
	}
	if d, ok := m.tri.decisions[p.VulnerabilityID]; ok && d.Notes != "" {
		return footer + "  " + d.Notes
	}
	if p.PrepNotes != "" {
		return footer + "  note: " + p.PrepNotes
	}
	return footer + "  " + p.Title
}

func (m Model) viewCard() string {
	p := m.tri.currentPrep()
	if p == nil {
		return m.viewDetail()
	}
	pos := 0
	for i := 0; i <= m.tri.pCursor && i < len(m.tri.preps); i++ {
		if !m.tri.decided(m.tri.preps[i]) {
			pos++
		}
	}
	key := func(k, v string) string {
		return sDialogKey.Render(" "+fit(k, 14)) + sDialog.Render(v)
	}
	prep := p.PriorityFlag
	if prep == "" {
		prep = "no flag"
	}
	if p.PrepBy != "" {
		prep += "  by " + p.PrepBy
	}
	head := []string{key("Prepared", prep)}
	if p.PrepNotes != "" {
		head = append(head, key("Prep note", p.PrepNotes))
	}
	head = append(head, "")
	title := fmt.Sprintf("Decide %d/%d: ", pos, m.tri.pending())
	return m.detailDialog(title, head, " r remediate  a accept risk  f false positive  h/l prev/next  c comment  esc close")
}
