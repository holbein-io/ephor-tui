package ui

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"ephor-tui/internal/api"
	"ephor-tui/internal/keymap"
)

const logLimit = 200

type logEntry struct {
	at   time.Time
	text string
	err  error
}

type logState struct {
	entries []logEntry
	cursor  int
	scroll  int
	ret     overlayKind
}

func (m *Model) record(text string, err error) {
	m.log.entries = append(m.log.entries, logEntry{at: time.Now(), text: text, err: err})
	if n := len(m.log.entries); n > logLimit {
		m.log.entries = m.log.entries[n-logLimit:]
	}
}

// newest first
func (l logState) at(i int) *logEntry {
	if i < 0 || i >= len(l.entries) {
		return nil
	}
	return &l.entries[len(l.entries)-1-i]
}

func (m *Model) openLog() {
	if m.overlay != overlayLog && m.overlay != overlayLogEntry {
		m.log.ret = m.overlay
	}
	m.overlay, m.log.cursor = overlayLog, 0
}

func (m Model) updateLog(a keymap.Action) (tea.Model, tea.Cmd) {
	n := len(m.log.entries)
	switch a {
	case keymap.Down:
		m.log.cursor = min(m.log.cursor+1, n-1)
	case keymap.Up:
		m.log.cursor = max(m.log.cursor-1, 0)
	case keymap.Top:
		m.log.cursor = 0
	case keymap.Bottom:
		m.log.cursor = n - 1
	case keymap.Open:
		if m.log.at(m.log.cursor) != nil {
			m.overlay, m.log.scroll = overlayLogEntry, 0
		}
	case keymap.Back, keymap.Log:
		m.overlay = m.log.ret
	case keymap.Quit:
		return m, tea.Quit
	}
	return m, nil
}

func (m Model) updateLogEntry(a keymap.Action) (tea.Model, tea.Cmd) {
	switch a {
	case keymap.Down:
		m.log.scroll++
	case keymap.Up:
		m.log.scroll = max(0, m.log.scroll-1)
	case keymap.HalfPageDown:
		m.log.scroll += m.height / 4
	case keymap.HalfPageUp:
		m.log.scroll = max(0, m.log.scroll-m.height/4)
	case keymap.FocusRight, keymap.FocusLeft:
		if a == keymap.FocusRight {
			m.log.cursor = min(m.log.cursor+1, len(m.log.entries)-1)
		} else {
			m.log.cursor = max(m.log.cursor-1, 0)
		}
		m.log.scroll = 0
	case keymap.YankCve:
		if e := m.log.at(m.log.cursor); e != nil {
			return m, yank(e.text)
		}
	case keymap.Back:
		m.overlay = overlayLog
	case keymap.Quit:
		return m, tea.Quit
	}
	return m, nil
}

func (m Model) viewLog() string {
	w := min(m.width-4, 120)
	h := m.height - 3
	inner := w - 2
	bodyH := h - 4

	var lines []string
	if len(m.log.entries) == 0 {
		lines = append(lines, sDialog.Render(fit(" no messages yet", inner)))
	}
	offset := max(0, m.log.cursor-bodyH+1)
	for i := offset; i < len(m.log.entries) && i < offset+bodyH; i++ {
		e := m.log.at(i)
		mark := "  "
		if e.err != nil {
			mark = "! "
		}
		text := fit(" "+e.at.Format("15:04:05")+" "+mark+e.text, inner)
		switch {
		case i == m.log.cursor:
			lines = append(lines, sDialogSel.Render(text))
		case e.err != nil:
			lines = append(lines, sDialogErr.Render(text))
		default:
			lines = append(lines, sDialog.Render(text))
		}
	}
	errs := 0
	for _, e := range m.log.entries {
		if e.err != nil {
			errs++
		}
	}
	title := fmt.Sprintf("Log (%d, %d errors)", len(m.log.entries), errs)
	return dialog(title, w, h, lines, " ⏎ details  j/k move  esc close")
}

func (m Model) viewLogEntry() string {
	w := min(m.width-4, 120)
	h := m.height - 3
	inner := w - 2
	e := m.log.at(m.log.cursor)

	var lines []string
	add := func(s string) { lines = append(lines, s) }
	field := func(k, v string) {
		if v != "" {
			add(sDialogKey.Render(" "+fit(k, 12)) + sDialog.Render(fit(v, inner-13)))
		}
	}
	wrap := func(s string) {
		for _, l := range strings.Split(ansi.Wrap(s, inner-2, ""), "\n") {
			add(sDialog.Render(fit(" "+l, inner)))
		}
	}

	field("Time", e.at.Format(time.DateTime))
	kind := "info"
	if e.err != nil {
		kind = "error"
	}
	field("Kind", kind)
	add("")
	wrap(e.text)

	var apiErr *api.Error
	if errors.As(e.err, &apiErr) {
		add("")
		field("Request", apiErr.Method+" "+apiErr.URL)
		field("Status", fmt.Sprintf("%d %s", apiErr.Status, http.StatusText(apiErr.Status)))
		field("Trace id", apiErr.TraceID)
		if apiErr.Body != "" {
			add("")
			add(sDialogTitle.Render(" Response"))
			wrap(prettyJSON(apiErr.Body))
		}
	}

	bodyH := h - 4
	scroll := clamp(m.log.scroll, 0, max(0, len(lines)-bodyH))
	end := min(len(lines), scroll+bodyH)
	pos := fmt.Sprintf("Log %d/%d", m.log.cursor+1, len(m.log.entries))
	return dialog(pos, w, h, lines[scroll:end], " j/k scroll  h/l newer/older  ␣yc yank message  esc back")
}

func prettyJSON(s string) string {
	var b bytes.Buffer
	if json.Indent(&b, []byte(s), "", "  ") != nil {
		return s
	}
	return b.String()
}
