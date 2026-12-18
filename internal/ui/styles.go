package ui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

// MC default skin, fixed so terminal themes can't remap it
var (
	cBlue      = lipgloss.Color("#0000AA")
	cCyan      = lipgloss.Color("#00AAAA")
	cBlack     = lipgloss.Color("#000000")
	cWhite     = lipgloss.Color("#AAAAAA") // MC's "lightgray"
	cBright    = lipgloss.Color("#FFFFFF")
	cYellow    = lipgloss.Color("#FFFF55")
	cRed       = lipgloss.Color("#FF5555")
	cDarkGray  = lipgloss.Color("#555555")
	cLightCyan = lipgloss.Color("#55FFFF")

	sPanel     = lipgloss.NewStyle().Background(cBlue).Foreground(cWhite)
	sBorder    = lipgloss.NewStyle().Background(cBlue).Foreground(cWhite)
	sTitle     = lipgloss.NewStyle().Background(cBlue).Foreground(cWhite)
	sTitleAct  = lipgloss.NewStyle().Background(cCyan).Foreground(cBlack)
	sHeader    = lipgloss.NewStyle().Background(cBlue).Foreground(cYellow).Bold(true)
	sCursor    = lipgloss.NewStyle().Background(cCyan).Foreground(cBlack)
	sCursorOff = lipgloss.NewStyle().Background(cBlue).Foreground(cBright).Bold(true)
	sTagged    = lipgloss.NewStyle().Background(cBlue).Foreground(cYellow).Bold(true)
	sTagCursor = lipgloss.NewStyle().Background(cCyan).Foreground(cYellow).Bold(true)
	sInfo      = lipgloss.NewStyle().Background(cBlue).Foreground(cWhite)

	sTopBar  = lipgloss.NewStyle().Background(cCyan).Foreground(cBlack)
	sKeyNum  = lipgloss.NewStyle().Foreground(cWhite)
	sKeyName = lipgloss.NewStyle().Background(cCyan).Foreground(cBlack)
	sMsg     = lipgloss.NewStyle()
	sBanner  = lipgloss.NewStyle().Background(cYellow).Foreground(cBlack)
	sMsgErr  = lipgloss.NewStyle().Background(lipgloss.Color("#AA0000")).Foreground(cBright).Bold(true)

	sDialog       = lipgloss.NewStyle().Background(cWhite).Foreground(cBlack)
	sDialogBorder = lipgloss.NewStyle().Background(cWhite).Foreground(cBlack)
	sDialogTitle  = lipgloss.NewStyle().Background(cWhite).Foreground(cBlue)
	sDialogSel    = lipgloss.NewStyle().Background(cCyan).Foreground(cBlack)
	sDialogKey    = lipgloss.NewStyle().Background(cWhite).Foreground(cBlue)
	sDialogDim    = lipgloss.NewStyle().Background(cWhite).Foreground(cDarkGray)
	sDialogErr    = lipgloss.NewStyle().Background(cWhite).Foreground(lipgloss.Color("#AA0000"))
)

var tierColor = map[string]lipgloss.TerminalColor{
	"P0": cRed,
	"P1": cYellow,
	"P2": cLightCyan,
	"P3": cWhite,
}

func fit(s string, w int) string {
	if w <= 0 {
		return ""
	}
	s = ansi.Truncate(s, w, "…")
	if pad := w - ansi.StringWidth(s); pad > 0 {
		s += strings.Repeat(" ", pad)
	}
	return s
}

func fitRight(s string, w int) string {
	s = ansi.Truncate(s, w, "…")
	if pad := w - ansi.StringWidth(s); pad > 0 {
		s = strings.Repeat(" ", pad) + s
	}
	return s
}

func box(title string, titleStyle lipgloss.Style, w, h int, body []string, footer string, border, bg lipgloss.Style) string {
	inner := w - 2
	var b strings.Builder

	t := " " + title + " "
	tw := ansi.StringWidth(t)
	if tw > inner-2 {
		t = fit(t, inner-2)
		tw = inner - 2
	}
	left := (inner - tw) / 2
	b.WriteString(border.Render("┌" + strings.Repeat("─", left)))
	b.WriteString(titleStyle.Render(t))
	b.WriteString(border.Render(strings.Repeat("─", inner-left-tw) + "┐"))
	b.WriteByte('\n')

	bodyH := h - 2
	if footer != "" {
		bodyH -= 2
	}
	for i := 0; i < bodyH; i++ {
		line := ""
		if i < len(body) {
			line = body[i]
		}
		b.WriteString(border.Render("│"))
		b.WriteString(padStyled(line, inner, bg))
		b.WriteString(border.Render("│"))
		b.WriteByte('\n')
	}
	if footer != "" {
		b.WriteString(border.Render("├" + strings.Repeat("─", inner) + "┤"))
		b.WriteByte('\n')
		b.WriteString(border.Render("│"))
		b.WriteString(bg.Render(fit(footer, inner)))
		b.WriteString(border.Render("│"))
		b.WriteByte('\n')
	}
	b.WriteString(border.Render("└" + strings.Repeat("─", inner) + "┘"))
	return b.String()
}

func padStyled(line string, w int, bg lipgloss.Style) string {
	lw := ansi.StringWidth(line)
	if lw > w {
		return ansi.Truncate(line, w, "")
	}
	if lw == 0 {
		return bg.Render(strings.Repeat(" ", w))
	}
	return line + bg.Render(strings.Repeat(" ", w-lw))
}

func overlay(bg, fg string, width, height int) string {
	bgLines := strings.Split(bg, "\n")
	fgLines := strings.Split(fg, "\n")
	fw := 0
	for _, l := range fgLines {
		fw = max(fw, ansi.StringWidth(l))
	}
	top := max(0, (height-len(fgLines))/2)
	left := max(0, (width-fw)/2)
	return place(bgLines, fgLines, top, left, fw)
}

func overlayAt(bg, fg string, bottom, right int) string {
	bgLines := strings.Split(bg, "\n")
	fgLines := strings.Split(fg, "\n")
	fw := 0
	for _, l := range fgLines {
		fw = max(fw, ansi.StringWidth(l))
	}
	return place(bgLines, fgLines, max(0, bottom-len(fgLines)), max(0, right-fw), fw)
}

func place(bgLines, fgLines []string, top, left, fw int) string {
	for i, fl := range fgLines {
		y := top + i
		if y >= len(bgLines) {
			break
		}
		row := bgLines[y]
		rw := ansi.StringWidth(row)
		if rw < left {
			row += strings.Repeat(" ", left-rw)
		}
		bgLines[y] = ansi.Truncate(row, left, "") + fl + ansi.TruncateLeft(row, left+fw, "")
	}
	return strings.Join(bgLines, "\n")
}
