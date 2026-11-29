// Copyright (c) 2026 Olha Stefanishyna. MIT License.
package tui

import (
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/lipgloss/table"
	"github.com/charmbracelet/x/ansi"
	"github.com/ostefani/subnetlens/internal/textutil"
	"github.com/ostefani/subnetlens/models"
	"github.com/ostefani/subnetlens/scanner"
	"github.com/ostefani/subnetlens/scanner/discovery"
)

type tableViewport struct {
	width int
	rows  int
	start int
	end   int
}

type tableRenderCache struct {
	width    int
	start    int
	end      int
	total    int
	selected int
	rendered string
	dirty    bool
}

type viewLayout struct {
	header        string
	headerHeight  int
	summary       string
	summaryHeight int
}

// --- Top-level View ---

func (m Model) View() string {
	if m.err != nil {
		return m.renderLayout(fmt.Sprintf("\nError: %v\n", m.err))
	}

	layout := m.viewLayout()

	visibleHosts := m.visibleHosts()
	sections := []string{layout.header}

	if m.detailOpen {
		if m.detailViewportRowsWithLayout(layout) > 0 {
			sections = append(sections, m.renderDetailSection(layout))
		} else {
			sections = append(sections, noteStyle.Render("Terminal is too small to render the host detail. Expand the viewport to continue."))
		}
	} else if len(visibleHosts) > 0 {
		viewport := m.hostTableViewportWithLayout(visibleHosts, layout)
		if viewport.rows > 0 {
			sections = append(sections, m.renderHostTableSection(visibleHosts, viewport))
		} else {
			sections = append(sections, noteStyle.Render("Terminal is too small to render the host table. Expand the viewport to continue."))
		}
	} else if m.done > 0 {
		sections = append(sections, dimStyle.Render("Searching for hosts..."))
	}

	if layout.summary != "" {
		sections = append(sections, layout.summary)
	}

	return m.renderLayout(joinSections(sections...))
}

// --- Layout helpers ---

func (m Model) viewLayout() viewLayout {
	header := m.renderHeader()
	summary := m.renderSummary()

	return viewLayout{
		header:        header,
		headerHeight:  m.contentHeight(header),
		summary:       summary,
		summaryHeight: m.contentHeight(summary),
	}
}

func (m Model) renderLayout(content string) string {
	width := m.windowWidth
	if width < 1 {
		width = 1
	}
	return layoutStyle.
		MaxWidth(width).
		Render(content)
}

func (m Model) contentWidth() int {
	return max(m.windowWidth-layoutStyle.GetHorizontalFrameSize(), 1)
}

func (m Model) contentHeight(content string) int {
	if content == "" {
		return 0
	}
	return lipgloss.Height(
		lipgloss.NewStyle().
			MaxWidth(m.contentWidth()).
			Render(content),
	)
}

// --- Viewport calculation ---

func (m Model) hostTableViewport(hosts []*models.Host) tableViewport {
	return m.hostTableViewportWithLayout(hosts, m.viewLayout())
}

func (m Model) hostTableViewportWithLayout(hosts []*models.Host, layout viewLayout) tableViewport {
	empty := tableViewport{width: m.contentWidth()}

	if len(hosts) == 0 {
		return empty
	}

	availableHeight := m.windowHeight - layout.headerHeight - 1
	if availableHeight < 0 {
		availableHeight = 0
	}

	availableHeight--
	if layout.summary != "" {
		availableHeight -= layout.summaryHeight + 1
	}

	rows := availableHeight - hostTableFrameLines
	if rows < 1 || availableHeight < hostTableMinHeight {
		return empty
	}

	maxStart := max(0, len(hosts)-rows)
	start := clamp(m.tableOffset, 0, maxStart)
	end := min(start+rows, len(hosts))

	return tableViewport{width: m.contentWidth(), rows: rows, start: start, end: end}
}

// detailViewportRows reports how many detail content lines fit between the
// header and the summary, reserving one line for the detail hint.
func (m Model) detailViewportRows() int {
	return m.detailViewportRowsWithLayout(m.viewLayout())
}

func (m Model) detailViewportRowsWithLayout(layout viewLayout) int {
	availableHeight := m.windowHeight - layout.headerHeight - 1
	if availableHeight < 0 {
		availableHeight = 0
	}

	availableHeight--
	if layout.summary != "" {
		availableHeight -= layout.summaryHeight + 1
	}

	rows := availableHeight - detailFrameLines
	if rows < 1 || availableHeight < detailMinHeight {
		return 0
	}
	return rows
}

func (m *Model) invalidateTableCache() {
	if m.tableCache == nil {
		m.tableCache = &tableRenderCache{dirty: true}
		return
	}
	m.tableCache.dirty = true
}

// --- Section renderers ---

func (m Model) renderHeader() string {
	return joinSections(
		titleStyle.Render("✧ SUBNETLENS ✧"),
		renderProgress(m.done, m.total),
		renderWarnings(m.warnings),
		renderLocalMachine(m.local),
	)
}

func (m Model) renderSummary() string {
	if !m.finished || m.result == nil {
		return ""
	}

	summaryHeader := summaryHeaderStyle.Render(fmt.Sprintf(
		"Scan complete. Found %d host(s) in %s",
		m.summaryAliveHosts(),
		m.result.Duration().Round(0),
	))
	exitHint := dimStyle.Render("Press 'q' or 'ctrl+c' to exit.")

	return lipgloss.JoinVertical(
		lipgloss.Left,
		summaryHeader,
		exitHint,
	)
}

func (m Model) renderHostTableSection(visibleHosts []*models.Host, viewport tableViewport) string {
	cache := m.tableCache
	if cache == nil {
		cache = &tableRenderCache{dirty: true}
	}

	if cache.dirty ||
		cache.width != viewport.width ||
		cache.start != viewport.start ||
		cache.end != viewport.end ||
		cache.total != len(visibleHosts) ||
		cache.selected != m.selected {
		pageHosts := visibleHosts[viewport.start:viewport.end]
		selectedRow := m.selected - viewport.start
		if selectedRow < 0 || selectedRow >= len(pageHosts) {
			selectedRow = -1
		}
		tableBlock := renderHostTable(pageHosts, viewport.width, selectedRow)
		footnote := renderRandomizedMACFootnote(pageHosts)
		status := renderHostTableStatus(len(visibleHosts), viewport.start, viewport.end)
		listing := m.renderListingStatus(len(visibleHosts))

		cache.width = viewport.width
		cache.start = viewport.start
		cache.end = viewport.end
		cache.total = len(visibleHosts)
		cache.selected = m.selected
		cache.rendered = joinLines(tableBlock, footnote, status, listing)
		cache.dirty = false
	}

	return cache.rendered
}

// --- Primitive renderers ---

func renderProgress(done, total int) string {
	total = max(total, 1)

	pct := done * 100 / total
	return lipgloss.JoinVertical(lipgloss.Left,
		lipgloss.NewStyle().PaddingLeft(1).Render(renderProgressBar(done, total)),
		progressMetaStyle.Render(fmt.Sprintf("Scanning Hosts: (%d/%d)  %3d%%", done, total, pct)),
	)
}

func renderProgressBar(done, total int) string {
	filled := clamp(done*progressBarWidth/total, 0, progressBarWidth)

	return lipgloss.JoinHorizontal(
		lipgloss.Top,
		barFill.Render(strings.Repeat("█", filled)),
		barEmpty.Render(strings.Repeat("░", progressBarWidth-filled)),
	)
}

func renderLocalMachine(info discovery.LocalDiscoveryInfo) string {
	if info.Hostname == "" && info.Interface == "" {
		return ""
	}

	name := info.Hostname
	if name == "" {
		name = "Local machine"
	}
	name = textutil.SanitizeInline(name)
	ifaceName := textutil.SanitizeInline(info.Interface)

	lines := []string{
		localMachineHeaderStyle.Render("Local Machine:"),
		localMachineContentStyle.Render("Hostname: " + name),
	}
	if ifaceName != "" {
		lines = append(lines, localMachineContentStyle.Render("Interface: "+ifaceName))
	}

	body := noteStyle.Render("Scanning from a different subnet; local IP/MAC details are hidden.")
	if info.InSubnet {
		ip := info.IP
		if ip == "" {
			ip = "—"
		}

		mac := info.MAC
		if mac == "" {
			mac = "—"
		}

		body = localMachineContentStyle.Render(fmt.Sprintf("IP: %s   MAC: %s", ip, mac))
		if !info.InScanRange {
			lines = append(lines, dimStyle.Render("Discovery interface is active, but its IP is outside the requested scan range."))
		}
	}

	lines = append(lines, body)
	return localMachineStyle.Render(joinLines(lines...))
}

func renderWarnings(warnings []string) string {
	if len(warnings) == 0 {
		return ""
	}

	lines := make([]string, 0, len(warnings))
	for _, warning := range warnings {
		warning = textutil.SanitizeInline(warning)
		if warning == "" {
			continue
		}
		lines = append(lines, noteStyle.Render("Warning: "+warning))
	}

	return joinLines(lines...)
}

func renderHostTable(hosts []*models.Host, width int, selectedRow int) string {
	headers := []string{"IP ADDRESS", "HOSTNAME", "MAC", "VENDOR", "OS", "DEVICE", "OPEN PORTS"}

	t := table.New().
		Border(lipgloss.NormalBorder()).
		BorderStyle(tableBorderStyle).
		Headers(headers...).
		StyleFunc(func(row, col int) lipgloss.Style {
			return hostTableStyle(row, col, row == selectedRow)
		}).
		Wrap(false)

	if width > 0 {
		t.Width(width)
	}

	for _, host := range hosts {
		if host == nil {
			continue
		}
		t.Row(hostTableRow(host.Snapshot())...)
	}

	return t.String()
}

func renderHostTableStatus(total, start, end int) string {
	if total == 0 || end == 0 {
		return ""
	}

	if start == 0 && end == total {
		return tableStatusStyle.Render(fmt.Sprintf("Hosts visible: %d", total))
	}

	return tableStatusStyle.Render(fmt.Sprintf(
		"Showing hosts %d-%d of %d. Use ↑/↓, PgUp/PgDn, Home/End to move; Enter for details.",
		start+1,
		end,
		total,
	))
}

// renderListingStatus summarizes the active sort/filter state. It always
// renders while hosts are visible so the sort and filter keys stay
// discoverable; the shown/total fraction only appears when listing filters
// (not local-machine hiding) actually narrow the set.
func (m Model) renderListingStatus(visibleTotal int) string {
	parts := []string{"sort: " + scanner.DefaultSortOrder(m.sortOrder)}
	var hidden []string
	if m.hideWeak {
		hidden = append(hidden, "weak")
	}
	if m.hideNoOpenPorts {
		hidden = append(hidden, "no-open-ports")
	}
	if len(hidden) > 0 {
		parts = append(parts, "hide: "+strings.Join(hidden, ", "))
	}
	if m.filterExpr != "" {
		parts = append(parts, "filter: "+m.filterExpr)
	}
	if all := len(filterVisibleHosts(m.hosts, m.local)); visibleTotal != all {
		parts = append(parts, fmt.Sprintf("%d/%d shown", visibleTotal, all))
	}
	parts = append(parts, "s sort · w weak · o ports · c clear · enter detail")
	return tableStatusStyle.Render(strings.Join(parts, " · "))
}

func renderRandomizedMACFootnote(hosts []*models.Host) string {
	for _, host := range hosts {
		if host == nil {
			continue
		}
		snapshot := host.Snapshot()
		if snapshot.RandomizedMAC {
			return footnoteStyle.Render("* For Randomized MAC vendor and device are undetectable.")
		}
	}
	return ""
}

// --- Detail view ---

func (m Model) renderDetailSection(layout viewLayout) string {
	rows := m.detailViewportRowsWithLayout(layout)
	now := time.Now()
	snapshot := m.currentDetailSnapshot(now)
	lines := detailLinesForSnapshot(snapshot, m.contentWidth(), now)
	start := clamp(m.detailOffset, 0, max(0, len(lines)-rows))
	end := min(start+rows, len(lines))
	return joinLines(
		strings.Join(lines[start:end], "\n"),
		m.renderDetailHint(snapshot, len(lines), start, end),
	)
}

func (m Model) detailContentLines() []string {
	now := time.Now()
	return detailLinesForSnapshot(m.currentDetailSnapshot(now), m.contentWidth(), now)
}

func (m Model) renderDetailHint(snapshot models.HostSnapshot, total, start, end int) string {
	position := ""
	visible := m.visibleHosts()
	for i, host := range visible {
		if host != nil && host.IP() == snapshot.IP {
			position = fmt.Sprintf("host %d/%d · ", i+1, len(visible))
			break
		}
	}
	scroll := ""
	if total > end-start {
		scroll = fmt.Sprintf("lines %d-%d of %d · ", start+1, end, total)
	}
	return detailHintStyle.Render(position + scroll + "esc back · ↑/↓ scroll · n/p host · q quit")
}

// detailLinesForSnapshot renders the fullscreen host detail. Values are shown
// in full and wrapped — never truncated — since long mDNS names, FQDNs, and
// service banners are unreadable in the fixed-width table columns. Every value
// is re-sanitized at render time because banners and fingerprints arrive from
// untrusted network peers.
func detailLinesForSnapshot(snapshot models.HostSnapshot, width int, now time.Time) []string {
	width = max(width, 1)
	var lines []string

	title := snapshot.IP
	if hostname := textutil.SanitizeInline(snapshot.Hostname); hostname != "" && hostname != snapshot.IP {
		title = hostname + " · " + snapshot.IP
	}
	lines = append(lines, renderWrappedText(title, width, detailTitleStyle)...)
	lines = append(lines, renderWrappedText(detailStatusSummary(snapshot), width, dimStyle)...)
	lines = append(lines, "")

	lines = append(lines, renderWrappedText("Identity", width, detailSectionStyle)...)
	lines = append(lines, renderWrappedField("Hostname: ", orDefault(textutil.SanitizeInline(snapshot.Hostname), "—"), width)...)
	lines = append(lines, renderWrappedField("IP:       ", orDefault(snapshot.IP, "—"), width)...)
	lines = append(lines, renderWrappedField("MAC:      ", detailMACValue(snapshot), width)...)
	lines = append(lines, renderWrappedField("Vendor:   ", orDefault(textutil.SanitizeInline(displayVendor(snapshot)), "—"), width)...)
	lines = append(lines, renderWrappedField("OS:       ", detailOSValue(snapshot), width)...)
	lines = append(lines, renderWrappedField("Device:   ", orDefault(textutil.SanitizeInline(displayDevice(snapshot)), "—"), width)...)
	lines = append(lines, "")

	lines = append(lines, renderWrappedText("Liveness evidence", width, detailSectionStyle)...)
	lines = append(lines, detailLivenessLines(snapshot, width, now)...)
	lines = append(lines, "")

	open := snapshot.OpenPorts()
	lines = append(lines, renderWrappedText(fmt.Sprintf("Open ports (%d)", len(open)), width, detailSectionStyle)...)
	lines = append(lines, detailPortLines(snapshot, open, width)...)
	lines = append(lines, "")

	if snapshot.HostID != "" {
		confidence := orDefault(string(snapshot.IdentityConfidence), "low")
		lines = append(lines, renderWrappedField("Host ID: ", snapshot.HostID+" · "+confidence+" confidence", width)...)
	}
	if snapshot.RandomizedMAC {
		lines = append(lines, renderWrappedText("* For Randomized MAC vendor and device are undetectable.", width, footnoteStyle)...)
	}
	return lines
}

func detailStatusSummary(snapshot models.HostSnapshot) string {
	var parts []string
	if snapshot.Alive {
		parts = append(parts, "alive")
		if snapshot.Weak {
			parts = append(parts, "weak signal")
		} else {
			parts = append(parts, "strong signal")
		}
	} else {
		parts = append(parts, "no recent liveness evidence")
	}
	if snapshot.Alive && snapshot.Source != "" {
		parts = append(parts, "via "+string(snapshot.Source))
	}
	if snapshot.Alive && snapshot.Latency > 0 {
		parts = append(parts, snapshot.Latency.Round(time.Millisecond).String())
	}
	return strings.Join(parts, " · ")
}

func detailMACValue(snapshot models.HostSnapshot) string {
	if snapshot.MAC == "" {
		return "—"
	}
	if snapshot.RandomizedMAC {
		return snapshot.MAC + " (randomized*)"
	}
	return snapshot.MAC
}

func detailOSValue(snapshot models.HostSnapshot) string {
	if snapshot.OS == "" || snapshot.OS == "Unknown" {
		return "Unknown"
	}
	return textutil.SanitizeInline(snapshot.OS)
}

func detailTimeValue(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.Format("15:04:05")
}

func detailLivenessLines(snapshot models.HostSnapshot, width int, now time.Time) []string {
	var lines []string
	for _, evidence := range snapshot.Liveness {
		strength := "strong"
		if evidence.Weak {
			strength = "weak"
		}
		line := fmt.Sprintf("%s: %s", evidence.Source, strength)
		if !evidence.ExpiresAt.IsZero() {
			if remaining := evidence.ExpiresAt.Sub(now); remaining > 0 {
				// Round up so valid evidence never says expired before its deadline.
				seconds := (remaining + time.Second - 1) / time.Second
				line += fmt.Sprintf(" (expires in %s)", seconds*time.Second)
			} else {
				line += " (expired)"
			}
		}
		lines = append(lines, renderWrappedField("  ", line, width)...)
	}
	if len(lines) == 0 {
		lines = append(lines, renderWrappedFieldWithStyles("  ", "No unexpired per-source observations.", width, detailLabelStyle, detailLabelStyle)...)
	}
	lines = append(lines, renderWrappedField("Seen:     ", detailTimeValue(snapshot.SeenAt), width)...)
	lines = append(lines, renderWrappedField("Updated:  ", detailTimeValue(snapshot.UpdatedAt), width)...)
	return lines
}

func detailPortLines(snapshot models.HostSnapshot, open []models.Port, width int) []string {
	var lines []string
	if len(open) == 0 {
		message := "No open ports detected."
		if len(snapshot.Ports) == 0 {
			message = "No port results available."
		}
		lines = append(lines, renderWrappedFieldWithStyles("  ", message, width, detailLabelStyle, detailLabelStyle)...)
	}
	for _, port := range open {
		header := fmt.Sprintf("  %d/%s  ", port.Number, textutil.SanitizeInline(port.Protocol))
		service := textutil.SanitizeInline(port.Service)
		if service == "" {
			service = "unknown service"
		}
		lines = append(lines, renderWrappedFieldWithStyles(header, service, width, portStyle, detailValueStyle)...)
		if banner := textutil.SanitizeInline(port.Banner); banner != "" {
			lines = append(lines, renderWrappedField("    banner: ", banner, width)...)
		}
		if greeting := textutil.SanitizeInline(port.Fingerprint.SSHGreeting); greeting != "" {
			lines = append(lines, renderWrappedField("    ssh: ", greeting, width)...)
		}
		if server := textutil.SanitizeInline(port.Fingerprint.HTTPServer); server != "" {
			lines = append(lines, renderWrappedField("    http: ", "Server: "+server, width)...)
		}
		if summary := textutil.SanitizeInline(port.Fingerprint.TLSSummary); summary != "" {
			lines = append(lines, renderWrappedField("    tls: ", summary, width)...)
		}
	}
	var closed, filtered int
	for _, port := range snapshot.Ports {
		switch port.State {
		case models.PortClosed:
			closed++
		case models.PortFiltered:
			filtered++
		}
	}
	if closed+filtered > 0 {
		var parts []string
		if closed > 0 {
			parts = append(parts, fmt.Sprintf("%d closed", closed))
		}
		if filtered > 0 {
			parts = append(parts, fmt.Sprintf("%d filtered", filtered))
		}
		lines = append(lines, renderWrappedFieldWithStyles("  ", "(+"+strings.Join(parts, ", +")+" not shown)", width, detailLabelStyle, detailLabelStyle)...)
	}
	return lines
}

// wrapText measures each intact grapheme with ansi.StringWidth, matching
// Lipgloss's cell-width accounting. Hyphens after letters/digits are breakpoints;
// leading signs/flags stay with their token when it fits. A grapheme wider than
// avail (e.g. CJK at width 1) is preserved intact rather than split or discarded.
func wrapText(value string, avail int) []string {
	avail = max(avail, 1)
	var lines []string
	var line strings.Builder
	lineWidth := 0
	hasContent := false
	flush := func() {
		if hasContent {
			lines = append(lines, line.String())
		}
		line.Reset()
		lineWidth = 0
		hasContent = false
	}
	// Prefer spaces and hyphens as boundaries. For longer segments, read
	// whole graphemes: x/ansi Wrap in v0.11.6 and v0.12.0 splits combining sequences.
	// TODO(upstream): revisit when Wrap("e\u0301e\u0301", 1, "") preserves
	// graphemes (broken in v0.11.6 and v0.12.0) and the reader/StringWidth
	// mismatch for "0\uaa30" (1 vs 2, observed in v0.11.6) is fixed.
	// pendingSpace contains only ASCII spaces, so byte length equals cell width.
	pendingSpace := ""
	for value != "" {
		// Locate breakpoints between graphemes, never between a hyphen/space
		// and its combining mark.
		end := 0
		previousIsWord := false
		for end < len(value) {
			cluster, _ := ansi.FirstGraphemeCluster(value[end:], ansi.GraphemeWidth)
			end += len(cluster)
			if cluster == " " || (cluster == "-" && previousIsWord) {
				if cluster == "-" {
					// Keep an internal hyphen run together when selecting a
					// word boundary; oversized segments still hard-wrap.
					for end < len(value) {
						next, _ := ansi.FirstGraphemeCluster(value[end:], ansi.GraphemeWidth)
						if next != "-" {
							break
						}
						end += len(next)
					}
				}
				break
			}
			r, _ := utf8.DecodeRuneInString(cluster)
			previousIsWord = unicode.IsLetter(r) || unicode.IsDigit(r)
		}
		segment := value[:end]
		value = value[end:]
		text := strings.TrimRight(segment, " ")
		space := segment[len(text):]
		if text == "" {
			pendingSpace += space
			continue
		}
		if hasContent && lineWidth+len(pendingSpace)+ansi.StringWidth(text) > avail {
			flush()
			pendingSpace = ""
		}
		if lineWidth == 0 && len(pendingSpace) >= avail {
			pendingSpace = ""
		}
		line.WriteString(pendingSpace)
		lineWidth += len(pendingSpace)
		for text != "" {
			cluster, _ := ansi.FirstGraphemeCluster(text, ansi.GraphemeWidth)
			// Match Lipgloss's width accounting. Spacing marks on ASCII bases
			// can measure differently through the grapheme reader's width.
			width := ansi.StringWidth(cluster)
			if lineWidth > 0 && lineWidth+width > avail {
				flush()
			}
			line.WriteString(cluster)
			lineWidth += width
			hasContent = true
			text = text[len(cluster):]
		}
		pendingSpace = space
	}
	flush()
	if len(lines) == 0 {
		return []string{""}
	}
	return lines
}

// renderWrappedText styles each physical row separately so scrolling into a
// continuation row cannot lose its style or omit a reset. Styles must have no
// vertical frame; detail style invariants are pinned by tests.
func renderWrappedText(value string, width int, style lipgloss.Style) []string {
	chunks := wrapText(textutil.SanitizeInline(value), width-style.GetHorizontalFrameSize())
	for i, chunk := range chunks {
		chunks[i] = style.Render(chunk)
	}
	return chunks
}

// renderWrappedField renders a label/value pair wrapped to width, indenting
// continuation lines under the value. Values are never truncated.
func renderWrappedField(label, value string, width int) []string {
	return renderWrappedFieldWithStyles(label, value, width, detailLabelStyle, detailValueStyle)
}

// Field styles must be frameless so widths and one-row pagination stay exact.
func renderWrappedFieldWithStyles(label, value string, width int, labelStyle, valueStyle lipgloss.Style) []string {
	value = textutil.SanitizeInline(value)
	labelWidth := ansi.StringWidth(label)
	if labelWidth >= width {
		if strings.TrimSpace(label) == "" {
			return renderWrappedText(value, width, valueStyle)
		}
		lines := renderWrappedText(label, width, labelStyle)
		return append(lines, renderWrappedText(value, width, valueStyle)...)
	}
	chunks := wrapText(value, width-labelWidth)
	indent := strings.Repeat(" ", labelWidth)
	lines := make([]string, 0, len(chunks))
	for i, chunk := range chunks {
		if i == 0 {
			lines = append(lines, labelStyle.Render(label)+valueStyle.Render(chunk))
		} else {
			lines = append(lines, indent+valueStyle.Render(chunk))
		}
	}
	return lines
}

// --- Table cell helpers ---

func hostTableStyle(row, col int, selected bool) lipgloss.Style {
	var base lipgloss.Style
	switch {
	case row == table.HeaderRow:
		return tableHeaderStyle
	case col == 0:
		base = tableHostStyle
	case col == 3:
		base = tableVendorStyle
	case col == 4:
		base = tableOSStyle
	case col == 5:
		base = tableDeviceStyle
	default:
		base = tableCellStyle
	}

	if selected {
		base = base.Background(colorGutter)
	}

	switch col {
	case 0:
		return base.Width(ipColumnWidth)
	case 1:
		return base.Width(hostnameColumnWidth)
	case 2:
		return base.Width(macColumnWidth)
	case 3:
		return base.Width(vendorColumnWidth)
	case 4:
		return base.Width(osColumnWidth)
	case 5:
		return base.Width(deviceColumnWidth)
	default:
		return base
	}
}

func hostTableRow(snapshot models.HostSnapshot) []string {
	return []string{
		truncateCell(textutil.SanitizeInline(snapshot.IP), ipColumnWidth-2),
		truncateCell(textutil.SanitizeInline(snapshot.Hostname), hostnameColumnWidth-2),
		orDefault(textutil.SanitizeInline(snapshot.MAC), "—"),
		truncateCell(textutil.SanitizeInline(displayVendor(snapshot)), vendorColumnWidth-2),
		hostOSLabel(textutil.SanitizeInline(snapshot.OS)),
		truncateCell(textutil.SanitizeInline(displayDevice(snapshot)), deviceColumnWidth-2),
		formatPorts(snapshot.OpenPorts()),
	}
}

func displayVendor(snapshot models.HostSnapshot) string {
	if snapshot.RandomizedMAC {
		return randomizedMACLabel
	}
	return orDefault(snapshot.Vendor, "—")
}

func displayDevice(snapshot models.HostSnapshot) string {
	if snapshot.RandomizedMAC {
		return randomizedMACLabel
	}
	return orDefault(snapshot.Device, "—")
}

func hostOSLabel(hostOS string) string {
	if hostOS == "" || hostOS == "Unknown" {
		return "?"
	}
	return hostOS
}

func formatPorts(ports []models.Port) string {
	if len(ports) == 0 {
		return "—"
	}
	pStrings := make([]string, 0, len(ports))
	for _, p := range ports {
		label := fmt.Sprintf("%d/%s", p.Number, textutil.SanitizeInline(p.Protocol))
		if service := textutil.SanitizeInline(p.Service); service != "" {
			label += " " + service
		}
		pStrings = append(pStrings, label)
	}
	return portStyle.Render(strings.Join(pStrings, ", "))
}

func truncateCell(value string, width int) string {
	if width <= 0 {
		return ""
	}
	return ansi.Truncate(value, width, "…")
}

func orDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

// --- String layout helpers ---

func joinSections(sections ...string) string {
	filtered := make([]string, 0, len(sections))
	for _, s := range sections {
		if strings.TrimSpace(s) != "" {
			filtered = append(filtered, s)
		}
	}
	return lipgloss.JoinVertical(lipgloss.Left, filtered...)
}

func joinLines(lines ...string) string {
	filtered := make([]string, 0, len(lines))
	for _, line := range lines {
		if line == "" {
			continue
		}
		filtered = append(filtered, line)
	}
	return strings.Join(filtered, "\n")
}

// --- Generic math helpers ---

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func (m Model) summaryAliveHosts() int {
	if m.aliveCountOK || m.result == nil {
		return m.aliveHosts
	}

	return countAliveHosts(m.result.Hosts)
}

func countAliveHosts(hosts []*models.Host) int {
	aliveHosts := 0
	for _, host := range hosts {
		if host != nil && host.IsAlive() {
			aliveHosts++
		}
	}

	return aliveHosts
}
