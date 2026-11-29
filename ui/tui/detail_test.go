// Copyright (c) 2026 Olha Stefanishyna. MIT License.
package tui

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/muesli/termenv"
	"github.com/ostefani/subnetlens/internal/textutil"
	"github.com/ostefani/subnetlens/models"
)

func pressSpecial(t *testing.T, m Model, typ tea.KeyType) Model {
	t.Helper()
	updated, _ := m.Update(tea.KeyMsg{Type: typ})
	model, ok := updated.(Model)
	if !ok {
		t.Fatalf("expected Update to return a Model, got %T", updated)
	}
	return model
}

func openDetailTestModel(t *testing.T, hosts ...*models.Host) Model {
	t.Helper()
	m := Model{hostIndex: make(map[string]int)}
	m.applyHostBatch(hosts)
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 32})
	m = updated.(Model)
	return pressSpecial(t, m, tea.KeyEnter)
}

func detailTestHost() *models.Host {
	host := models.NewHost("192.168.1.44")
	host.SetHostname("very-long-printer-hostname-floor-3-office-east-wing.local")
	host.SetMAC("aa:bb:cc:dd:ee:ff")
	host.SetVendor("Very Long Vendor Name Incorporated GmbH")
	host.SetOS("Windows 11 Pro 23H2")
	host.SetDevice("Network Laser Printer XYZ-5000")
	host.SetLatency(3 * time.Millisecond)
	host.ObserveLiveness(true, true, models.HostSourceARP, time.Time{}, time.Time{})
	host.ObserveLiveness(true, false, models.HostSourceTCP, time.Time{}, time.Time{})
	host.SetPorts([]models.Port{
		{Number: 22, Protocol: "tcp", State: models.PortOpen, Service: "SSH", Banner: "SSH-2.0-OpenSSH_9.6p1 Debian-3ubuntu2",
			Fingerprint: models.PortFingerprint{SSHGreeting: "SSH-2.0-OpenSSH_9.6p1 Debian-3ubuntu2"}},
		{Number: 443, Protocol: "tcp", State: models.PortOpen, Service: "HTTPS",
			Fingerprint: models.PortFingerprint{TLSSummary: "TLS: CN=printer.local SANs=[printer.local]"}},
		{Number: 2323, Protocol: "tcp", State: models.PortClosed},
		{Number: 8080, Protocol: "tcp", State: models.PortFiltered},
	})
	return host
}

func TestEnterOpensDetailWithFullUntruncatedValues(t *testing.T) {
	host := detailTestHost()

	m := Model{hostIndex: make(map[string]int)}
	m.applyHostBatch([]*models.Host{host})
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 32})
	m = updated.(Model)

	tableView := ansi.Strip(m.View())
	if !strings.Contains(tableView, "…") {
		t.Fatalf("expected the table to truncate long values, got:\n%s", tableView)
	}
	if strings.Contains(tableView, "very-long-printer-hostname-floor-3-office-east-wing.local") {
		t.Fatalf("expected the full hostname to be truncated in the table, got:\n%s", tableView)
	}

	m = pressSpecial(t, m, tea.KeyEnter)
	if !m.detailOpen {
		t.Fatal("expected Enter to open the detail view")
	}

	view := ansi.Strip(m.View())
	for _, want := range []string{
		"very-long-printer-hostname-floor-3-office-east-wing.local",
		"aa:bb:cc:dd:ee:ff",
		"Very Long Vendor Name Incorporated GmbH",
		"Windows 11 Pro 23H2",
		"Network Laser Printer XYZ-5000",
		"SSH-2.0-OpenSSH_9.6p1 Debian-3ubuntu2",
		"TLS: CN=printer.local SANs=[printer.local]",
		"arp: weak",
		"tcp: strong",
		"Open ports (2)",
		"22/tcp",
		"443/tcp",
		"+1 closed, +1 filtered not shown",
		"esc back",
	} {
		if !strings.Contains(view, want) {
			t.Fatalf("expected detail view to contain %q, got:\n%s", want, view)
		}
	}
	for _, unwanted := range []string{"2323/tcp", "8080/tcp"} {
		if strings.Contains(view, unwanted) {
			t.Fatalf("expected non-open port %q to stay out of the per-port rows, got:\n%s", unwanted, view)
		}
	}
}

func TestEscReturnsToTableAtDetailHost(t *testing.T) {
	first := models.NewHost("192.168.1.10")
	second := models.NewHost("192.168.1.20")

	m := Model{hostIndex: make(map[string]int)}
	m.applyHostBatch([]*models.Host{first, second})
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 32})
	m = updated.(Model)

	m = pressKey(t, m, 'j')
	m = pressSpecial(t, m, tea.KeyEnter)
	if !m.detailOpen || m.detailIP != "192.168.1.20" {
		t.Fatalf("expected detail for the selected host, got open=%v ip=%q", m.detailOpen, m.detailIP)
	}

	m = pressSpecial(t, m, tea.KeyEsc)
	if m.detailOpen {
		t.Fatal("expected Esc to close the detail view")
	}
	if m.selected != 1 {
		t.Fatalf("expected cursor to return to the detail host, got selected=%d", m.selected)
	}
	if view := ansi.Strip(m.View()); !strings.Contains(view, "IP ADDRESS") {
		t.Fatalf("expected the table to render again after Esc, got:\n%s", view)
	}
}

func TestEnterWithNoHostsKeepsTableView(t *testing.T) {
	m := Model{hostIndex: make(map[string]int)}
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 32})
	m = updated.(Model)

	m = pressSpecial(t, m, tea.KeyEnter)
	if m.detailOpen {
		t.Fatal("expected Enter with no hosts to stay in the table view")
	}
}

func TestSelectionMovesAndViewportFollows(t *testing.T) {
	m := Model{hostIndex: make(map[string]int)}
	m.applyHostBatch(makeHosts(20))
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 18})
	m = updated.(Model)

	rows := m.hostTableViewport(m.visibleHosts()).rows
	if rows <= 1 || rows >= 20 {
		t.Fatalf("expected a scrolled viewport for this test, got rows=%d", rows)
	}

	for i := 0; i < rows+2; i++ {
		m = pressKey(t, m, 'j')
	}
	if m.selected != rows+2 {
		t.Fatalf("expected selected=%d, got %d", rows+2, m.selected)
	}
	if want := rows + 2 - rows + 1; m.tableOffset != want {
		t.Fatalf("expected viewport to follow the cursor to offset %d, got %d", want, m.tableOffset)
	}

	m = pressKey(t, m, 'G')
	if m.selected != 19 {
		t.Fatalf("expected end to select the last host, got %d", m.selected)
	}
	viewport := m.hostTableViewport(m.visibleHosts())
	if m.selected < viewport.start || m.selected >= viewport.end {
		t.Fatalf("expected the last host to be visible, viewport=%+v", viewport)
	}

	m = pressKey(t, m, 'g')
	if m.selected != 0 || m.tableOffset != 0 {
		t.Fatalf("expected home to return to the top, got selected=%d offset=%d", m.selected, m.tableOffset)
	}

	m = pressKey(t, m, 'k')
	if m.selected != 0 {
		t.Fatalf("expected selection to clamp at the top, got %d", m.selected)
	}
}

func TestDetailNextPrevHost(t *testing.T) {
	m := Model{hostIndex: make(map[string]int)}
	m.applyHostBatch([]*models.Host{models.NewHost("192.168.1.10"), models.NewHost("192.168.1.20")})
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 32})
	m = updated.(Model)
	m = pressSpecial(t, m, tea.KeyEnter)

	m = pressKey(t, m, 'n')
	if m.detailIP != "192.168.1.20" {
		t.Fatalf("expected n to move to the next host, got %q", m.detailIP)
	}
	m = pressKey(t, m, 'n')
	if m.detailIP != "192.168.1.20" {
		t.Fatalf("expected n to clamp at the last host, got %q", m.detailIP)
	}
	m = pressKey(t, m, 'p')
	if m.detailIP != "192.168.1.10" {
		t.Fatalf("expected p to move to the previous host, got %q", m.detailIP)
	}
	if view := ansi.Strip(m.View()); !strings.Contains(view, "host 1/2") {
		t.Fatalf("expected detail hint to show the host position, got:\n%s", view)
	}
}

func TestDetailScrollClampsToContent(t *testing.T) {
	ports := make([]models.Port, 0, 30)
	for i := 0; i < 30; i++ {
		ports = append(ports, models.Port{Number: 1000 + i, Protocol: "tcp", State: models.PortOpen, Service: "svc"})
	}
	host := models.NewHost("192.168.1.44")
	host.SetPorts(ports)

	m := Model{hostIndex: make(map[string]int)}
	m.applyHostBatch([]*models.Host{host})
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 24})
	m = updated.(Model)
	m = pressSpecial(t, m, tea.KeyEnter)

	if maxOffset := m.maxDetailOffset(); maxOffset <= 0 {
		t.Fatalf("expected scrollable detail content for this test, got maxOffset=%d", maxOffset)
	}
	m = pressKey(t, m, 'G')
	if m.detailOffset != m.maxDetailOffset() {
		t.Fatalf("expected end to scroll to max offset %d, got %d", m.maxDetailOffset(), m.detailOffset)
	}
	if view := ansi.Strip(m.View()); !strings.Contains(view, "of ") || !strings.Contains(view, "lines ") {
		t.Fatalf("expected the detail hint to show scroll position, got:\n%s", view)
	}
	m = pressKey(t, m, 'g')
	if m.detailOffset != 0 {
		t.Fatalf("expected home to scroll back to the top, got %d", m.detailOffset)
	}
}

func TestDetailReflectsLiveHostUpdates(t *testing.T) {
	host := models.NewHost("192.168.1.44")
	m := openDetailTestModel(t, host)

	host.SetVendor("Updated Vendor Name")
	if view := ansi.Strip(m.View()); !strings.Contains(view, "Updated Vendor Name") {
		t.Fatalf("expected the open detail view to reflect live updates, got:\n%s", view)
	}
}

func TestDetailSanitizesUntrustedBannerText(t *testing.T) {
	host := models.NewHost("192.168.1.44")
	host.SetPorts([]models.Port{
		{Number: 22, Protocol: "tcp", State: models.PortOpen, Service: "SSH", Banner: "greeting\x1b[31m\nnext"},
	})
	m := openDetailTestModel(t, host)

	view := m.View()
	if strings.Contains(view, "\x1b[31m") {
		t.Fatalf("expected banner escape sequences to be stripped, got:\n%q", ansi.Strip(view))
	}
	if stripped := ansi.Strip(view); !strings.Contains(stripped, "greeting next") {
		t.Fatalf("expected sanitized banner text in the detail view, got:\n%s", stripped)
	}
}

func TestWrapTextWrapsWordsAndBreaksSpacelessNames(t *testing.T) {
	chunks := wrapText("aaa bbb ccc", 7)
	if got, want := strings.Join(chunks, "|"), "aaa bbb|ccc"; got != want {
		t.Fatalf("expected word wrap %q, got %q", want, got)
	}

	name := "very-long-printer-hostname-floor-3.local"
	chunks = wrapText(name, 10)
	if got := strings.Join(chunks, ""); got != name {
		t.Fatalf("expected hard-broken chunks to rejoin to %q, got %q", name, got)
	}
	for _, chunk := range chunks {
		if len([]rune(chunk)) > 10 {
			t.Fatalf("expected chunks of at most 10 runes, got %q", chunk)
		}
	}
	if len(chunks) < 2 {
		t.Fatalf("expected the spaceless name to wrap, got %q", chunks)
	}
}

func TestDetailRefreshExpiresEvidenceAfterScanCompletion(t *testing.T) {
	host := models.NewHost("192.168.1.44")
	now := time.Now()
	host.ObserveLiveness(true, false, models.HostSourceMDNS, now, now.Add(time.Hour))
	host.ObserveLiveness(true, true, models.HostSourceARP, now, time.Time{})
	m := Model{hostIndex: make(map[string]int), windowWidth: 120, windowHeight: 18}
	m.applyHostBatch([]*models.Host{host})
	updated, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = updated.(Model)
	if cmd == nil || !strings.Contains(ansi.Strip(strings.Join(m.detailContentLines(), "\n")), "mdns: strong") {
		t.Fatal("opening detail must show evidence and schedule its refresh")
	}
	updated, _ = m.Update(scanDoneMsg{result: &models.ScanResult{Hosts: []*models.Host{host}}})
	m = updated.(Model)
	oldMax := m.maxDetailOffset()
	m.detailOffset = oldMax
	// Supply expired evidence and deliver the timer message directly, without
	// sleeping or changing the production clock/refresh interval. This relies on
	// ObserveLiveness replacing a source observation even with an earlier expiry.
	host.ObserveLiveness(true, false, models.HostSourceMDNS, now.Add(-2*time.Hour), now.Add(-time.Hour))
	updated, next := m.Update(detailRefreshMsg{})
	m = updated.(Model)
	if next == nil {
		t.Fatal("detail refresh must continue after scan completion")
	}
	if newMax := m.maxDetailOffset(); newMax >= oldMax || m.detailOffset != newMax {
		t.Fatalf("expected content shrinkage and clamping: old=%d new=%d offset=%d", oldMax, newMax, m.detailOffset)
	}
	m.setDetailOffset(0)
	view := ansi.Strip(strings.Join(m.detailContentLines(), "\n"))
	if !strings.Contains(view, "weak signal") || strings.Contains(view, "mdns: strong") {
		t.Fatalf("expected expired evidence and aggregate status to refresh, got:\n%s", view)
	}
}

func TestDetailRefreshStopsOnCloseAndReusesPendingTimer(t *testing.T) {
	m := openDetailTestModel(t, models.NewHost("192.168.1.44"))
	m = pressSpecial(t, m, tea.KeyEsc)
	updated, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = updated.(Model)
	if cmd != nil {
		t.Fatal("reopening before the pending refresh must not create a second timer")
	}
	updated, cmd = m.Update(detailRefreshMsg{})
	m = updated.(Model)
	if cmd == nil {
		t.Fatal("pending refresh must continue for the reopened detail")
	}
	m = pressSpecial(t, m, tea.KeyEsc)
	updated, cmd = m.Update(detailRefreshMsg{})
	m = updated.(Model)
	if cmd != nil || m.detailRefreshPending {
		t.Fatal("refresh must stop when detail is closed")
	}
	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("opening detail after the timer stops must restart refreshes")
	}
	_, cmd = (Model{}).Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd != nil {
		t.Fatal("opening an empty listing must not schedule refreshes")
	}
}

func TestDetailWrapsAllRowsBeforePagination(t *testing.T) {
	service := strings.Repeat("service", 20) + "TAILMARKER"
	host := detailTestHost()
	host.SetHostname(strings.Repeat("打印机", 10))
	host.SetPorts([]models.Port{{Number: 443, Protocol: "tcp", State: models.PortOpen, Service: service}})
	host.ObserveLiveness(true, false, models.HostSourceMDNS, time.Now(), time.Now().Add(90*time.Second))
	snapshot := host.Snapshot()
	snapshot.RandomizedMAC = true
	for _, width := range []int{8, 20, 40} {
		lines := detailLinesForSnapshot(snapshot, width, time.Now())
		for _, line := range lines {
			if got := ansi.StringWidth(line); got > width {
				t.Fatalf("row occupies %d cells at width %d: %q", got, width, line)
			}
		}
		if !strings.Contains(strings.Join(strings.Fields(ansi.Strip(strings.Join(lines, ""))), ""), service) {
			t.Fatalf("service must remain complete at width %d", width)
		}
	}
	m := openDetailTestModel(t, host)
	m.windowWidth, m.windowHeight = 42, 200
	if !strings.Contains(strings.Join(strings.Fields(ansi.Strip(m.View())), ""), service) {
		t.Fatal("service suffix must remain visible in the rendered detail")
	}
}

func TestDetailShowsClosedFilteredCountsWithoutOpenPorts(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ports []models.Port
		want  string
	}{
		{"closed", []models.Port{{Number: 22, State: models.PortClosed}}, "+1 closed not shown"},
		{"filtered", []models.Port{{Number: 443, State: models.PortFiltered}}, "+1 filtered not shown"},
		{"mixed", []models.Port{{Number: 22, State: models.PortClosed}, {Number: 443, State: models.PortFiltered}}, "+1 closed, +1 filtered not shown"},
		{"no results", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := models.HostSnapshot{Ports: tc.ports}
			view := ansi.Strip(strings.Join(detailLinesForSnapshot(snapshot, 80, time.Now()), "\n"))
			message := "No open ports detected."
			if len(tc.ports) == 0 {
				message = "No port results available."
			}
			if !strings.Contains(view, message) || !strings.Contains(view, tc.want) {
				t.Fatalf("expected port-results message and %q, got:\n%s", tc.want, view)
			}
			if tc.want == "" && strings.Contains(view, "not shown") {
				t.Fatal("host without port results must not show a hidden-port summary")
			}
		})
	}
}

func TestDetailWrappedRowsHaveIndependentStyles(t *testing.T) {
	renderer := lipgloss.NewRenderer(io.Discard)
	renderer.SetColorProfile(termenv.TrueColor)
	style := renderer.NewStyle().Foreground(lipgloss.Color("#22c1ca"))
	sample := style.Render("X")
	index := strings.Index(sample, "X")
	prefix, reset := sample[:index], sample[index+1:]
	if prefix == "" || reset != "\x1b[0m" {
		t.Fatalf("expected forced SGR style and reset, got %q", sample)
	}
	for _, tc := range []struct {
		name   string
		lines  []string
		indent int
	}{
		{"text", renderWrappedText(strings.Repeat("evidence", 10), 20, style), 0},
		{"port", renderWrappedFieldWithStyles("  443/tcp  ", strings.Repeat("service", 10), 20, style, style), 11},
		{"narrow field", renderWrappedFieldWithStyles("Hostname: ", strings.Repeat("name", 10), 8, style, style), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.lines) < 3 {
				t.Fatal("expected several scrollable rows")
			}
			// Begin in a continuation row, as the viewport does when scrolled.
			for _, line := range tc.lines[1:] {
				if !strings.HasPrefix(strings.TrimLeft(line, " "), prefix) || !strings.HasSuffix(line, reset) {
					t.Fatalf("row lacks independent SGR state: %q", line)
				}
				if tc.indent > 0 && !strings.HasPrefix(line, strings.Repeat(" ", tc.indent)) {
					t.Fatalf("continuation lost hanging indent: %q", line)
				}
			}
		})
	}
}

func TestWrapTextGraphemesAndHyphens(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		width       int
		want        []string
	}{
		{"ZWJ emoji", "👩‍💻👩‍💻", 2, []string{"👩‍💻", "👩‍💻"}},
		{"combining marks", "e\u0301e\u0301", 1, []string{"e\u0301", "e\u0301"}},
		{"oversized grapheme", "打印", 1, []string{"打", "印"}},
		{"hyphen with combining mark", "-\u0301-\u0301", 1, []string{"-\u0301", "-\u0301"}},
		{"hostname hyphens", "living-room-tv.local", 10, []string{"living-", "room-", "tv.local"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := wrapText(tc.value, tc.width)
			if strings.Join(got, "|") != strings.Join(tc.want, "|") {
				t.Fatalf("expected %q, got %q", tc.want, got)
			}
			if strings.Join(got, "") != tc.value {
				t.Fatal("wrapping changed a space-free value")
			}
		})
	}
}

func TestDetailMessagesKeepHangingIndent(t *testing.T) {
	for _, snapshot := range []models.HostSnapshot{
		{},
		{Ports: []models.Port{{State: models.PortClosed}}},
	} {
		liveness := detailLivenessLines(snapshot, 12, time.Now())
		// Seen/Updated are separate fields, after the placeholder message.
		for i, line := range liveness {
			if strings.HasPrefix(ansi.Strip(line), "Seen:") {
				liveness = liveness[:i]
				break
			}
		}
		groups := [][]string{liveness, detailPortLines(snapshot, nil, 12)}
		for _, lines := range groups {
			if len(lines) < 2 {
				t.Fatal("expected wrapped messages")
			}
			for _, line := range lines {
				plain := ansi.Strip(line)
				if !strings.HasPrefix(plain, "  ") || strings.TrimSpace(plain) == "" {
					t.Fatalf("message lost indent or contains blank row: %q", plain)
				}
			}
		}
	}
}

func TestRenderWrappedTextAccountsForStyleFrame(t *testing.T) {
	style := lipgloss.NewStyle().Padding(0, 2).MarginLeft(1)
	for _, line := range renderWrappedText(strings.Repeat("value", 8), 20, style) {
		if lipgloss.Height(line) != 1 {
			t.Fatalf("one slice element must represent one physical row: %q", line)
		}
		if lipgloss.Width(line) > 20 {
			t.Fatalf("styled row exceeds viewport: %q", line)
		}
	}
}

func TestDetailSanitizesAllInlineValues(t *testing.T) {
	snapshot := models.HostSnapshot{
		IP: dirtyValue("IP"), Hostname: dirtyValue("HN"), MAC: dirtyValue("MA"), Vendor: dirtyValue("VE"), OS: dirtyValue("OS"), Device: dirtyValue("DE"),
		Source: models.HostSource(dirtyValue("SO")), Alive: true, HostID: dirtyValue("ID"), IdentityConfidence: models.IdentityConfidence(dirtyValue("CF")),
		Liveness: []models.LivenessEvidence{{Source: models.HostSource(dirtyValue("EV")), Alive: true}},
		Ports: []models.Port{{Number: 443, State: models.PortOpen, Protocol: dirtyValue("PR"), Service: dirtyValue("SV"), Banner: dirtyValue("BA"),
			Fingerprint: models.PortFingerprint{SSHGreeting: dirtyValue("SH"), HTTPServer: dirtyValue("HT"), TLSSummary: dirtyValue("TL")}}},
	}
	var visible strings.Builder
	for _, line := range detailLinesForSnapshot(snapshot, 200, time.Now()) {
		assertSafeInline(t, line)
		visible.WriteString(line)
	}
	compact := strings.Join(strings.Fields(visible.String()), "")
	for _, field := range []string{"Hostname:[HN]", "IP:[IP]", "MAC:[MA]", "Vendor:[VE]", "OS:[OS]", "Device:[DE]", "via[SO]", "[EV]", "HostID:[ID]", "[CF]", "443/[PR]", "[SV]", "banner:[BA]", "ssh:[SH]", "http:Server:[HT]", "tls:[TL]"} {
		if !strings.Contains(compact, field) {
			t.Errorf("missing sanitized field %q in %q", field, compact)
		}
	}
}

func TestDetailCountdownUsesSnapshotTime(t *testing.T) {
	host := models.NewHost("192.168.1.44")
	now := time.Now()
	expiry := now.Add(100 * time.Millisecond)
	host.ObserveLiveness(true, false, models.HostSourceMDNS, now, expiry)
	snapshot := host.SnapshotAt(now)
	lines := detailLivenessLines(snapshot, 120, now)
	view := ansi.Strip(strings.Join(lines, "\n"))
	if !strings.Contains(view, "expires in 1s") || strings.Contains(view, "(expired)") {
		t.Fatalf("valid subsecond evidence must round up: %s", view)
	}
	host.SetLatency(12 * time.Millisecond)
	if live := detailStatusSummary(host.SnapshotAt(now)); !strings.Contains(live, "12ms") {
		t.Fatalf("live evidence must retain its measured latency: %q", live)
	}
	if got := detailStatusSummary(host.SnapshotAt(expiry.Add(time.Second))); strings.Contains(got, "via") || strings.Contains(got, "12ms") || !strings.Contains(got, "no recent liveness evidence") {
		t.Fatalf("expired status must not imply a current source: %q", got)
	}
}

func FuzzWrapText(f *testing.F) {
	for _, seed := range []struct {
		value string
		width uint8
	}{
		{"aaa bbb ccc", 7}, {"  打", 3}, {"  abc  ", 2}, {"e\u0301e\u0301", 1}, {"👩‍💻👩‍💻", 2}, {"living-room-tv.local", 10}, {"a-\u0301b", 1}, {"a \u0301b", 1}, {"abc -12ms", 5}, {"a -v", 3}, {"x --verbose", 9}, {"a--b", 3}, {"ab---cd", 5}, {"0\uaa300", 2},
	} {
		f.Add(seed.value, seed.width)
	}
	f.Fuzz(func(t *testing.T, value string, width uint8) {
		if len(value) > 2048 {
			t.Skip()
		}
		// Cover the production normalization path for arbitrary input bytes.
		assertWrapTextInvariants(t, textutil.SanitizeInline(value), width)
		// Also preserve raw printable whitespace so pendingSpace/indent handling
		// stays fuzzed. Invalid/control input still exercises the path above.
		if utf8.ValidString(value) && strings.IndexFunc(value, func(r rune) bool {
			return !unicode.IsPrint(r) && r != '\u200c' && r != '\u200d'
		}) < 0 {
			assertWrapTextInvariants(t, value, width)
		}
	})
}

func assertWrapTextInvariants(t *testing.T, value string, width uint8) {
	t.Helper()
	avail := max(int(width), 1)
	widest := 0
	for rest := value; rest != ""; {
		cluster, _ := ansi.FirstGraphemeCluster(rest, ansi.GraphemeWidth)
		widest = max(widest, ansi.StringWidth(cluster))
		rest = rest[len(cluster):]
	}
	lines := wrapText(value, avail)
	for _, line := range lines {
		assertSafeInline(t, line)
		if cells := ansi.StringWidth(line); cells > max(avail, widest) {
			t.Fatalf("row width %d exceeds budget %d: %q", cells, max(avail, widest), line)
		}
		if line != "" && strings.Trim(line, " ") == "" {
			t.Fatalf("indent-only row: %q", line)
		}
	}
	var outputClusters []string
	for _, line := range lines {
		outputClusters = append(outputClusters, nonSpaceGraphemes(line)...)
	}
	if want := nonSpaceGraphemes(value); !slices.Equal(want, outputClusters) {
		t.Fatalf("grapheme boundaries changed: input=%q output=%q", want, outputClusters)
	}
	// ASCII spaces at wrap boundaries/trailing spaces may be discarded.
	if strings.ReplaceAll(value, " ", "") != strings.ReplaceAll(strings.Join(lines, ""), " ", "") {
		t.Fatalf("non-space content changed: input=%q output=%q", value, lines)
	}
}

// Exercise CSI, OSC hyperlinks, CR, both raw-byte and UTF-8 C1, and bidi format controls.
const unsafeInlineValue = "before\x1b[31mred\x1b[0m\x1b[2J\x1b]52;c;YmFk\a\x1b]8;;https://example.test\x1b\\link\x1b]8;;\x1b\\\r\nnext\x9b\u009b\u202e\a"

func assertSafeInline(t *testing.T, value string) {
	t.Helper()
	if strings.ContainsRune(value, '\x1b') {
		t.Fatalf("peer ANSI sequences reached rendering: %q", value)
	}
	if !utf8.ValidString(value) {
		t.Fatalf("rendered text is invalid UTF-8: %q", value)
	}
	for _, r := range value {
		if unicode.IsControl(r) || (unicode.Is(unicode.Cf, r) && r != '\u200c' && r != '\u200d') {
			t.Fatalf("control/format rune U+%04X reached rendering: %q", r, value)
		}
	}
}

func TestDetailStyleFrameInvariants(t *testing.T) {
	for name, style := range map[string]lipgloss.Style{
		"label": detailLabelStyle, "value": detailValueStyle, "port": portStyle,
	} {
		if style.GetHorizontalFrameSize() != 0 || style.GetVerticalFrameSize() != 0 {
			t.Errorf("field style %s must be frameless", name)
		}
	}
	for name, style := range map[string]lipgloss.Style{
		"title": detailTitleStyle, "section": detailSectionStyle, "dim": dimStyle, "footnote": footnoteStyle,
	} {
		if style.GetVerticalFrameSize() != 0 {
			t.Errorf("text style %s must have zero vertical frame", name)
		}
	}
}

func TestDetailNarrowIndentDoesNotEmitBlankLabel(t *testing.T) {
	for _, width := range []int{1, 2} {
		lines := renderWrappedFieldWithStyles("  ", "message", width, detailLabelStyle, detailValueStyle)
		var visible strings.Builder
		for _, line := range lines {
			plain := ansi.Strip(line)
			if strings.TrimSpace(plain) == "" {
				t.Fatalf("blank label row at width %d: %q", width, line)
			}
			visible.WriteString(plain)
		}
		if visible.String() != "message" {
			t.Fatalf("message lost at width %d: %q", width, visible.String())
		}
	}
}

func nonSpaceGraphemes(value string) []string {
	var clusters []string
	for value != "" {
		cluster, _ := ansi.FirstGraphemeCluster(value, ansi.GraphemeWidth)
		if cluster != " " {
			clusters = append(clusters, cluster)
		}
		value = value[len(cluster):]
	}
	return clusters
}

func TestHostTableRowSanitizesInlineValues(t *testing.T) {
	snapshot := models.HostSnapshot{
		IP: dirtyValue("IP"), Hostname: dirtyValue("HN"), MAC: dirtyValue("MA"), Vendor: dirtyValue("VE"), OS: dirtyValue("OS"), Device: dirtyValue("DE"),
		Ports: []models.Port{{Number: 443, Protocol: dirtyValue("PR"), Service: dirtyValue("SV"), State: models.PortOpen}},
	}
	tags := [][]string{{"IP"}, {"HN"}, {"MA"}, {"VE"}, {"OS"}, {"DE"}, {"PR", "SV"}}
	row := hostTableRow(snapshot)
	if len(row) != len(tags) {
		t.Fatalf("got %d table columns, want %d", len(row), len(tags))
	}
	for column, cell := range row {
		assertSafeInline(t, cell)
		for _, tag := range tags[column] {
			if !strings.Contains(cell, "["+tag+"]") {
				t.Errorf("column %d lost field %s: %q", column, tag, cell)
			}
		}
	}
}

func TestWrapTextKeepsLeadingHyphenWithToken(t *testing.T) {
	for _, tc := range []struct {
		value string
		width int
		want  []string
	}{
		{"abc -12ms", 5, []string{"abc", "-12ms"}},
		{"a -v", 3, []string{"a", "-v"}},
		{"x --verbose", 9, []string{"x", "--verbose"}},
		{"a--b", 3, []string{"a--", "b"}},
		{"ab---cd", 5, []string{"ab---", "cd"}},
	} {
		if got := wrapText(tc.value, tc.width); !slices.Equal(got, tc.want) {
			t.Errorf("wrapText(%q,%d)=%q, want %q", tc.value, tc.width, got, tc.want)
		}
	}
}

// Short distinct tags survive table truncation; long host/service values also
// exercise wrapping. Keep this generator independent of the sanitizer oracle.
func dirtyValue(tag string) string {
	return "[" + tag + "]" + unsafeInlineValue
}

func TestViewSanitizesHostAndWarnings(t *testing.T) {
	host := models.NewHost("192.168.1.44")
	// Bypass setter sanitization to exercise the rendering boundary itself.
	host.Hostname = dirtyValue("HN") + strings.Repeat("name", 12) + " 👩‍💻"
	host.MAC = dirtyValue("MA")
	host.Vendor = dirtyValue("VE") + strings.Repeat("vendor", 8)
	host.OS = dirtyValue("OS")
	host.Device = dirtyValue("DE") + strings.Repeat("device", 8)
	host.SetPorts([]models.Port{{Number: 443, Protocol: dirtyValue("PR"), Service: dirtyValue("SV") + strings.Repeat("service", 10), Banner: dirtyValue("BA"), State: models.PortOpen,
		Fingerprint: models.PortFingerprint{SSHGreeting: dirtyValue("SH"), HTTPServer: dirtyValue("HT"), TLSSummary: dirtyValue("TL")}}})
	host.ObserveLiveness(true, false, models.HostSource(dirtyValue("LS")), time.Now(), time.Time{})
	host.SetIdentity(models.HostIdentity{HostID: dirtyValue("ID"), IdentityConfidence: models.IdentityConfidence(dirtyValue("CF"))})
	tableTags := []string{"HN", "MA", "VE", "OS", "DE", "PR", "SV"}
	// Narrow table layouts intentionally hide columns. Check all cell values
	// before layout, then verify visible table output and complete detail output.
	cells := strings.Join(hostTableRow(host.Snapshot()), " ")
	for _, tag := range tableTags {
		if !strings.Contains(cells, "["+tag+"]") {
			t.Fatalf("table cells lost field %s: %q", tag, cells)
		}
	}
	for _, width := range []int{40, 80, 240} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			m := Model{hostIndex: make(map[string]int), windowWidth: width, windowHeight: 200}
			m.applyHostBatch([]*models.Host{host})
			updated, _ := m.Update(issueMsg{issue: models.ScanIssue{Source: dirtyValue("IS"), Message: dirtyValue("IM")}})
			m = updated.(Model)
			for _, mode := range []string{"table", "detail"} {
				t.Run(mode, func(t *testing.T) {
					if mode == "detail" {
						m = pressSpecial(t, m, tea.KeyEnter)
					}
					view := m.View()
					for _, line := range strings.Split(view, "\n") {
						assertSafeInline(t, line)
					}
					if width >= 80 {
						for _, tag := range []string{"IS", "IM"} {
							if !strings.Contains(view, "["+tag+"]") {
								t.Fatalf("lost warning field %s at width %d: %s", tag, width, view)
							}
						}
					}
					if mode == "detail" {
						for _, tag := range []string{"HN", "MA", "VE", "OS", "DE", "PR", "SV", "BA", "SH", "HT", "TL", "LS", "ID", "CF"} {
							if !strings.Contains(view, "["+tag+"]") {
								t.Fatalf("lost detail field %s at width %d: %s", tag, width, view)
							}
						}
						if !strings.Contains(view, "👩‍💻") {
							t.Fatal("detail rendering lost emoji joiner")
						}
					} else {
						if !strings.Contains(view, host.IP()) {
							t.Fatalf("table lost host address at width %d: %s", width, view)
						}
						if width == 240 {
							for _, tag := range tableTags {
								if !strings.Contains(view, "["+tag+"]") {
									t.Fatalf("wide table lost field %s: %s", tag, view)
								}
							}
						}
					}
				})
			}
		})
	}
}

func TestWrapTextUsesRenderedClusterWidth(t *testing.T) {
	// Characterizes the x/ansi StringWidth behavior pinned in go.mod, not a
	// universal terminal width. The ASCII-base U+AA30 cluster measures two
	// cells through StringWidth; the grapheme reader reports one.
	value := "0\uaa300"
	got := wrapText(value, 2)
	want := []string{"0\uaa30", "0"}
	if !slices.Equal(got, want) {
		t.Fatalf("expected renderer-width wrapping %q, got %q", want, got)
	}
	for _, line := range got {
		if cells := ansi.StringWidth(line); cells > 2 {
			t.Fatalf("row exceeds renderer width: %q (%d cells)", line, cells)
		}
	}
}
