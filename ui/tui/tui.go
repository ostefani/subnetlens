// Copyright (c) 2026 Olha Stefanishyna. MIT License.
package tui

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/ostefani/subnetlens/models"
	"github.com/ostefani/subnetlens/scanner"
	"github.com/ostefani/subnetlens/scanner/discovery"
)

const (
	randomizedMACLabel = "Randomized MAC*"

	hostBatchSize = 16
)

// --- Messages ---

type hostsFoundMsg struct{ hosts []*models.Host }
type progressMsg struct{ done, total int }
type issueMsg struct{ issue models.ScanIssue }
type detailRefreshMsg struct{}
type scanDoneMsg struct {
	result     *models.ScanResult
	finalDone  int
	finalTotal int
}

// --- Model ---

type Model struct {
	opts         models.ScanOptions
	socketBudget int
	warnings     []string
	local        discovery.LocalDiscoveryInfo
	hostCh       chan *models.Host
	progCh       chan [2]int
	issueCh      chan models.ScanIssue
	hosts        []*models.Host
	visibleCache []*models.Host
	tableCache   *tableRenderCache
	hostIndex    map[string]int
	done         int
	total        int
	finished     bool
	aliveHosts   int
	aliveCountOK bool
	result       *models.ScanResult
	err          error
	windowWidth  int
	windowHeight int
	tableOffset  int
	selected     int

	detailOpen           bool
	detailIP             string
	detailSnapshot       models.HostSnapshot
	detailOffset         int
	detailRefreshPending bool // Preserve across close/reopen until the in-flight tick arrives.

	sortOrder       string
	hideWeak        bool
	hideNoOpenPorts bool
	filter          *scanner.HostFilter
	filterExpr      string
}

func New(opts models.ScanOptions, socketBudget int, warnings []string) Model {
	// The CLI validates --sort/--filter strictly before the TUI starts; here
	// invalid values degrade to the unfiltered discovery listing instead of
	// failing a run that already passed validation.
	sortOrder := scanner.DefaultSortOrder(opts.Sort)
	filterExpr := strings.TrimSpace(opts.Filter)
	var filter *scanner.HostFilter
	if filterExpr != "" {
		if parsed, err := scanner.ParseHostFilter(filterExpr); err == nil {
			filter = parsed
		} else {
			filterExpr = ""
		}
	}
	return Model{
		opts:         opts,
		socketBudget: socketBudget,
		warnings:     warnings,
		local:        discovery.LocalDiscoveryInfoForTarget(opts.Subnet),
		hostCh:       make(chan *models.Host, 32),
		progCh:       make(chan [2]int, 32),
		issueCh:      make(chan models.ScanIssue, 16),
		tableCache:   &tableRenderCache{dirty: true},
		hostIndex:    make(map[string]int),
		windowWidth:  defaultWindowWidth,
		windowHeight: defaultWindowHeight,
		sortOrder:    sortOrder,
		filter:       filter,
		filterExpr:   filterExpr,
	}
}

func (m Model) Init() tea.Cmd {
	return tea.Batch(
		runScanCmd(m.opts, m.socketBudget, m.hostCh, m.progCh, m.issueCh),
		waitForHostCmd(m.hostCh),
		waitForProgressCmd(m.progCh),
		waitForIssueCmd(m.issueCh),
	)
}

// --- Update ---

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		if m.detailOpen {
			switch msg.String() {
			case "q", "ctrl+c":
				return m, tea.Quit
			case "esc":
				m.closeDetail()
			case "up", "k":
				m.scrollDetail(-1)
			case "down", "j":
				m.scrollDetail(1)
			case "pgup", "b":
				m.scrollDetail(-m.detailPageStep())
			case "pgdown", " ":
				m.scrollDetail(m.detailPageStep())
			case "home", "g":
				m.setDetailOffset(0)
			case "end", "G":
				m.setDetailOffset(m.maxDetailOffset())
			case "n":
				m.stepDetail(1)
			case "p":
				m.stepDetail(-1)
			}
			return m, nil
		}
		switch msg.String() {
		case "q", "ctrl+c":
			return m, tea.Quit
		case "enter":
			m.openDetail()
			if m.detailOpen && !m.detailRefreshPending {
				m.detailRefreshPending = true
				return m, refreshDetailCmd()
			}
		case "up", "k":
			m.moveSelection(-1)
		case "down", "j":
			m.moveSelection(1)
		case "pgup", "b":
			m.moveSelection(-m.tablePageStep())
		case "pgdown", " ":
			m.moveSelection(m.tablePageStep())
		case "home", "g":
			m.setSelection(0)
		case "end", "G":
			m.setSelection(len(m.visibleHosts()) - 1)
		case "s":
			m.sortOrder = scanner.NextSortOrder(m.sortOrder)
			m.refreshListing()
		case "w":
			m.hideWeak = !m.hideWeak
			m.refreshListing()
		case "o":
			m.hideNoOpenPorts = !m.hideNoOpenPorts
			m.refreshListing()
		case "c":
			m.hideWeak = false
			m.hideNoOpenPorts = false
			m.filter = nil
			m.filterExpr = ""
			m.refreshListing()
		}
		return m, nil

	case detailRefreshMsg:
		if !m.detailOpen {
			m.detailRefreshPending = false
			return m, nil
		}
		// View re-reads the live host on every render; no snapshot is cached here.
		// Expiry can remove evidence rows even after scanning has finished.
		m.clampDetailOffset()
		return m, refreshDetailCmd()

	case tea.WindowSizeMsg:
		m.windowWidth = msg.Width
		m.windowHeight = msg.Height
		m.clampTableOffset()
		m.ensureSelectionVisible()
		m.clampDetailOffset()
		m.invalidateTableCache()
		return m, nil

	case hostsFoundMsg:
		m.applyHostBatch(msg.hosts)
		return m, waitForHostCmd(m.hostCh)

	case progressMsg:
		if m.finished {
			return m, nil
		}
		m.done = msg.done
		m.total = msg.total
		return m, waitForProgressCmd(m.progCh)

	case issueMsg:
		m.warnings = append(m.warnings, msg.issue.String())
		return m, waitForIssueCmd(m.issueCh)

	case scanDoneMsg:
		m.finished = true
		m.result = msg.result
		m.aliveHosts = countAliveHosts(msg.result.Hosts)
		m.aliveCountOK = true
		m.mergeHosts(msg.result.Hosts)
		m.clampTableOffset()
		m.clampDetailOffset()
		switch {
		case msg.finalTotal > 0:
			m.total = msg.finalTotal
			m.done = msg.finalTotal
		case m.total > 0:
			m.done = m.total
		default:
			m.done = msg.finalDone
		}
		return m, nil
	}

	return m, nil
}

// Run starts the TUI program and returns the finished scan result, or nil
// when the user quits before the scan completes.
func Run(opts models.ScanOptions, socketBudget int, warnings []string) (*models.ScanResult, error) {
	m := New(opts, socketBudget, warnings)
	p := tea.NewProgram(m, tea.WithAltScreen())
	final, err := p.Run()
	if err != nil {
		return nil, err
	}
	if model, ok := final.(Model); ok {
		return model.result, nil
	}
	return nil, nil
}
