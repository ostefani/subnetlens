// Copyright (c) 2026 Olha Stefanishyna. MIT License.
package tui

import (
	"time"

	"github.com/ostefani/subnetlens/models"
	"github.com/ostefani/subnetlens/scanner"
	"github.com/ostefani/subnetlens/scanner/discovery"
)

func (m Model) visibleHosts() []*models.Host {
	if m.visibleCache != nil || len(m.hosts) == 0 {
		return m.visibleCache
	}
	return m.computeVisibleHosts()
}

// refreshListing rebuilds the visible set after a sort/filter keypress. The
// offset and cursor are clamped because filtering can shrink the list under
// the cursor.
func (m *Model) refreshListing() {
	m.rebuildVisibleHosts()
	m.clampSelection()
	m.clampTableOffset()
	m.ensureSelectionVisible()
	m.invalidateTableCache()
}

// computeVisibleHosts drops the local machine, applies the --filter
// expression plus the weak/no-open-ports toggles, then sorts. It always
// returns a fresh slice so sorting never reorders the arrival-ordered
// m.hosts backing store. Order refreshes when hosts arrive and on every
// sort/filter keypress — not on every in-place host update.
func (m Model) computeVisibleHosts() []*models.Host {
	visible := filterVisibleHosts(m.hosts, m.local)
	filtered := make([]*models.Host, 0, len(visible))
	for _, host := range visible {
		if host == nil {
			continue
		}
		snapshot := host.Snapshot()
		if m.hideWeak && snapshot.Weak {
			continue
		}
		if m.hideNoOpenPorts && len(snapshot.OpenPorts()) == 0 {
			continue
		}
		if m.filter != nil && !m.filter.Matches(snapshot) {
			continue
		}
		filtered = append(filtered, host)
	}
	scanner.SortHosts(filtered, m.sortOrder)
	return filtered
}

func (m *Model) applyHostBatch(hosts []*models.Host) {
	visibleDirty := false
	tableDirty := false

	for _, host := range hosts {
		if host == nil || host.IP() == "" {
			continue
		}

		tableDirty = true
		if m.upsertHostNoRefresh(host) {
			visibleDirty = true
		}
	}

	if visibleDirty {
		m.rebuildVisibleHosts()
		m.clampSelection()
		m.clampTableOffset()
		m.ensureSelectionVisible()
	}
	if tableDirty {
		m.invalidateTableCache()
	}
	m.clampDetailOffset()
}

// moveSelection moves the table cursor; the viewport follows the cursor so the
// selected row stays visible.
func (m *Model) moveSelection(delta int) {
	if delta == 0 {
		return
	}
	m.setSelection(m.selected + delta)
}

func (m *Model) setSelection(index int) {
	visible := m.visibleHosts()
	if len(visible) == 0 {
		m.selected = 0
		return
	}
	index = clamp(index, 0, len(visible)-1)
	if index == m.selected {
		m.ensureSelectionVisible()
		return
	}
	m.selected = index
	m.ensureSelectionVisible()
	m.invalidateTableCache()
}

func (m *Model) clampSelection() {
	visible := m.visibleHosts()
	if len(visible) == 0 {
		m.selected = 0
		return
	}
	m.selected = clamp(m.selected, 0, len(visible)-1)
}

// ensureSelectionVisible scrolls the table just enough to keep the cursor in
// view after cursor moves, listing rebuilds, or resizes.
func (m *Model) ensureSelectionVisible() {
	visible := m.visibleHosts()
	if len(visible) == 0 {
		return
	}
	viewport := m.hostTableViewport(visible)
	if viewport.rows == 0 {
		return
	}
	switch {
	case m.selected < viewport.start:
		m.setTableOffset(m.selected)
	case m.selected >= viewport.end:
		m.setTableOffset(m.selected - viewport.rows + 1)
	}
}

func (m *Model) setTableOffset(offset int) {
	previous := m.tableOffset
	m.tableOffset = offset
	m.clampTableOffset()
	if m.tableOffset != previous {
		m.invalidateTableCache()
	}
}

func (m *Model) clampTableOffset() {
	if m.tableOffset < 0 {
		m.tableOffset = 0
		return
	}
	maxOffset := m.maxTableOffset()
	if m.tableOffset > maxOffset {
		m.tableOffset = maxOffset
	}
}

func (m Model) maxTableOffset() int {
	visibleHosts := m.visibleHosts()
	viewport := m.hostTableViewport(visibleHosts)
	if viewport.rows == 0 {
		return 0
	}
	maxOffset := len(visibleHosts) - viewport.rows
	if maxOffset < 0 {
		return 0
	}
	return maxOffset
}

func (m Model) tablePageStep() int {
	viewport := m.hostTableViewport(m.visibleHosts())
	if viewport.rows <= 1 {
		return 1
	}
	return viewport.rows - 1
}

func (m *Model) upsertHostNoRefresh(host *models.Host) bool {
	if host == nil {
		return false
	}

	ip := host.IP()
	if ip == "" {
		return false
	}

	if idx, exists := m.hostIndex[ip]; exists {
		// Keep the streamed order stable while refreshing the pointer in case
		// the final result slice carries the authoritative host instance.
		if m.hosts[idx] == host {
			return false
		}
		m.hosts[idx] = host
		return true
	}

	m.hostIndex[ip] = len(m.hosts)
	m.hosts = append(m.hosts, host)
	return true
}

func (m *Model) mergeHosts(hosts []*models.Host) {
	m.applyHostBatch(hosts)
}

func filterVisibleHosts(hosts []*models.Host, local discovery.LocalDiscoveryInfo) []*models.Host {
	if !local.InScanRange || local.IP == "" {
		return hosts
	}

	visible := make([]*models.Host, 0, len(hosts))
	for _, host := range hosts {
		if host == nil || host.IP() == local.IP {
			continue
		}
		visible = append(visible, host)
	}
	return visible
}

func (m *Model) rebuildVisibleHosts() {
	m.visibleCache = m.computeVisibleHosts()
}

// --- Detail view ---

// openDetail opens the fullscreen detail view for the selected host. The
// snapshot is captured for fallback; rendering re-reads the live host so
// streamed updates keep showing while the detail view is open.
func (m *Model) openDetail() {
	visible := m.visibleHosts()
	if len(visible) == 0 {
		return
	}
	m.clampSelection()
	host := visible[m.selected]
	if host == nil {
		return
	}
	m.detailOpen = true
	m.detailIP = host.IP()
	m.detailSnapshot = host.Snapshot()
	m.detailOffset = 0
}

// closeDetail returns to the table, moving the cursor to the host that was
// shown so Esc lands back in context.
func (m *Model) closeDetail() {
	if m.detailIP != "" {
		for i, host := range m.visibleHosts() {
			if host != nil && host.IP() == m.detailIP {
				m.selected = i
				break
			}
		}
	}
	m.detailOpen = false
	m.detailIP = ""
	m.detailSnapshot = models.HostSnapshot{}
	m.detailOffset = 0
	m.ensureSelectionVisible()
	m.invalidateTableCache()
}

// currentDetailSnapshot resolves the live host behind the detail view by IP.
// It reads the live host on every render; the stored snapshot is only a
// fallback for states where the lookup cannot succeed.
func (m Model) currentDetailSnapshot(now time.Time) models.HostSnapshot {
	if m.detailIP != "" {
		if idx, ok := m.hostIndex[m.detailIP]; ok && idx >= 0 && idx < len(m.hosts) {
			if host := m.hosts[idx]; host != nil {
				return host.SnapshotAt(now)
			}
		}
	}
	return m.detailSnapshot
}

// stepDetail moves the detail view to the neighboring visible host.
func (m *Model) stepDetail(delta int) {
	visible := m.visibleHosts()
	if len(visible) == 0 {
		return
	}
	index := -1
	for i, host := range visible {
		if host != nil && host.IP() == m.detailIP {
			index = i
			break
		}
	}
	if index < 0 {
		index = clamp(m.selected, 0, len(visible)-1)
	} else {
		index = clamp(index+delta, 0, len(visible)-1)
	}
	host := visible[index]
	if host == nil {
		return
	}
	m.selected = index
	m.detailIP = host.IP()
	m.detailSnapshot = host.Snapshot()
	m.detailOffset = 0
	m.ensureSelectionVisible()
	m.invalidateTableCache()
}

func (m *Model) scrollDetail(delta int) {
	if delta == 0 {
		return
	}
	m.setDetailOffset(m.detailOffset + delta)
}

func (m *Model) setDetailOffset(offset int) {
	m.detailOffset = offset
	m.clampDetailOffset()
}

func (m *Model) clampDetailOffset() {
	if !m.detailOpen {
		m.detailOffset = 0
		return
	}
	if m.detailOffset < 0 {
		m.detailOffset = 0
		return
	}
	if maxOffset := m.maxDetailOffset(); m.detailOffset > maxOffset {
		m.detailOffset = maxOffset
	}
}

func (m Model) maxDetailOffset() int {
	if !m.detailOpen {
		return 0
	}
	rows := m.detailViewportRows()
	if rows <= 0 {
		return 0
	}
	maxOffset := len(m.detailContentLines()) - rows
	if maxOffset < 0 {
		return 0
	}
	return maxOffset
}

func (m Model) detailPageStep() int {
	if rows := m.detailViewportRows(); rows > 1 {
		return rows - 1
	}
	return 1
}
