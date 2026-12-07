package api

import "net/http"

// Router returns the full API: every route behind the bearer token except
// /api/health and /api/version. /api/stats is served only with DEBUG.
func Router(st *State) http.Handler {
	s := &server{
		State:          st,
		debug:          st.Config.Debug,
		historySlots:   make(chan struct{}, MaxConcurrentHistoryQueries),
		analyticsSlots: make(chan struct{}, MaxConcurrentAnalyticsQueries),
	}
	return &router{
		routes:     compile(s.routes()),
		fallback:   response{status: http.StatusNotFound},
		authHeader: "Bearer " + st.Config.Token,
	}
}

type server struct {
	*State
	debug bool
	// historySlots bounds the metrics store reads in flight; the store has
	// one reader, so more would only wait. analyticsSlots does the same for
	// the analytics database, so heavy traffic scans cannot starve the
	// metrics history.
	historySlots   chan struct{}
	analyticsSlots chan struct{}
}

func (s *server) routes() []route {
	st := s.Store
	table := []route{
		{"/api/health", func(*request) response { return text("ok") }},
		{"/api/version", func(*request) response { return text(s.Config.Version) }},
		{"/api/cpu/current", s.cpuCurrent},
		{"/api/cpu/history", hostHistory(s, st.CPUHistory, s.cpuRow)},
		{"/api/memory/current", s.memoryCurrent},
		{"/api/memory/history", hostHistory(s, st.MemoryHistory, s.memRow)},
		{"/api/disk/current", s.diskCurrent},
		{"/api/disk/history", s.diskHistory},
		{"/api/container/{containerId}/cpu/history", containerHistory(s, st.ContainerCPUHistory, s.cpuRow)},
		{"/api/container/{containerId}/memory/history", containerHistory(s, st.ContainerMemoryHistory, s.memRow)},
		{"/api/container/{containerId}/disk/current", s.containerDiskCurrent},
		{"/api/container/{containerId}/disk/history", containerHistory(s, st.ContainerDiskHistory, s.containerDiskRow)},
		{"/api/container/{containerId}/network/history", containerHistory(s, st.ContainerNetworkHistory, s.containerNetworkRow)},
		{"/api/network/current", s.networkCurrent},
		{"/api/network/history", hostHistory(s, st.NetworkHistory, s.networkRow)},
		{"/api/load/current", s.loadCurrent},
		{"/api/load/history", hostHistory(s, st.LoadHistory, s.loadRow)},
		{"/api/summary", s.summary},
		{"/api/containers/current", s.containersCurrent},
		{"/api/push-status", s.pushStatus},
		{"/api/push-payload", s.pushPayload},
		{"/api/traffic/apps", s.trafficApps},
		{"/api/traffic/overview", s.overview(scopeServer)},
		{"/api/traffic/paths", s.paths(scopeServer)},
		{"/api/traffic/breakdown/{dimension}", s.breakdown(scopeServer)},
		{"/api/traffic/series", s.series(scopeServer)},
		{"/api/traffic/dashboard", s.dashboard(scopeServer)},
		{"/api/traffic/attribution", s.attribution},
		{"/api/app/{uuid}/traffic/overview", s.overview(scopeApp)},
		{"/api/app/{uuid}/traffic/paths", s.paths(scopeApp)},
		{"/api/app/{uuid}/traffic/breakdown/{dimension}", s.breakdown(scopeApp)},
		{"/api/app/{uuid}/traffic/series", s.series(scopeApp)},
		{"/api/app/{uuid}/traffic/dashboard", s.dashboard(scopeApp)},
		{"/api/resource/{uuid}/traffic/overview", s.overview(scopeResource)},
		{"/api/resource/{uuid}/traffic/paths", s.paths(scopeResource)},
		{"/api/resource/{uuid}/traffic/breakdown/{dimension}", s.breakdown(scopeResource)},
		{"/api/resource/{uuid}/traffic/series", s.series(scopeResource)},
		{"/api/resource/{uuid}/traffic/dashboard", s.dashboard(scopeResource)},
	}
	if s.debug {
		table = append(table, route{"/api/stats", s.stats})
	}
	return table
}
