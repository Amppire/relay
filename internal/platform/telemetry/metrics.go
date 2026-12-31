package telemetry

import (
	"fmt"
	"net/http"
	"sync/atomic"
)

// MetricsCollector tracks core operational telemetry without high-cardinality label explosion
type MetricsCollector struct {
	httpRequestsTotal    uint64
	redirectsTotal       uint64
	secretBurnsTotal     uint64
	pastesCreatedTotal   uint64
	policyDecisionsTotal uint64
	policyDenialsTotal   uint64
}

var DefaultMetrics = &MetricsCollector{}

func (m *MetricsCollector) IncHTTPRequests() {
	atomic.AddUint64(&m.httpRequestsTotal, 1)
}

func (m *MetricsCollector) IncRedirects() {
	atomic.AddUint64(&m.redirectsTotal, 1)
}

func (m *MetricsCollector) IncSecretBurns() {
	atomic.AddUint64(&m.secretBurnsTotal, 1)
}

func (m *MetricsCollector) IncPastesCreated() {
	atomic.AddUint64(&m.pastesCreatedTotal, 1)
}

func (m *MetricsCollector) IncPolicyDecisions(denied bool) {
	atomic.AddUint64(&m.policyDecisionsTotal, 1)
	if denied {
		atomic.AddUint64(&m.policyDenialsTotal, 1)
	}
}

// Middleware increments the HTTP request counter for every processed request.
func (m *MetricsCollector) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.IncHTTPRequests()
		next.ServeHTTP(w, r)
	})
}

// Handler returns Prometheus-compatible metrics exposition
func (m *MetricsCollector) Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		fmt.Fprintf(w, "# HELP relay_http_requests_total Total number of HTTP requests processed.\n")
		fmt.Fprintf(w, "# TYPE relay_http_requests_total counter\n")
		fmt.Fprintf(w, "relay_http_requests_total %d\n\n", atomic.LoadUint64(&m.httpRequestsTotal))

		fmt.Fprintf(w, "# HELP relay_redirects_total Total number of redirect requests resolved.\n")
		fmt.Fprintf(w, "# TYPE relay_redirects_total counter\n")
		fmt.Fprintf(w, "relay_redirects_total %d\n\n", atomic.LoadUint64(&m.redirectsTotal))

		fmt.Fprintf(w, "# HELP relay_secret_burns_total Total single-use secrets burned after read.\n")
		fmt.Fprintf(w, "# TYPE relay_secret_burns_total counter\n")
		fmt.Fprintf(w, "relay_secret_burns_total %d\n\n", atomic.LoadUint64(&m.secretBurnsTotal))

		fmt.Fprintf(w, "# HELP relay_pastes_created_total Total code and text pastes created.\n")
		fmt.Fprintf(w, "# TYPE relay_pastes_created_total counter\n")
		fmt.Fprintf(w, "relay_pastes_created_total %d\n\n", atomic.LoadUint64(&m.pastesCreatedTotal))

		fmt.Fprintf(w, "# HELP relay_policy_decisions_total Total access policy evaluations performed.\n")
		fmt.Fprintf(w, "# TYPE relay_policy_decisions_total counter\n")
		fmt.Fprintf(w, "relay_policy_decisions_total %d\n\n", atomic.LoadUint64(&m.policyDecisionsTotal))

		fmt.Fprintf(w, "# HELP relay_policy_denials_total Total access requests rejected by policy.\n")
		fmt.Fprintf(w, "# TYPE relay_policy_denials_total counter\n")
		fmt.Fprintf(w, "relay_policy_denials_total %d\n", atomic.LoadUint64(&m.policyDenialsTotal))
	}
}
