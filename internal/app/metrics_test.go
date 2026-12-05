package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMetricsListenerServesHealth(t *testing.T) {
	var down error
	mux := metricsMux(func(context.Context) error { return down })
	get := func(path string) (int, string) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec.Code, rec.Body.String()
	}

	if code, body := get("/healthz"); code != http.StatusOK || !strings.Contains(body, `"ok"`) {
		t.Fatalf("/healthz: %d %s", code, body)
	}
	if code, body := get("/readyz"); code != http.StatusOK || !strings.Contains(body, `"ready"`) {
		t.Fatalf("/readyz ready: %d %s", code, body)
	}
	down = errors.New("redis: connection refused")
	code, body := get("/readyz")
	if code != http.StatusServiceUnavailable || strings.Contains(body, "redis") {
		t.Fatalf("/readyz down: %d %s (the cause stays in the process)", code, body)
	}
	if code, _ := get("/healthz"); code != http.StatusOK {
		t.Fatalf("/healthz while not ready: %d, want 200", code)
	}
	if code, _ := get("/metrics"); code != http.StatusOK {
		t.Fatalf("/metrics: %d", code)
	}
}
