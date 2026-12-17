package webui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandlerServesIndexAndSPAFallback(t *testing.T) {
	handler, err := Handler()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/", "/scan/list", "/vulnerabilities?task_id=1"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s status = %d", path, recorder.Code)
		}
		if !strings.Contains(strings.ToLower(recorder.Body.String()), "<!doctype html") {
			t.Fatalf("%s did not return index.html", path)
		}
		if recorder.Header().Get("Cache-Control") != "no-cache" {
			t.Fatalf("%s cache-control = %q", path, recorder.Header().Get("Cache-Control"))
		}
	}
}
