package authentik

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestErrorsHideTokenAndBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("<html>secret internal page</html>"))
	}))
	defer srv.Close()
	_, err := New(srv.URL, "tok-123", srv.Client()).AppsForUser(context.Background(), 1)
	if err == nil || StatusOf(err) != http.StatusForbidden {
		t.Fatalf("err = %v", err)
	}
	if msg := err.Error(); strings.Contains(msg, "tok-123") || strings.Contains(msg, "secret internal") || !strings.Contains(msg, "text/html") {
		t.Fatalf("error message = %q", msg)
	}
}

func TestNonJSONAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html>login</html>"))
	}))
	defer srv.Close()
	if _, err := New(srv.URL, "t", srv.Client()).Me(context.Background()); err == nil || !strings.Contains(err.Error(), "not JSON") {
		t.Fatalf("err = %v", err)
	}
}

func TestListStopsOnNonAdvancingNext(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		// A broken server that always says the next page is 1.
		w.Write([]byte(`{"pagination":{"next":1},"results":[{"slug":"a"}]}`))
	}))
	defer srv.Close()
	apps, err := New(srv.URL, "t", srv.Client()).AppsForUser(context.Background(), 1)
	if err != nil || len(apps) != 1 || calls != 1 {
		t.Fatalf("apps %v err %v calls %d", apps, err, calls)
	}
}
