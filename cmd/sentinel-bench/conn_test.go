package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestBenchConnKeepsAliveAndRecoversClosedConnections(t *testing.T) {
	var dials atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/prefix/missing" {
			w.WriteHeader(http.StatusNotFound)
		}
		w.Write([]byte(`{"ok":true}`))
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			dials.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	tgt, err := parseTarget(srv.URL+"/prefix", "tok", 5)
	if err != nil {
		t.Fatal(err)
	}
	conn := tgt.conn()
	defer conn.close()
	for range 50 {
		if status, _, err := conn.get("/api/health"); err != nil || status != 200 {
			t.Fatalf("get = %d, %v; want 200", status, err)
		}
	}
	if status, _, err := conn.get("/missing"); err != nil || status != 404 {
		t.Fatalf("get missing = %d, %v; want 404", status, err)
	}
	if n := dials.Load(); n != 1 {
		t.Fatalf("%d connections for 51 requests, want 1", n)
	}

	// The server dropping the idle connection costs a redial, not a failure.
	srv.CloseClientConnections()
	if status, _, err := conn.get("/api/health"); err != nil || status != 200 {
		t.Fatalf("get after server close = %d, %v; want 200", status, err)
	}
	if n := dials.Load(); n != 2 {
		t.Fatalf("%d connections, want 2 after one redial", n)
	}
}
