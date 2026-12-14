package ingress

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/coollabsio/sentinel/internal/control/corrosion"
	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// TestIssuerOrdersFromPebble runs the certificate issuer against a real ACME
// server. It needs INGRESS_PEBBLE_DIRECTORY (the Pebble directory URL),
// INGRESS_PEBBLE_CA (Pebble's minica PEM), root for port 80 on 127.0.0.78,
// and DNS for sslip.io. Nothing may listen on 127.0.0.80:80. Pebble validates HTTP-01 on port 80, for example:
//
//	docker run -d --network host -v $PWD/pebble.json:/config.json \
//	  ghcr.io/letsencrypt/pebble -config /config.json
//
// with listenAddress 127.0.0.1:24000 and httpPort 80 in pebble.json. When
// the validityPeriod of Pebble's default profile is below ten minutes, for
// example 90 seconds, the test also waits until CertMagic renews the
// certificate by itself.
// Corrosion is a fake on 127.0.0.77:8080 that runs the real SQL on SQLite,
// and 127.0.0.78:80 serves the stored challenges, like Caddy does.
func TestIssuerOrdersFromPebble(t *testing.T) {
	directory := os.Getenv("INGRESS_PEBBLE_DIRECTORY")
	if directory == "" {
		t.Skip("INGRESS_PEBBLE_DIRECTORY is not set")
	}
	caPEM, err := os.ReadFile(os.Getenv("INGRESS_PEBBLE_CA"))
	if err != nil {
		t.Fatal(err)
	}
	db := fakeCorrosion(t, "127.0.0.77:8080")
	serveChallenges(t, db, "127.0.0.78:80")

	root := t.TempDir()
	for file, contents := range map[string]string{corrosion.OwnerFile: "127.0.0.77\n", corrosion.NodeNameFile: "issuer\n"} {
		if err := host.AtomicWrite(filepath.Join(root, file), []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	request := &controlv1.IngressReconcileRequest{
		Enabled: true, TlsEnabled: true, TlsKey: bytes.Repeat([]byte{7}, keyLength), TlsIssuer: true,
		AcmeDirectoryUrl: directory, IngressPublicIps: []string{"127.0.0.78", "127.0.0.80"}, AcmeCaPem: string(caPEM),
	}
	if err := validateTLSRequest(request); err != nil {
		t.Fatal(err)
	}
	if err := applyTLS(root, request); err != nil {
		t.Fatal(err)
	}
	const name = "app.127-0-0-78.sslip.io"
	mustExec(t, db, "INSERT INTO ingress_http_routes (host, workload_id, namespace, port, revision) VALUES (?, 'web', 'default', 3000, 1)", name)
	mustExec(t, db, "INSERT INTO ingress_http_routes (host, workload_id, namespace, port, revision, http_only) VALUES ('plain.127-0-0-78.sslip.io', 'web', 'default', 3000, 1, 1)")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	interval := renewCheckInterval
	renewCheckInterval = 5 * time.Second
	t.Cleanup(func() { renewCheckInterval = interval })
	var state *certIssuer
	t.Cleanup(func() {
		if state != nil {
			state.stop()
		}
	})
	if err := tick(ctx, root, &state); err != nil {
		t.Fatal(err)
	}
	certificate := waitForRow(t, db, name, func(row certificateRow) bool { return row.status == "issued" })
	if certificate.message != "" {
		t.Fatalf("certificate row %+v", certificate)
	}
	keys := readKeys(root)
	if _, err := usableKey(keys, storedCertificate{name, certificate.certificatePEM, certificate.keySealed}, host.UnixSeconds()); err != nil {
		t.Fatalf("the issued certificate is not usable: %v", err)
	}
	if certificate.notAfter != notAfter(certificate.certificatePEM) || certificate.notAfter <= host.UnixSeconds() {
		t.Fatalf("not_after %d", certificate.notAfter)
	}
	var count int
	db.QueryRow("SELECT COUNT(*) FROM tls_certificates WHERE host = 'plain.127-0-0-78.sslip.io'").Scan(&count)
	if count != 0 {
		t.Fatal("an HTTP-only route must not get a certificate")
	}
	db.QueryRow("SELECT COUNT(*) FROM acme_challenges").Scan(&count)
	if count != 0 {
		t.Fatal("the challenges of an order must be deleted")
	}
	var sealedAccount string
	db.QueryRow("SELECT credentials_sealed FROM acme_accounts WHERE directory_url = ?", directory).Scan(&sealedAccount)
	plain, err := openAny(keys, accountContext(directory), sealedAccount)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := decodeCredentials(plain); err != nil {
		t.Fatal(err)
	}

	// An issued certificate is not ordered again.
	if err := tick(ctx, root, &state); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second)
	if again := storedRow(t, db, name); again.certificatePEM != certificate.certificatePEM {
		t.Fatal("an issued certificate was ordered again")
	}

	// A new issuer restores the stored account and replaces a pending row.
	state.stop()
	state = nil
	mustExec(t, db, "UPDATE tls_certificates SET status = 'pending' WHERE host = ?", name)
	if err := tick(ctx, root, &state); err != nil {
		t.Fatal(err)
	}
	waitForRow(t, db, name, func(row certificateRow) bool {
		return row.status == "issued" && row.certificatePEM != certificate.certificatePEM
	})
	var accounts []string
	rows, err := db.Query("SELECT credentials_sealed FROM acme_accounts")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var sealed string
		rows.Scan(&sealed)
		accounts = append(accounts, sealed)
	}
	rows.Close()
	if len(accounts) != 1 || accounts[0] != sealedAccount {
		t.Fatal("the new issuer must reuse the stored account")
	}

	// CertMagic renews a short certificate by itself.
	replaced := storedRow(t, db, name)
	if leaf, ok := leafCertificate(replaced.certificatePEM); ok && leaf.NotAfter.Sub(leaf.NotBefore) < 10*time.Minute {
		waitForRow(t, db, name, func(row certificateRow) bool {
			return row.status == "issued" && row.certificatePEM != replaced.certificatePEM
		})
	}

	// A host that resolves elsewhere is not ordered.
	const elsewhere = "app.127-0-0-79.sslip.io"
	mustExec(t, db, "INSERT INTO ingress_http_routes (host, workload_id, namespace, port, revision) VALUES (?, 'web', 'default', 3000, 1)", elsewhere)
	if err := tick(ctx, root, &state); err != nil {
		t.Fatal(err)
	}
	if row := storedRow(t, db, elsewhere); row.status != "dns_mismatch" || row.message != elsewhere+" resolves to 127.0.0.79, not to an ingress server." {
		t.Fatalf("dns mismatch row %+v", row)
	}

	// An order fails when an ingress address that the host resolves to does
	// not serve the challenge.
	const unserved = "app.127-0-0-80.sslip.io"
	mustExec(t, db, "INSERT INTO ingress_http_routes (host, workload_id, namespace, port, revision) VALUES (?, 'web', 'default', 3000, 1)", unserved)
	if err := tick(ctx, root, &state); err != nil {
		t.Fatal(err)
	}
	row := waitForRow(t, db, unserved, func(row certificateRow) bool { return row.status == "failed" })
	if !strings.Contains(row.message, "The ingress server 127.0.0.80 does not serve the challenge for "+unserved+".") {
		t.Fatalf("failed row %+v", row)
	}
}

// waitForRow waits until the certificate row of name matches done.
func waitForRow(t *testing.T, db *sql.DB, name string, done func(certificateRow) bool) certificateRow {
	t.Helper()
	deadline := time.Now().Add(3 * time.Minute)
	for {
		var row certificateRow
		err := db.QueryRow("SELECT certificate_pem, key_sealed, status, error, not_after FROM tls_certificates WHERE host = ?", name).
			Scan(&row.certificatePEM, &row.keySealed, &row.status, &row.message, &row.notAfter)
		if err == nil && done(row) {
			return row
		}
		if time.Now().After(deadline) {
			t.Fatalf("certificate row of %s: %+v %v", name, row, err)
		}
		time.Sleep(time.Second)
	}
}

type certificateRow struct {
	certificatePEM, keySealed, status, message string
	notAfter                                   int64
}

func storedRow(t *testing.T, db *sql.DB, name string) certificateRow {
	t.Helper()
	var row certificateRow
	if err := db.QueryRow("SELECT certificate_pem, key_sealed, status, error, not_after FROM tls_certificates WHERE host = ?", name).
		Scan(&row.certificatePEM, &row.keySealed, &row.status, &row.message, &row.notAfter); err != nil {
		t.Fatal(err)
	}
	return row
}

func mustExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

func listen(t *testing.T, address string, handler http.Handler) {
	t.Helper()
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })
}

// fakeCorrosion serves Corrosion's /v1/queries and /v1/transactions on
// address with an SQLite database that holds the Corrosion schema.
func fakeCorrosion(t *testing.T, address string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file::memory:?cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	for _, statement := range strings.Split(corrosion.Schema(), ";\n") {
		if strings.TrimSpace(statement) != "" {
			mustExec(t, db, statement)
		}
	}
	statement := func(raw json.RawMessage) (string, []any, error) {
		var text string
		if json.Unmarshal(raw, &text) == nil {
			return text, nil, nil
		}
		var pair []json.RawMessage
		var params []any
		if err := json.Unmarshal(raw, &pair); err != nil || len(pair) != 2 {
			return "", nil, fmt.Errorf("invalid statement")
		}
		if err := json.Unmarshal(pair[0], &text); err != nil {
			return "", nil, err
		}
		decoder := json.NewDecoder(bytes.NewReader(pair[1]))
		decoder.UseNumber()
		if err := decoder.Decode(&params); err != nil {
			return "", nil, err
		}
		for i, param := range params {
			if number, ok := param.(json.Number); ok {
				params[i], _ = number.Int64()
			}
		}
		return text, params, nil
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/queries", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		query, params, err := statement(body)
		encoder := json.NewEncoder(w)
		if err != nil {
			encoder.Encode(map[string]any{"error": err.Error()})
			return
		}
		rows, err := db.Query(query, params...)
		if err != nil {
			encoder.Encode(map[string]any{"error": err.Error()})
			return
		}
		defer rows.Close()
		columns, _ := rows.Columns()
		encoder.Encode(map[string]any{"columns": columns})
		for index := 1; rows.Next(); index++ {
			cells := make([]any, len(columns))
			pointers := make([]any, len(columns))
			for i := range cells {
				pointers[i] = &cells[i]
			}
			rows.Scan(pointers...)
			for i, cell := range cells {
				if b, ok := cell.([]byte); ok {
					cells[i] = string(b)
				}
			}
			encoder.Encode(map[string]any{"row": []any{index, cells}})
		}
		encoder.Encode(map[string]any{"eoq": map[string]any{"time": 0}})
	})
	mux.HandleFunc("POST /v1/transactions", func(w http.ResponseWriter, r *http.Request) {
		var statements []json.RawMessage
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &statements); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		tx, _ := db.Begin()
		for _, raw := range statements {
			query, params, err := statement(raw)
			if err == nil {
				_, err = tx.Exec(query, params...)
			}
			if err != nil {
				tx.Rollback()
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		tx.Commit()
		w.Write([]byte(`{"results":[]}`))
	})
	listen(t, address, mux)
	return db
}

// serveChallenges answers HTTP-01 challenges from acme_challenges, as the
// rendered Caddy configuration does.
func serveChallenges(t *testing.T, db *sql.DB, address string) {
	t.Helper()
	listen(t, address, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.URL.Path, "/.well-known/acme-challenge/")
		name, _, found := strings.Cut(r.Host, ":")
		if !found {
			name = r.Host
		}
		var answer string
		if !ok || db.QueryRow("SELECT key_authorization FROM acme_challenges WHERE token = ? AND host = ?", token, name).Scan(&answer) != nil {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(answer))
	}))
}
