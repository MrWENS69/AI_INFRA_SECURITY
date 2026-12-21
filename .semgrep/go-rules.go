// Test cases for .semgrep/go-rules.yml (semgrep --test). Deliberately vulnerable: excluded from scans.
package main

import (
	"crypto/tls"
	"database/sql"
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
)

func commands(name string) {
	// ruleid: go-shell-command-from-variable
	exec.Command("sh", "-c", "tar czf backup.tgz "+name).Run()
	// ruleid: go-shell-command-from-variable
	exec.Command("/bin/bash", "-c", fmt.Sprintf("ls %s", name)).Run()
	// ok: go-shell-command-from-variable
	exec.Command("sh", "-c", "uptime").Run()
	// ok: go-shell-command-from-variable
	exec.Command("tar", "czf", "backup.tgz", name).Run()
}

func queries(db *sql.DB, id string) {
	// ruleid: go-sql-built-from-strings
	db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", id))
	// ruleid: go-sql-built-from-strings
	db.Exec("DELETE FROM orders WHERE id = " + id)
	// ok: go-sql-built-from-strings
	db.Query("SELECT * FROM users WHERE id = $1", id)
}

func clients() {
	// ruleid: go-tls-verification-disabled
	_ = &tls.Config{InsecureSkipVerify: true}
	cfg := &tls.Config{}
	// ruleid: go-tls-verification-disabled
	cfg.InsecureSkipVerify = true
	// ok: go-tls-verification-disabled
	_ = &tls.Config{MinVersion: tls.VersionTLS12}
	if insecure {
		// ok: go-tls-verification-disabled
		cfg.InsecureSkipVerify = true
	}
	switch option {
	case "insecure_skip_verify":
		// ok: go-tls-verification-disabled
		cfg.InsecureSkipVerify = true
	}
}

func newSessionToken() string {
	// ruleid: go-weak-random-for-secrets
	return fmt.Sprintf("%d", rand.Int63())
}

func shuffleOrder() int {
	// ok: go-weak-random-for-secrets
	return rand.Intn(10)
}

func files(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	// ruleid: go-path-from-request
	data, _ := os.ReadFile("/srv/files/" + name)
	w.Write(data)
	// ok: go-path-from-request
	safe, _ := os.ReadFile(filepath.Join("/srv/files", filepath.Base(name)))
	w.Write(safe)
}
