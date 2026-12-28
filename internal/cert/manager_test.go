package cert

import (
	"path/filepath"
	"testing"
	"time"

	"chainx/internal/crypto"
)

func TestValidateDomain(t *testing.T) {
	valid := []string{"edge.example.com", "a.b.c.io", "my-vpn-1.domain.org"}
	for _, d := range valid {
		if err := ValidateDomain(d); err != nil {
			t.Errorf("ValidateDomain(%q) unexpected error: %v", d, err)
		}
	}
	invalid := []string{"", "localhost", "13.143.128.207", "bad domain.com", "foo.com;rm -rf /", "-bad.com"}
	for _, d := range invalid {
		if err := ValidateDomain(d); err == nil {
			t.Errorf("ValidateDomain(%q) expected error, got nil", d)
		}
	}
}

func TestDryRunIssueAndInspect(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	mgr := NewManager(true)

	var gotDomain, gotSHA string
	err := mgr.StartIssue("edge.example.com", "admin@example.com", certPath, keyPath, "1.2.3.4", true,
		func(domain, sha string, apply bool) error {
			gotDomain = domain
			gotSHA = sha
			return nil
		})
	if err != nil {
		t.Fatalf("StartIssue failed: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st := mgr.Status(certPath)
		if st.JobState != "running" {
			if st.JobState != "succeeded" {
				t.Fatalf("jobState = %s, err = %s, logs = %v", st.JobState, st.LastError, st.Logs)
			}
			if !st.Cert.Exists || st.Cert.Subject != "edge.example.com" || st.Cert.SHA256 == "" {
				t.Fatalf("unexpected CertInfo: %+v", st.Cert)
			}
			if gotDomain != "edge.example.com" || gotSHA != st.Cert.SHA256 {
				t.Fatalf("callback mismatch: domain=%q sha=%q want=%q", gotDomain, gotSHA, st.Cert.SHA256)
			}
			if info := crypto.InspectCert(certPath); !info.SelfSigned {
				t.Errorf("expected dry-run cert to be selfSigned")
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("timed out waiting for dry-run cert issuance")
}
