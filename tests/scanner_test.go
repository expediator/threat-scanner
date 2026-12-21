package tests

import (
	"testing"

	"github.com/expediator/threatscanner/internal/cve"
	"github.com/expediator/threatscanner/internal/report"
	"github.com/expediator/threatscanner/internal/scanner"
)

func TestWellKnownServiceMapping(t *testing.T) {
	cases := []struct {
		port    int
		service string
	}{
		{22, "ssh"},
		{80, "http"},
		{443, "https"},
		{3306, "mysql"},
		{5432, "postgresql"},
		{6379, "redis"},
	}
	for _, tc := range cases {
		got := scanner.WellKnownServiceExport(tc.port)
		if got != tc.service {
			t.Errorf("port %d: want %q, got %q", tc.port, tc.service, got)
		}
	}
}

func TestCVESeverityScoring(t *testing.T) {
	cases := []struct {
		score    float64
		expected string
	}{
		{10.0, "CRITICAL"},
		{9.0, "CRITICAL"},
		{8.9, "HIGH"},
		{7.0, "HIGH"},
		{6.9, "MEDIUM"},
		{4.0, "MEDIUM"},
		{3.9, "LOW"},
		{0.1, "LOW"},
		{0.0, "NONE"},
	}
	for _, tc := range cases {
		got := cve.SeverityFromScore(tc.score)
		if got != tc.expected {
			t.Errorf("score %.1f: want %q, got %q", tc.score, tc.expected, got)
		}
	}
}

func TestCVELookupByService(t *testing.T) {
	cves := cve.LookupByService("smb")
	if len(cves) == 0 {
		t.Fatal("expected CVEs for SMB service")
	}
	for _, c := range cves {
		if c.ID == "" || c.CVSSScore <= 0 {
			t.Errorf("invalid CVE entry: %+v", c)
		}
	}
}

func TestCVELookupByID(t *testing.T) {
	c, err := cve.LookupByID("CVE-2021-44228")
	if err != nil {
		t.Fatal(err)
	}
	if c.CVSSScore != 10.0 {
		t.Errorf("Log4Shell should be CVSS 10.0, got %.1f", c.CVSSScore)
	}
}

func TestReportBuildSortsByCVSS(t *testing.T) {
	ports := []scanner.PortResult{
		{Port: 445, State: scanner.StateOpen, Service: "smb"},
		{Port: 22, State: scanner.StateOpen, Service: "ssh"},
		{Port: 80, State: scanner.StateOpen, Service: "http"},
	}
	r := report.Build("127.0.0.1", ports, nil)

	for i := 1; i < len(r.Findings); i++ {
		if r.Findings[i].MaxCVSS > r.Findings[i-1].MaxCVSS {
			t.Errorf("findings not sorted by CVSS: index %d (%.1f) > index %d (%.1f)",
				i, r.Findings[i].MaxCVSS, i-1, r.Findings[i-1].MaxCVSS)
		}
	}
}

func TestReportSummaryCount(t *testing.T) {
	ports := []scanner.PortResult{
		{Port: 445, State: scanner.StateOpen, Service: "smb"},   // has CVE
		{Port: 9999, State: scanner.StateOpen, Service: ""},     // unknown service
	}
	r := report.Build("127.0.0.1", ports, nil)
	if r.Summary.OpenPorts != 2 {
		t.Errorf("expected 2 open ports, got %d", r.Summary.OpenPorts)
	}
}
