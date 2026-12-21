// Threat report aggregator — combines port results, OS fingerprint, and CVE matches.
package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/expediator/threatscanner/internal/cve"
	"github.com/expediator/threatscanner/internal/scanner"
)

// Finding represents a single security finding.
type Finding struct {
	Port     int
	Service  string
	Banner   string
	CVEs     []cve.CVE
	Severity string // highest CVE severity for this port
	MaxCVSS  float64
}

// Report is the full scan result for a target.
type Report struct {
	Target    string
	ScannedAt time.Time
	OS        *scanner.OSGuess
	Ports     []scanner.PortResult
	Findings  []Finding
	Summary   Summary
}

// Summary provides counts by severity.
type Summary struct {
	OpenPorts int
	Critical  int
	High      int
	Medium    int
	Low       int
	TotalCVEs int
}

// Build creates a Report from raw scan outputs.
func Build(target string, ports []scanner.PortResult, os *scanner.OSGuess) *Report {
	r := &Report{
		Target:    target,
		ScannedAt: time.Now().UTC(),
		OS:        os,
		Ports:     ports,
	}

	for _, p := range ports {
		service := p.Service
		if service == "" {
			continue
		}
		cves := cve.LookupByService(service)
		if len(cves) == 0 {
			continue
		}

		var maxScore float64
		for _, c := range cves {
			if c.CVSSScore > maxScore {
				maxScore = c.CVSSScore
			}
		}

		f := Finding{
			Port:     p.Port,
			Service:  service,
			Banner:   p.Banner,
			CVEs:     cves,
			Severity: cve.SeverityFromScore(maxScore),
			MaxCVSS:  maxScore,
		}
		r.Findings = append(r.Findings, f)
	}

	// Sort findings: highest CVSS first
	sort.Slice(r.Findings, func(i, j int) bool {
		return r.Findings[i].MaxCVSS > r.Findings[j].MaxCVSS
	})

	r.Summary = summarize(r)
	return r
}

func summarize(r *Report) Summary {
	s := Summary{OpenPorts: len(r.Ports)}
	for _, f := range r.Findings {
		s.TotalCVEs += len(f.CVEs)
		switch f.Severity {
		case "CRITICAL":
			s.Critical++
		case "HIGH":
			s.High++
		case "MEDIUM":
			s.Medium++
		case "LOW":
			s.Low++
		}
	}
	return s
}

// TextReport renders a human-readable report.
func TextReport(r *Report) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("═══════════════════════════════════════════════════════\n"))
	sb.WriteString(fmt.Sprintf("  THREAT SCANNER REPORT\n"))
	sb.WriteString(fmt.Sprintf("  Target : %s\n", r.Target))
	sb.WriteString(fmt.Sprintf("  Scanned: %s\n", r.ScannedAt.Format(time.RFC3339)))
	if r.OS != nil {
		sb.WriteString(fmt.Sprintf("  OS     : %s (%s confidence) — %s\n", r.OS.OS, r.OS.Confidence, r.OS.Evidence))
	}
	sb.WriteString(fmt.Sprintf("═══════════════════════════════════════════════════════\n\n"))

	sb.WriteString(fmt.Sprintf("SUMMARY: %d open ports | %d critical | %d high | %d medium | %d low\n\n",
		r.Summary.OpenPorts, r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low))

	if len(r.Findings) == 0 {
		sb.WriteString("No CVEs matched open services. Host appears clean (or no CVE data for these services).\n")
		return sb.String()
	}

	sb.WriteString("FINDINGS:\n")
	for _, f := range r.Findings {
		sb.WriteString(fmt.Sprintf("\n  Port %-6d %s (%s)  CVSS %.1f\n",
			f.Port, f.Service, cve.ScoreToRisk(f.MaxCVSS), f.MaxCVSS))
		if f.Banner != "" {
			sb.WriteString(fmt.Sprintf("  Banner: %s\n", strings.TrimSpace(f.Banner[:min(len(f.Banner), 80)])))
		}
		for _, c := range f.CVEs {
			sb.WriteString(fmt.Sprintf("    • %s [%.1f] %s\n", c.ID, c.CVSSScore, c.Description[:min(len(c.Description), 70)]))
		}
	}

	return sb.String()
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
