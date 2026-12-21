// CVE lookup and CVSS scoring.
// In production: integrate with NVD API (nvd.nist.gov/developers/vulnerabilities).
// This module provides the data model + lookup interface + a local sample DB
// of well-known CVEs for demonstration without API keys.
package cve

import (
	"fmt"
	"strings"
)

// CVE represents a vulnerability entry.
type CVE struct {
	ID          string  // e.g. "CVE-2021-44228"
	Description string
	CVSSScore   float64 // 0–10
	Severity    string  // "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "NONE"
	Services    []string
	Versions    []string // affected version patterns
	References  []string
}

// well-known CVEs hardcoded for demo/offline operation.
// Real implementation would query NVD API with caching.
var knownCVEs = []CVE{
	{
		ID:          "CVE-2021-44228",
		Description: "Log4Shell: Remote code execution in Apache Log4j2 via JNDI lookup",
		CVSSScore:   10.0,
		Severity:    "CRITICAL",
		Services:    []string{"http", "https"},
		Versions:    []string{"log4j 2.0", "log4j 2.14"},
		References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2021-44228"},
	},
	{
		ID:          "CVE-2022-0778",
		Description: "OpenSSL infinite loop via crafted certificate",
		CVSSScore:   7.5,
		Severity:    "HIGH",
		Services:    []string{"https", "imaps", "smtps", "ssh"},
		Versions:    []string{"openssl < 1.0.2", "openssl < 1.1.1", "openssl < 3.0.2"},
		References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2022-0778"},
	},
	{
		ID:          "CVE-2021-21985",
		Description: "VMware vCenter Server RCE via vSAN Health Check plugin",
		CVSSScore:   9.8,
		Severity:    "CRITICAL",
		Services:    []string{"https"},
		Versions:    []string{"vcenter < 7.0 U2b", "vcenter < 6.7 U3n"},
		References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2021-21985"},
	},
	{
		ID:          "CVE-2019-0708",
		Description: "BlueKeep: Pre-auth RCE in Windows RDP (EternalBlue-like wormable)",
		CVSSScore:   9.8,
		Severity:    "CRITICAL",
		Services:    []string{"rdp"},
		Versions:    []string{"windows 7", "windows server 2008", "windows xp"},
		References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2019-0708"},
	},
	{
		ID:          "CVE-2017-0144",
		Description: "EternalBlue: SMB remote code execution used by WannaCry and NotPetya",
		CVSSScore:   8.1,
		Severity:    "HIGH",
		Services:    []string{"smb"},
		Versions:    []string{"windows < 10 1703"},
		References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2017-0144"},
	},
	{
		ID:          "CVE-2021-26855",
		Description: "ProxyLogon: SSRF in Microsoft Exchange Server allowing bypass of auth",
		CVSSScore:   9.1,
		Severity:    "CRITICAL",
		Services:    []string{"https", "smtp"},
		Versions:    []string{"exchange 2013", "exchange 2016", "exchange 2019"},
		References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2021-26855"},
	},
	{
		ID:          "CVE-2022-26134",
		Description: "Confluence Server OGNL injection RCE",
		CVSSScore:   9.8,
		Severity:    "CRITICAL",
		Services:    []string{"http", "https"},
		Versions:    []string{"confluence < 7.18.1"},
		References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2022-26134"},
	},
	{
		ID:          "CVE-2023-23397",
		Description: "Microsoft Outlook NTLM hash stealing via calendar invite",
		CVSSScore:   9.8,
		Severity:    "CRITICAL",
		Services:    []string{"smtp"},
		Versions:    []string{"outlook 2013-2021"},
		References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2023-23397"},
	},
}

// SeverityFromScore returns CVSS severity bucket.
func SeverityFromScore(score float64) string {
	switch {
	case score >= 9.0:
		return "CRITICAL"
	case score >= 7.0:
		return "HIGH"
	case score >= 4.0:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	default:
		return "NONE"
	}
}

// LookupByService returns CVEs that affect a given service name.
func LookupByService(service string) []CVE {
	service = strings.ToLower(service)
	var matches []CVE
	for _, c := range knownCVEs {
		for _, s := range c.Services {
			if strings.EqualFold(s, service) {
				matches = append(matches, c)
				break
			}
		}
	}
	return matches
}

// LookupByID fetches a specific CVE.
func LookupByID(id string) (*CVE, error) {
	for i := range knownCVEs {
		if strings.EqualFold(knownCVEs[i].ID, id) {
			return &knownCVEs[i], nil
		}
	}
	return nil, fmt.Errorf("CVE %s not found in local database", id)
}

// ScoreToRisk converts a CVSS score to a human-readable risk label.
func ScoreToRisk(score float64) string {
	switch SeverityFromScore(score) {
	case "CRITICAL":
		return "🔴 CRITICAL"
	case "HIGH":
		return "🟠 HIGH"
	case "MEDIUM":
		return "🟡 MEDIUM"
	case "LOW":
		return "🟢 LOW"
	default:
		return "⚪ NONE"
	}
}
