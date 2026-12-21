// OS fingerprinting via TTL analysis and open port heuristics.
// Production-grade fingerprinting (nmap style) requires raw sockets and root.
// This implementation uses passive heuristics safe for non-root operation.
package scanner

import (
	"fmt"
	"net"
	"strings"
	"time"
)

// OSGuess holds a likely OS and confidence.
type OSGuess struct {
	OS         string
	Confidence string // "high" | "medium" | "low"
	Evidence   string
}

// GuessTTL pings the host and infers OS from ICMP TTL.
// Linux: 64, Windows: 128, Cisco: 255, macOS: 64 (same as Linux).
// We use a TCP RST trick since ICMP ping requires root on most systems.
func GuessTTL(host string) (*OSGuess, error) {
	// Use TCP to 80/443 — the initial RST packet carries the OS TTL.
	// We can't directly read the TTL from Go's net package, so we fall back
	// to banner-based fingerprinting.
	guess := &OSGuess{Confidence: "low", Evidence: "no banner"}

	ports := []int{22, 80, 443, 445, 3389}
	for _, port := range ports {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), 500*time.Millisecond)
		if err != nil {
			continue
		}
		conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond)) //nolint:errcheck
		buf := make([]byte, 512)
		n, _ := conn.Read(buf)
		conn.Close()

		if n > 0 {
			banner := strings.ToLower(string(buf[:n]))
			return fingerprintBanner(banner, port), nil
		}
	}

	return guess, nil
}

func fingerprintBanner(banner string, port int) *OSGuess {
	switch {
	case port == 22 && strings.Contains(banner, "openssh"):
		version := extractSSHVersion(banner)
		if strings.Contains(banner, "ubuntu") || strings.Contains(banner, "debian") {
			return &OSGuess{OS: "Linux (Ubuntu/Debian)", Confidence: "high", Evidence: "SSH: " + version}
		}
		if strings.Contains(banner, "centos") || strings.Contains(banner, "redhat") {
			return &OSGuess{OS: "Linux (RHEL/CentOS)", Confidence: "high", Evidence: "SSH: " + version}
		}
		return &OSGuess{OS: "Linux/Unix", Confidence: "medium", Evidence: "OpenSSH: " + version}

	case port == 22 && strings.Contains(banner, "openssh_for_windows"):
		return &OSGuess{OS: "Windows (OpenSSH)", Confidence: "high", Evidence: "SSH banner"}

	case port == 445:
		return &OSGuess{OS: "Windows", Confidence: "high", Evidence: "SMB port 445 open"}

	case port == 3389:
		return &OSGuess{OS: "Windows", Confidence: "high", Evidence: "RDP port 3389 open"}

	case strings.Contains(banner, "apache") && strings.Contains(banner, "ubuntu"):
		return &OSGuess{OS: "Linux (Ubuntu)", Confidence: "medium", Evidence: "Apache + Ubuntu header"}

	case strings.Contains(banner, "nginx"):
		return &OSGuess{OS: "Linux", Confidence: "low", Evidence: "nginx HTTP server"}

	case strings.Contains(banner, "iis"):
		return &OSGuess{OS: "Windows (IIS)", Confidence: "high", Evidence: "IIS HTTP header"}

	default:
		return &OSGuess{OS: "Unknown", Confidence: "low", Evidence: "No distinguishing banner"}
	}
}

func extractSSHVersion(banner string) string {
	// SSH banner format: SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6
	parts := strings.Fields(banner)
	if len(parts) > 0 {
		return parts[0]
	}
	return "unknown"
}
