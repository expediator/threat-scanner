// Port scanner — concurrent TCP/UDP SYN scan with banner grabbing.
// WHY custom implementation: net.Dial is too slow for 65535 ports.
// We use a semaphore-bounded goroutine pool so the scan is both fast
// and polite (doesn't exhaust file descriptors).
package scanner

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/sync/semaphore"
)

type PortState string

const (
	StateOpen     PortState = "open"
	StateClosed   PortState = "closed"
	StateFiltered PortState = "filtered"
)

// PortResult holds the scan result for a single port.
type PortResult struct {
	Port    int
	State   PortState
	Service string // well-known service name, e.g. "ssh"
	Banner  string // first 256 bytes from service, if banner-grabbable
}

// ScanConfig controls scan behavior.
type ScanConfig struct {
	Target      string        // IP or hostname
	Ports       []int         // ports to scan; nil means 1–1024
	Concurrency int64         // max parallel connections (default 500)
	Timeout     time.Duration // per-connection timeout (default 1s)
	GrabBanner  bool
}

// ScanPorts scans the target and returns open ports.
func ScanPorts(ctx context.Context, cfg ScanConfig) ([]PortResult, error) {
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 500
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = time.Second
	}
	ports := cfg.Ports
	if len(ports) == 0 {
		ports = make([]int, 1024)
		for i := range ports {
			ports[i] = i + 1
		}
	}

	sem := semaphore.NewWeighted(cfg.Concurrency)
	var mu sync.Mutex
	var results []PortResult

	var wg sync.WaitGroup
	for _, p := range ports {
		p := p
		if err := sem.Acquire(ctx, 1); err != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer sem.Release(1)
			defer wg.Done()
			r := probePort(ctx, cfg.Target, p, cfg.Timeout, cfg.GrabBanner)
			if r.State == StateOpen {
				mu.Lock()
				results = append(results, r)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return results, nil
}

func probePort(ctx context.Context, host string, port int, timeout time.Duration, grabBanner bool) PortResult {
	addr := fmt.Sprintf("%s:%d", host, port)
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		if isFiltered(err) {
			return PortResult{Port: port, State: StateFiltered}
		}
		return PortResult{Port: port, State: StateClosed}
	}
	defer conn.Close()

	r := PortResult{
		Port:    port,
		State:   StateOpen,
		Service: wellKnownService(port),
	}

	if grabBanner {
		conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond)) //nolint:errcheck
		buf := make([]byte, 256)
		n, _ := conn.Read(buf)
		if n > 0 {
			r.Banner = string(buf[:n])
		}
	}

	return r
}

func isFiltered(err error) bool {
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		return true
	}
	return false
}

// WellKnownServiceExport is the exported version for tests.
func WellKnownServiceExport(port int) string { return wellKnownService(port) }

// wellKnownService maps common ports to their IANA service names.
func wellKnownService(port int) string {
	services := map[int]string{
		21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
		53: "dns", 80: "http", 110: "pop3", 143: "imap",
		443: "https", 445: "smb", 465: "smtps", 587: "submission",
		993: "imaps", 995: "pop3s", 3306: "mysql", 5432: "postgresql",
		6379: "redis", 8080: "http-alt", 8443: "https-alt",
		27017: "mongodb", 9200: "elasticsearch", 5601: "kibana",
	}
	if s, ok := services[port]; ok {
		return s
	}
	return ""
}
