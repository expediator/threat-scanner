// HTTP API server for ThreatScanner.
package server

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/expediator/threatscanner/internal/cve"
	"github.com/expediator/threatscanner/internal/report"
	"github.com/expediator/threatscanner/internal/scanner"
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
)

type ScanRequest struct {
	Target      string `json:"target" validate:"required"`
	Ports       []int  `json:"ports"`       // nil = 1-1024
	Concurrency int64  `json:"concurrency"` // default 500
	GrabBanner  bool   `json:"grab_banner"`
}

func New() *echo.Echo {
	e := echo.New()
	e.HideBanner = true
	e.Use(middleware.Recover())
	e.Use(middleware.Logger())
	e.Use(middleware.RateLimiter(middleware.NewRateLimiterMemoryStore(20)))

	e.GET("/healthz", func(c echo.Context) error {
		return c.JSON(http.StatusOK, map[string]string{"status": "ok"})
	})

	e.POST("/api/v1/scan", handleScan)
	e.GET("/api/v1/cve/:id", handleCVELookup)
	e.GET("/api/v1/cve/service/:svc", handleCVEByService)

	return e
}

func handleScan(c echo.Context) error {
	var req ScanRequest
	if err := c.Bind(&req); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid request")
	}
	if req.Target == "" {
		return echo.NewHTTPError(http.StatusBadRequest, "target is required")
	}

	// Resolve host — reject if unresolvable
	if _, err := net.LookupHost(req.Target); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "cannot resolve target host")
	}

	if req.Concurrency <= 0 {
		req.Concurrency = 500
	}

	ctx, cancel := context.WithTimeout(c.Request().Context(), 5*time.Minute)
	defer cancel()

	cfg := scanner.ScanConfig{
		Target:      req.Target,
		Ports:       req.Ports,
		Concurrency: req.Concurrency,
		Timeout:     time.Second,
		GrabBanner:  req.GrabBanner,
	}

	ports, err := scanner.ScanPorts(ctx, cfg)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, err.Error())
	}

	osGuess, _ := scanner.GuessTTL(req.Target) // best-effort, ignore error
	r := report.Build(req.Target, ports, osGuess)

	return c.JSON(http.StatusOK, r)
}

func handleCVELookup(c echo.Context) error {
	id := c.Param("id")
	entry, err := cve.LookupByID(id)
	if err != nil {
		return echo.NewHTTPError(http.StatusNotFound, err.Error())
	}
	return c.JSON(http.StatusOK, entry)
}

func handleCVEByService(c echo.Context) error {
	svc := c.Param("svc")
	entries := cve.LookupByService(svc)
	return c.JSON(http.StatusOK, map[string]any{"service": svc, "cves": entries})
}
