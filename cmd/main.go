package main

import (
	"log"
	"os"

	"github.com/expediator/threatscanner/server"
)

func main() {
	addr := envOr("HTTP_ADDR", ":8090")
	e := server.New()
	log.Printf("ThreatScanner API listening on %s", addr)
	if err := e.Start(addr); err != nil {
		log.Fatalf("server: %v", err)
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
