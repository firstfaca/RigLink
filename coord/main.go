package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	listen := flag.String("listen", envOr("COORD_LISTEN", ":8790"), "HTTP listen address")
	secret := flag.String("secret", os.Getenv("COORD_SECRET"), "Required shared secret (or COORD_SECRET env)")
	ttlSec := flag.Int("ttl", 90, "Device online heartbeat TTL in seconds")
	enableRelay := flag.Bool("enable-relay", strings.EqualFold(os.Getenv("COORD_ENABLE_RELAY"), "true"), "Enable optional Stage-2 blind-forwarding relay endpoints (/relay/*)")
	flag.Parse()

	if strings.TrimSpace(*secret) == "" {
		log.Fatal("COORD_SECRET (or --secret) is required; refusing to start unauthenticated Coord server")
	}

	srv := NewCoordServer(*secret, time.Duration(*ttlSec)*time.Second, *enableRelay)
	httpServer := &http.Server{
		Addr:              *listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	log.Printf("RigLink private Coord listening on %s (device_ttl=%ds, blind_relay=%v)", *listen, *ttlSec, *enableRelay)
	if err := httpServer.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
