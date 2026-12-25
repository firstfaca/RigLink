package cli

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"riglink/internal/config"
	"riglink/internal/paths"
	"riglink/internal/security"
	"riglink/internal/server"
	"riglink/internal/webui"
)

func runServe(layout paths.Layout) error {
	rt, err := server.StartRuntime(layout, func(line string) {
		fmt.Println(line)
	})
	if err != nil {
		return err
	}
	defer rt.Stop()

	printServeBanner(rt)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Allow host operator to press 'r' + Enter to generate a fresh pairing code & ticket without restarting.
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			cmd := strings.ToLower(strings.TrimSpace(sc.Text()))
			if cmd == "r" || cmd == "rotate" {
				code, exp := rt.Host.Pairing.Rotate()
				ticket := webui.BuildTicket(rt.Endpoints(), rt.CertSHA256, code, rt.Cfg.HostName, rt.Cfg.CoordURL)
				fmt.Printf("\n[%s] [PAIR] New 6-digit pairing code: %s (valid until %s)\n",
					time.Now().Format("15:04:05"), code, exp.Format("15:04:05"))
				fmt.Printf("  One-Click Ticket : %s\n\n", ticket)
			}
		}
	}()

	select {
	case <-ctx.Done():
		fmt.Println("\n[RigLink] Shutting down HTTPS server and terminating active job process trees...")
		rt.Stop()
		fmt.Println("[RigLink] Clean shutdown complete.")
		return nil
	case err := <-rt.Err():
		return err
	}
}

func printServeBanner(rt *server.Runtime) {
	cfg := rt.Cfg
	code, exp, _ := rt.Host.Pairing.Current()
	endpoints := rt.Endpoints()
	ticket := webui.BuildTicket(endpoints, rt.CertSHA256, code, cfg.HostName, cfg.CoordURL)

	fmt.Println("================================================================")
	fmt.Println("  RigLink Remote Workstation Host (serve)")
	fmt.Println("================================================================")
	fmt.Printf("  Portable Dir  : %s\n", rt.Layout.BaseDir)
	if rt.CreatedCfg {
		fmt.Printf("  Config        : %s (NEW default template created)\n", rt.Layout.ConfigFile())
	} else {
		fmt.Printf("  Config        : %s\n", rt.Layout.ConfigFile())
	}
	if rt.CreatedCert {
		fmt.Printf("  TLS Identity  : %s (NEW ECDSA P-256 cert generated)\n", rt.Layout.IdentityFile())
	}
	fmt.Printf("  Device ID     : %s  (Host: %s)\n", cfg.DeviceID, cfg.HostName)
	fmt.Printf("  HTTPS Listen  : %s\n", cfg.ListenAddr)
	fmt.Printf("  Endpoints     : %s\n", strings.Join(endpoints, ", "))
	if cfg.UDPDiscoveryPort > 0 {
		fmt.Printf("  LAN Discovery : UDP :%d (enabled)\n", cfg.UDPDiscoveryPort)
	} else {
		fmt.Println("  LAN Discovery : disabled (udp_discovery_port=0)")
	}
	if cfg.CoordURL != "" {
		fmt.Printf("  Private Coord : %s (P2P UDP=%d)\n", cfg.CoordURL, rt.P2PUDPPort)
	}
	if cfg.RelayURL != "" {
		fmt.Printf("  Private Relay : %s (blind E2E ciphertext only)\n", cfg.RelayURL)
	}
	fmt.Printf("  Paired Clients: %d (stored in devices.json as SHA-256 hashes)\n", rt.Host.Tokens.Count())
	fmt.Printf("  Access Mode   : %s\n", cfg.AccessMode)
	if cfg.AccessMode == config.AccessModeScoped {
		fmt.Printf("  Allowed Roots : %v\n", cfg.AllowedRoots)
		if len(cfg.AllowedRoots) == 0 {
			fmt.Println("  [!] NOTICE    : allowed_roots is empty; add directories in Security & Permissions (or switch to full_host).")
		} else {
			anyExist := false
			for _, r := range cfg.AllowedRoots {
				if _, err := os.Stat(r); err == nil {
					anyExist = true
				}
			}
			if !anyExist {
				fmt.Println("  [!] NOTICE    : None of allowed_roots exist yet; edit config.json or use `riglink.exe ui`.")
			}
		}
	}
	fmt.Println("----------------------------------------------------------------")
	fmt.Println("  SECURITY NOTICE (Windows Permissions):")
	fmt.Println("  - fs_* tools obey access_mode/allowed_roots strictly.")
	fmt.Println("  - exec_cmd/job_start run with the OS permissions of the current")
	fmt.Println("    Windows user. To strictly isolate personal files, run")
	fmt.Println("    `riglink.exe serve` under a dedicated Windows Standard User")
	fmt.Println("    account (e.g. `riglink-agent`).")
	fmt.Println("----------------------------------------------------------------")
	fmt.Printf("  Cert SHA-256  : %s\n", security.ShortFingerprint(rt.CertSHA256))
	fmt.Printf("  Full SHA-256  : %s\n", rt.CertSHA256)
	fmt.Printf("  Pairing Code  : %s  (expires %s | single-use | 5-try lock)\n", code, exp.Format("15:04:05"))
	fmt.Printf("  One-Click URI : %s\n", ticket)
	fmt.Println("----------------------------------------------------------------")
	fmt.Println("  Tip: Type 'r' + Enter to generate a fresh pairing code.")
	fmt.Println("  Press Ctrl+C to stop server and reap active job process trees.")
	fmt.Println("================================================================")
}
