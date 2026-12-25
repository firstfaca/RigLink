package cli

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"riglink/internal/client"
	"riglink/internal/config"
	"riglink/internal/discovery"
	"riglink/internal/paths"
	"riglink/internal/security"
	"riglink/internal/webui"
)

func runPair(layout paths.Layout, args []string) error {
	fs := flag.NewFlagSet("pair", flag.ContinueOnError)
	addrFlag := fs.String("addr", "", "Direct host endpoint IP:port (e.g. 192.168.1.50:8787)")
	coordURLFlag := fs.String("coord", "", "Optional private Coord URL")
	coordSecretFlag := fs.String("coord-secret", "", "Optional Coord secret")
	relayURLFlag := fs.String("relay", "", "Optional self-hosted Relay URL")
	deviceIDFlag := fs.String("device", "", "Optional device_id when querying Coord")
	codeFlag := fs.String("code", "", "6-digit pairing code")
	nameFlag := fs.String("name", "", "Local device name shown on host")
	udpPortFlag := fs.Int("udp-port", config.DefaultUDPDiscoveryPort, "LAN UDP discovery port")
	autoYes := fs.Bool("yes", false, "Skip interactive fingerprint confirmation (automation only)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	reader := bufio.NewReader(os.Stdin)
	targetAddr := strings.TrimSpace(*addrFlag)
	coordURL := strings.TrimSpace(*coordURLFlag)
	coordSecret := strings.TrimSpace(*coordSecretFlag)
	relayURL := strings.TrimSpace(*relayURLFlag)
	var extraEndpoints []string

	if targetAddr == "" && coordURL == "" {
		fmt.Println("================================================================")
		fmt.Println("  RigLink Pair (Controller Setup)")
		fmt.Println("================================================================")
		fmt.Println("  Choose how to locate the desktop host:")
		fmt.Println("    1) LAN UDP Auto-Discovery (same network / campus subnet)")
		fmt.Println("    2) Lookup via Private Coord server (dynamic campus IP / cross-subnet)")
		fmt.Println("    3) Manual IP:port entry (e.g. 192.168.1.50:8787 or 127.0.0.1:8787)")
		choice := promptLine(reader, "Select [1-3] (default 1): ")
		if choice == "" {
			choice = "1"
		}

		switch choice {
		case "1":
			fmt.Printf("Scanning LAN UDP port %d for RigLink hosts (2.5s)...\n", *udpPortFlag)
			hosts, err := discovery.DiscoverLAN(context.Background(), *udpPortFlag, 2500*time.Millisecond)
			if err != nil {
				fmt.Printf("LAN discovery error: %v\n", err)
			}
			if len(hosts) == 0 {
				fmt.Println("No RigLink host responded to UDP broadcast.")
				targetAddr = promptLine(reader, "Enter host IP:port manually (e.g. 192.168.1.50:8787): ")
			} else {
				fmt.Println("\nDiscovered RigLink host(s):")
				for i, h := range hosts {
					ep := ""
					if len(h.Endpoints) > 0 {
						ep = h.Endpoints[0]
					}
					fmt.Printf("  [%d] %s (%s)  endpoint=%s  cert=%s  mode=%s\n",
						i+1, h.HostName, h.DeviceID, ep, h.CertSHA256Short, h.AccessMode)
				}
				idxStr := promptLine(reader, fmt.Sprintf("Pick host [1-%d] (default 1): ", len(hosts)))
				idx := 1
				if idxStr != "" {
					if v, err := strconv.Atoi(idxStr); err == nil && v >= 1 && v <= len(hosts) {
						idx = v
					}
				}
				chosen := hosts[idx-1]
				if len(chosen.Endpoints) > 0 {
					targetAddr = chosen.Endpoints[0]
					extraEndpoints = append(extraEndpoints, chosen.Endpoints...)
				}
			}

		case "2":
			coordURL = promptLine(reader, "Private Coord URL (e.g. https://coord.example.com): ")
			coordSecret = promptLine(reader, "Coord Secret (X-Coord-Secret): ")

		case "3":
			targetAddr = promptLine(reader, "Host IP:port (default 127.0.0.1:8787): ")
			if targetAddr == "" {
				targetAddr = "127.0.0.1:8787"
			}
		default:
			return fmt.Errorf("invalid selection %q", choice)
		}
	}

	// Query Coord if chosen and no direct address was selected yet.
	if coordURL != "" && targetAddr == "" {
		cc := discovery.NewCoordClient(coordURL, coordSecret)
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()

		var selectedRec *discovery.CoordRecord
		if *deviceIDFlag != "" {
			rec, err := cc.LookupDevice(ctx, *deviceIDFlag)
			if err != nil {
				return fmt.Errorf("lookup device on Coord: %w", err)
			}
			selectedRec = &rec
		} else {
			list, err := cc.ListDevices(ctx)
			if err != nil {
				return fmt.Errorf("list devices from Coord: %w", err)
			}
			if len(list) == 0 {
				return fmt.Errorf("no devices currently registered on Coord %s", coordURL)
			}
			fmt.Println("\nDevices registered on Coord:")
			for i, d := range list {
				status := "offline"
				if d.Online {
					status = "ONLINE"
				}
				fmt.Printf("  [%d] %s (%s)  [%s]  candidates=%v  cert=%s\n",
					i+1, d.HostName, d.DeviceID, status, d.Candidates, d.CertSHA256Short)
			}
			idxStr := promptLine(reader, fmt.Sprintf("Pick device [1-%d] (default 1): ", len(list)))
			idx := 1
			if idxStr != "" {
				if v, err := strconv.Atoi(idxStr); err == nil && v >= 1 && v <= len(list) {
					idx = v
				}
			}
			selectedRec = &list[idx-1]
		}
		if len(selectedRec.Candidates) == 0 {
			return fmt.Errorf("selected Coord device %s has no reachable candidates", selectedRec.DeviceID)
		}
		targetAddr = selectedRec.Candidates[0]
		extraEndpoints = append(extraEndpoints, selectedRec.Candidates...)
	}

	// Catch accidental 6-digit pairing code pasted into Host IP:port field, or support riglink:// ticket directly!
	if strings.HasPrefix(strings.ToLower(targetAddr), "riglink://") {
		t, err := webui.ParseTicket(targetAddr)
		if err != nil {
			return err
		}
		targetAddr = t.Endpoints[0]
		extraEndpoints = append(extraEndpoints, t.Endpoints...)
		if *codeFlag == "" {
			*codeFlag = t.Code
		}
		if coordURL == "" {
			coordURL = t.CoordURL
		}
		*autoYes = true
	} else if len(targetAddr) == 6 {
		allDigits := true
		for i := 0; i < 6; i++ {
			if targetAddr[i] < '0' || targetAddr[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return fmt.Errorf("input %q looks like a 6-digit pairing code, not a Host IP:port (enter e.g. 192.168.1.50:8787 or 127.0.0.1:8787 first)", targetAddr)
		}
	}

	targetAddr = normalizeEndpoint(targetAddr)
	if targetAddr == "" {
		return fmt.Errorf("no host endpoint provided")
	}

	if _, subnetWarn := webui.DetectSubnetMismatch([]string{targetAddr}); subnetWarn != "" {
		fmt.Printf("\n[WARN] %s\n", subnetWarn)
	}

	// Step 1: Probe remote TLS leaf certificate and compute SHA-256 fingerprint.
	fmt.Printf("\nProbing TLS certificate from %s...\n", targetAddr)
	probeCtx, cancelProbe := context.WithTimeout(context.Background(), 8*time.Second)
	certSHA256, err := security.ProbeLeafCertificate(probeCtx, targetAddr)
	cancelProbe()
	if err != nil {
		return fmt.Errorf("failed to probe host TLS certificate at %s: %w", targetAddr, err)
	}

	fmt.Println("----------------------------------------------------------------")
	fmt.Printf("  Host Endpoint    : %s\n", targetAddr)
	fmt.Printf("  Cert Short FP    : %s\n", security.ShortFingerprint(certSHA256))
	fmt.Printf("  Cert Full SHA256 : %s\n", certSHA256)
	fmt.Println("----------------------------------------------------------------")

	if !*autoYes {
		confirm := strings.ToLower(promptLine(reader, "Does Cert Short FP match the desktop console? [y/N]: "))
		if confirm != "y" && confirm != "yes" {
			return fmt.Errorf("pairing aborted: TLS certificate fingerprint not confirmed")
		}
	}

	code := strings.TrimSpace(*codeFlag)
	if code == "" {
		code = promptLine(reader, "Enter 6-digit pairing code shown on desktop: ")
	}
	if code == "" {
		return fmt.Errorf("pairing code cannot be empty")
	}

	deviceName := strings.TrimSpace(*nameFlag)
	if deviceName == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			deviceName = h
		} else {
			deviceName = "riglink-controller"
		}
	}

	// Step 2: Submit pairing code over TLS strictly pinned to confirmed certSHA256.
	fmt.Println("Submitting pairing code over fingerprint-pinned TLS...")
	pairCtx, cancelPair := context.WithTimeout(context.Background(), 15*time.Second)
	pairResp, err := client.SubmitPair(pairCtx, targetAddr, certSHA256, deviceName, code)
	cancelPair()
	if err != nil {
		return fmt.Errorf("pairing failed: %w", err)
	}

	endpoints := mergeEndpoints(targetAddr, extraEndpoints, pairResp.Endpoints)
	peerCfg := config.PeerConfig{
		DeviceID:         pairResp.DeviceID,
		HostName:         pairResp.HostName,
		Endpoints:        endpoints,
		CoordURL:         coordURL,
		CoordSecret:      coordSecret,
		RelayURL:         relayURL,
		AllowPublicRelay: false,
		CertSHA256:       certSHA256,
		Token:            pairResp.Token,
		PairedAt:         time.Now().UTC(),
	}
	if err := config.SavePeerConfig(layout.PeerFile(), peerCfg); err != nil {
		return fmt.Errorf("save peer.json: %w", err)
	}

	fmt.Printf("\n[OK] Paired with %s (%s). Saved credentials to %s\n",
		peerCfg.HostName, peerCfg.DeviceID, layout.PeerFile())

	// Step 3: Automatically run end-to-end link and capability self-check!
	fmt.Println("\nRunning automatic end-to-end link & capability self-check...")
	cli, err := client.New(peerCfg)
	if err != nil {
		return fmt.Errorf("init client for self-check: %w", err)
	}
	checkCtx, cancelCheck := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelCheck()

	route, err := cli.Connect(checkCtx, 2)
	if err != nil {
		return fmt.Errorf("self-check connect failed: %w", err)
	}
	fmt.Printf("  Route         : %s -> %s (avg RTT %.1f ms, loss %.0f%%)\n",
		route.PathType, route.Endpoint, route.AvgRTTMS, route.LossPct)

	steps, allOK := cli.RunSmokeTest(checkCtx)
	for _, st := range steps {
		tag := "PASS"
		if !st.OK {
			tag = "FAIL"
		}
		fmt.Printf("  [%s] %-26s %s\n", tag, st.Name, st.Detail)
	}
	for _, w := range route.Warnings {
		fmt.Printf("  [WARN] %s\n", w)
	}

	if !allOK {
		return fmt.Errorf("pairing saved, but one or more self-check steps failed")
	}
	fmt.Println("\n[READY] End-to-end self-check passed! Run `riglink.exe print-mcp` to get your AI client config.")
	return nil
}

func promptLine(r *bufio.Reader, prompt string) string {
	fmt.Print(prompt)
	line, _ := r.ReadString('\n')
	return strings.TrimSpace(line)
}

func normalizeEndpoint(raw string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, "https://")
	raw = strings.TrimPrefix(raw, "http://")
	raw = strings.TrimRight(raw, "/")
	if raw == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(raw); err == nil {
		return raw
	}
	if ip := net.ParseIP(strings.Trim(raw, "[]")); ip != nil {
		return net.JoinHostPort(ip.String(), "8787")
	}
	if !strings.Contains(raw, ":") {
		return raw + ":8787"
	}
	return raw
}

func mergeEndpoints(primary string, groups ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(ep string) {
		ep = normalizeEndpoint(ep)
		if ep == "" || seen[ep] {
			return
		}
		seen[ep] = true
		out = append(out, ep)
	}
	add(primary)
	for _, g := range groups {
		for _, ep := range g {
			add(ep)
		}
	}
	return out
}
