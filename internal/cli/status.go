package cli

import (
	"context"
	"flag"
	"fmt"
	"strings"
	"time"

	"riglink/internal/client"
	"riglink/internal/config"
	"riglink/internal/paths"
	"riglink/internal/security"
)

func runStatus(layout paths.Layout, args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	smoke := fs.Bool("smoke", false, "Run read-only command + async job queue smoke test")
	if err := fs.Parse(args); err != nil {
		return err
	}

	peer, err := config.LoadPeerConfig(layout.PeerFile())
	if err != nil {
		return fmt.Errorf("cannot load peer.json (%v); run `riglink.exe pair` first", err)
	}

	cli, err := client.New(peer)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	route, connErr := cli.Connect(ctx, 4)

	fmt.Println("================================================================")
	fmt.Println("  RigLink Link & Workstation Diagnostics (status)")
	fmt.Println("================================================================")
	fmt.Printf("  Target Peer   : %s (%s)\n", peer.HostName, peer.DeviceID)
	fmt.Printf("  Peer Config   : %s\n", layout.PeerFile())
	if peer.CoordURL != "" {
		coordStatus := "synced"
		if route.CoordError != "" {
			coordStatus = "error: " + route.CoordError
		}
		fmt.Printf("  Private Coord : %s (%s)\n", peer.CoordURL, coordStatus)
	} else {
		fmt.Println("  Private Coord : not configured (direct/LAN mode)")
	}
	if peer.RelayURL != "" {
		fmt.Printf("  Private Relay : %s (allow_public_relay=false)\n", peer.RelayURL)
	} else {
		fmt.Println("  Private Relay : not configured (allow_public_relay=false)")
	}

	if connErr != nil {
		fmt.Printf("  Selected Path : UNREACHABLE (%v)\n", connErr)
	} else {
		fmt.Printf("  Selected Path : %s  ->  %s\n", route.PathType, route.Endpoint)
		fmt.Printf("  Avg RTT / Loss: %.1f ms  |  %.0f%% loss\n", route.AvgRTTMS, route.LossPct)
	}

	if len(route.Candidates) > 0 {
		fmt.Println("  Candidates    :")
		for _, c := range route.Candidates {
			if c.Reachable {
				fmt.Printf("    - %-24s REACHABLE  avg=%.1fms  loss=%.0f%%\n", c.Address, c.AvgRTTMS, c.LossPct)
			} else {
				fmt.Printf("    - %-24s FAILED     (%s)\n", c.Address, trimErr(c.Error))
			}
		}
	}
	if route.P2PNote != "" {
		fmt.Printf("  P2P Detail    : %s\n", route.P2PNote)
	}

	// Proxy / TUN / VPN interference report
	if len(route.Warnings) > 0 {
		fmt.Println("  Proxy/TUN     : WARNING(S) DETECTED")
		for _, w := range route.Warnings {
			fmt.Printf("    [!] %s\n", w)
		}
	} else {
		fmt.Println("  Proxy/TUN     : OK (no obvious local proxy or VPN/TUN interference)")
	}

	if connErr != nil {
		fmt.Println("================================================================")
		return connErr
	}

	// TLS Fingerprint Pinning + Auth Verification
	fmt.Println("----------------------------------------------------------------")
	pingResp, pingErr := cli.Ping(ctx)
	if pingErr != nil {
		fmt.Printf("  TLS Pin Check : FAILED or UNREACHABLE (%v)\n", pingErr)
		fmt.Println("  Auth Status   : FAILED")
		fmt.Println("================================================================")
		return pingErr
	}
	fmt.Printf("  TLS Pin Check : VERIFIED (SHA-256 %s)\n", security.ShortFingerprint(peer.CertSHA256))
	fmt.Printf("  Auth Status   : OK (Bearer Token accepted, access_mode=%s)\n", pingResp.AccessMode)

	// Host & GPU telemetry
	info, infoErr := cli.HostInfo(ctx, false)
	if infoErr != nil {
		fmt.Printf("  Host Info     : ERROR (%v)\n", infoErr)
	} else {
		fmt.Println("----------------------------------------------------------------")
		fmt.Printf("  Remote Host   : %s (%s/%s, %d CPUs, RAM %d/%d MB free)\n",
			info.HostName, info.OS, info.Arch, info.NumCPU, info.MemoryAvailMB, info.MemoryTotalMB)
		fmt.Printf("  Access Policy : %s", info.AccessMode)
		if len(info.AllowedRoots) > 0 {
			fmt.Printf("  roots=%v", info.AllowedRoots)
		}
		fmt.Printf("  shell=%v (%s)\n", info.EnableShell, info.DefaultShell)
		fmt.Printf("  Active Jobs   : running=%d  waiting_gpu=%d  queued=%d\n",
			info.ActiveJobSummary.Running, info.ActiveJobSummary.WaitingGPU, info.ActiveJobSummary.Queued)

		if len(info.Disks) > 0 {
			var parts []string
			for _, d := range info.Disks {
				parts = append(parts, fmt.Sprintf("%s %.1f/%.1f GB free", d.Path, d.FreeGB, d.TotalGB))
			}
			fmt.Printf("  Disks         : %s\n", strings.Join(parts, " | "))
		}

		if info.GPU.Available && len(info.GPU.GPUs) > 0 {
			for _, g := range info.GPU.GPUs {
				fmt.Printf("  GPU [%d]       : %s  VRAM %d/%d MB used (%d MB free)  Util %d%%\n",
					g.Index, g.Name, g.MemoryUsedMB, g.MemoryTotalMB, g.MemoryFreeMB, g.UtilPercent)
				if len(g.Processes) > 0 {
					var ps []string
					for _, p := range g.Processes {
						ps = append(ps, fmt.Sprintf("%s(pid=%d, %d MB)", p.ProcessName, p.PID, p.UsedMB))
					}
					fmt.Printf("  GPU Processes : %s\n", strings.Join(ps, ", "))
				} else {
					fmt.Println("  GPU Processes : idle (0 compute processes)")
				}
			}
		} else {
			fmt.Printf("  GPU           : unavailable (%s)\n", info.GPU.Note)
		}
		fmt.Printf("  Toolchains    : %d discovered (Python/Conda/uv/Git/Node/FFmpeg etc.)\n", len(info.Envs))
	}

	if *smoke {
		fmt.Println("----------------------------------------------------------------")
		fmt.Println("  Smoke Test (--smoke):")
		steps, allOK := cli.RunSmokeTest(ctx)
		for _, st := range steps {
			tag := "PASS"
			if !st.OK {
				tag = "FAIL"
			}
			fmt.Printf("    [%s] %-26s %s\n", tag, st.Name, st.Detail)
		}
		fmt.Println("================================================================")
		if !allOK {
			return fmt.Errorf("one or more smoke test checks failed")
		}
		return nil
	}

	fmt.Println("================================================================")
	return nil
}

func trimErr(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 72 {
		return s[:72] + "..."
	}
	return s
}
