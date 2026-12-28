package cli

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"riglink/internal/client"
	"riglink/internal/desktop"
	"riglink/internal/mcp"
	"riglink/internal/paths"
	"riglink/internal/updater"
	"riglink/internal/version"
	"riglink/internal/webui"
)

// Run dispatches CLI subcommands, or launches the standalone native desktop window
// (no browser, no terminal console) when double-clicked with no arguments.
func Run(args []string) int {
	layout, err := paths.DefaultLayout()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[riglink] fatal: %v\n", err)
		return 1
	}
	// Best-effort cleanup of any leftover update artifacts from a previous upgrade.
	if olds, globErr := filepath.Glob(filepath.Join(layout.BaseDir, "riglink.old*.exe")); globErr == nil {
		for _, oldPath := range olds {
			_ = os.Remove(oldPath)
		}
	}
	_ = os.Remove(filepath.Join(layout.BaseDir, ".riglink-setup-update.exe"))

	// Default double-click launch: open standalone native desktop window silently (zero console).
	if len(args) == 0 {
		if err := runDesktopApp(layout, nil); err != nil {
			fmt.Fprintf(os.Stderr, "[riglink] error: %v\n", err)
			return 1
		}
		return 0
	}

	cmd := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]

	// `mcp` strictly uses piped stdio JSON-RPC without attaching a parent console.
	if cmd == "mcp" {
		if err := runMCP(layout); err != nil {
			fmt.Fprintf(os.Stderr, "[riglink mcp] error: %v\n", err)
			return 1
		}
		return 0
	}

	if cmd == "ui" || cmd == "app" {
		if err := runDesktopApp(layout, rest); err != nil {
			attachParentConsoleIfNeeded()
			fmt.Fprintf(os.Stderr, "[riglink ui] error: %v\n", err)
			return 1
		}
		return 0
	}

	// For CLI commands invoked from PowerShell/CMD on a -H=windowsgui binary,
	// attach to the parent console if stdout is not already redirected.
	attachParentConsoleIfNeeded()

	switch cmd {
	case "web":
		if err := runWebFallback(layout, rest); err != nil {
			fmt.Fprintf(os.Stderr, "[riglink web] error: %v\n", err)
			return 1
		}
		return 0

	case "cli", "menu":
		return runInteractiveMenu(layout)

	case "serve":
		if err := runServe(layout); err != nil {
			fmt.Fprintf(os.Stderr, "[riglink serve] error: %v\n", err)
			return 1
		}
		return 0

	case "pair":
		if err := runPair(layout, rest); err != nil {
			fmt.Fprintf(os.Stderr, "[riglink pair] error: %v\n", err)
			return 1
		}
		return 0

	case "status":
		if err := runStatus(layout, rest); err != nil {
			fmt.Fprintf(os.Stderr, "[riglink status] error: %v\n", err)
			return 1
		}
		return 0

	case "print-mcp":
		if err := runPrintMCP(); err != nil {
			fmt.Fprintf(os.Stderr, "[riglink print-mcp] error: %v\n", err)
			return 1
		}
		return 0

	case "update":
		if err := runUpdate(layout, rest); err != nil {
			fmt.Fprintf(os.Stderr, "[riglink update] error: %v\n", err)
			return 1
		}
		return 0

	case "-v", "--version", "version":
		fmt.Printf("riglink %s\n", version.Display())
		return 0

	case "-h", "--help", "help":
		printUsage()
		return 0

	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", cmd)
		printUsage()
		return 2
	}
}

func runDesktopApp(layout paths.Layout, args []string) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	useBrowser := fs.Bool("browser", false, "Open in system browser instead of native desktop window")
	port := fs.Int("port", 0, "Optional local loopback port (default ephemeral :0)")
	startTray := fs.Bool("tray", false, "Start minimized in the Windows system tray")
	autostartHost := fs.Bool("autostart-host", false, "Automatically start Host Mode on launch")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *useBrowser {
		return runWebFallback(layout, nil)
	}

	// Enforce single desktop instance per portable directory: double-clicking
	// riglink.exe while minimized to the tray wakes the existing window instead
	// of spawning a second process and duplicate tray icon.
	instLock, alreadyRunning, lockErr := desktop.AcquireSingleInstance(layout.BaseDir, !*startTray)
	if lockErr == nil && alreadyRunning {
		return nil
	}
	if instLock != nil {
		defer instLock.Release()
	}

	exePath, err := paths.ExePath()
	if err != nil {
		exePath = "riglink.exe"
	}
	srv, err := webui.NewServer(layout, exePath)
	if err != nil {
		return err
	}
	srv.SetBeforeRelaunch(func() {
		desktop.CleanupActiveTrays()
		if instLock != nil {
			instLock.Release()
		}
	})
	if *autostartHost || srv.CurrentPrefs().AutoStartHost {
		_ = srv.StartHostBackground()
	}

	uiURL, stopServer, err := srv.StartBackground(*port)
	if err != nil {
		return err
	}
	defer stopServer()

	err = desktop.Run(desktop.Options{
		Title:         "RigLink",
		URL:           uiURL,
		BaseDir:       layout.BaseDir,
		Width:         1040,
		Height:        640,
		StartHidden:   *startTray,
		IsHostRunning: srv.IsHostRunning,
		CloseAction: func() string {
			return srv.CurrentPrefs().CloseAction
		},
		Language: func() string {
			return srv.CurrentPrefs().Language
		},
	})
	if err != nil {
		// Graceful fallback only if WebView2 runtime is missing on an older OS.
		stopServer()
		attachParentConsoleIfNeeded()
		fmt.Fprintf(os.Stderr, "[RigLink] %v — falling back to browser console...\n", err)
		return runWebFallback(layout, nil)
	}
	return nil
}

func runWebFallback(layout paths.Layout, args []string) error {
	fs := flag.NewFlagSet("web", flag.ContinueOnError)
	port := fs.Int("port", 8786, "Preferred local loopback port (127.0.0.1)")
	noOpen := fs.Bool("no-open", false, "Do not automatically open the browser")
	if err := fs.Parse(args); err != nil {
		return err
	}
	exePath, err := paths.ExePath()
	if err != nil {
		exePath = "riglink.exe"
	}
	srv, err := webui.NewServer(layout, exePath)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	_, err = srv.ListenAndServe(ctx, *port, !*noOpen)
	return err
}

type mcpPoolRouter struct {
	pool *client.Pool
}

func (r mcpPoolRouter) ResolveBackend(target string) (mcp.ToolBackend, mcp.TargetInfo, int, error) {
	cli, entry, total, err := r.pool.ClientFor(target)
	if err != nil {
		return nil, mcp.TargetInfo{}, total, err
	}
	return cli, mcp.TargetInfo{
		ID:          entry.ID,
		DeviceID:    entry.DeviceID,
		HostName:    entry.HostName,
		Alias:       entry.Alias,
		DisplayName: entry.DisplayName(),
	}, total, nil
}

func (r mcpPoolRouter) ListPeers(ctx context.Context, probe bool) ([]mcp.PeerListItem, string, error) {
	peers, activeID, err := r.pool.ListPeers(ctx, probe)
	if err != nil {
		return nil, "", err
	}
	out := make([]mcp.PeerListItem, len(peers))
	for i, p := range peers {
		out[i] = mcp.PeerListItem{
			ID:          p.ID,
			DeviceID:    p.DeviceID,
			HostName:    p.HostName,
			Alias:       p.Alias,
			DisplayName: p.DisplayName,
			Enabled:     p.Enabled,
			Active:      p.Active,
			CertShort:   p.CertShort,
			Endpoints:   p.Endpoints,
			Online:      p.Online,
			RTTMS:       p.RTTMS,
			Endpoint:    p.Endpoint,
			Error:       p.Error,
		}
	}
	return out, activeID, nil
}

func runMCP(layout paths.Layout) error {
	// Hot-reloading PeerPool reads peers.json (and legacy peer.json) on demand so
	// newly paired workstations become immediately usable without restarting the IDE.
	pool := client.NewPool(layout.PeersFile(), layout.PeerFile())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := mcp.NewMultiServer(mcpPoolRouter{pool: pool}, os.Stdin, os.Stdout, os.Stderr)
	return srv.Serve(ctx)
}

func runInteractiveMenu(layout paths.Layout) int {
	reader := bufio.NewReader(os.Stdin)
	for {
		fmt.Println()
		fmt.Println("================================================================")
		fmt.Println("  RigLink - Portable Remote Workstation & MCP Bridge (CLI Menu)")
		fmt.Printf("  Base Dir: %s\n", layout.BaseDir)
		fmt.Println("================================================================")
		fmt.Println("  1) serve     - Start Desktop Host (HTTPS + GPU Scheduler)")
		fmt.Println("  2) pair      - Pair Laptop Controller & Run Self-Check")
		fmt.Println("  3) status    - Diagnose Link, TLS Pin & GPU Status")
		fmt.Println("  4) mcp       - Run stdio MCP Server (normally launched by AI)")
		fmt.Println("  5) print-mcp - Print mcpServers JSON Snippet for AI Client")
		fmt.Println("  6) ui        - Open Native Desktop Window")
		fmt.Println("  0) Exit")
		fmt.Println("----------------------------------------------------------------")

		choice := promptLine(reader, "Select [0-6]: ")
		switch choice {
		case "1":
			if err := runServe(layout); err != nil {
				fmt.Fprintf(os.Stderr, "\n[ERROR] %v\n", err)
				waitEnter(reader)
			}
		case "2":
			if err := runPair(layout, nil); err != nil {
				fmt.Fprintf(os.Stderr, "\n[ERROR] %v\n", err)
			}
			waitEnter(reader)
		case "3":
			ans := strings.ToLower(promptLine(reader, "Include --smoke test (read-only cmd + job queue)? [y/N]: "))
			var sArgs []string
			if ans == "y" || ans == "yes" {
				sArgs = []string{"--smoke"}
			}
			if err := runStatus(layout, sArgs); err != nil {
				fmt.Fprintf(os.Stderr, "\n[ERROR] %v\n", err)
			}
			waitEnter(reader)
		case "4":
			if err := runMCP(layout); err != nil {
				fmt.Fprintf(os.Stderr, "\n[ERROR] %v\n", err)
				waitEnter(reader)
			}
			return 0
		case "5":
			fmt.Println()
			if err := runPrintMCP(); err != nil {
				fmt.Fprintf(os.Stderr, "\n[ERROR] %v\n", err)
			}
			waitEnter(reader)
		case "6":
			if err := runDesktopApp(layout, nil); err != nil {
				fmt.Fprintf(os.Stderr, "\n[ERROR] %v\n", err)
				waitEnter(reader)
			}
		case "0", "q", "exit":
			return 0
		default:
			fmt.Println("Please enter a number between 0 and 6.")
		}
	}
}

func waitEnter(r *bufio.Reader) {
	fmt.Print("\nPress Enter to return to menu...")
	_, _ = r.ReadString('\n')
}

func runUpdate(layout paths.Layout, args []string) error {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	apply := fs.Bool("apply", false, "Download, SHA-256 verify, and apply the update if available")
	if err := fs.Parse(args); err != nil {
		return err
	}
	u := updater.New()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	fmt.Printf("Checking for updates (current: %s, manifest: %s)...\n", version.Version, u.ManifestURL)
	chk, err := u.Check(ctx, version.Version, layout.BaseDir)
	if err != nil {
		return err
	}
	fmt.Printf("Install Mode : %s\n", chk.InstallKind)
	fmt.Printf("Latest       : %s (%s)\n", chk.LatestVersion, chk.NotesURL)
	if !chk.HasUpdate {
		fmt.Println("Already up to date.")
		return nil
	}
	if !*apply {
		fmt.Println("Update available! Run `riglink.exe update --apply` to download, SHA-256 verify, and install.")
		return nil
	}
	exePath, err := paths.ExePath()
	if err != nil {
		return err
	}
	res, err := u.Apply(ctx, chk, exePath, layout.BaseDir, func(done, total int64) {
		if total > 0 {
			fmt.Printf("\rDownloading... %.1f%% (%d / %d bytes)", float64(done)*100/float64(total), done, total)
		}
	})
	fmt.Println()
	if err != nil {
		return err
	}
	fmt.Printf("[OK] %s (SHA-256: %s)\n", res.Message, res.SHA256)
	return nil
}

func printUsage() {
	fmt.Println(`RigLink - Portable Windows Remote Workstation & MCP Bridge

Usage:
  riglink.exe                  Launch standalone native desktop window (hidden console + tray)
  riglink.exe ui [--browser]   Launch desktop window (or --browser fallback)
  riglink.exe cli              Open classic terminal interactive menu (1-6)
  riglink.exe serve            Start headless desktop host (HTTPS, discovery, GPU jobs)
  riglink.exe pair [flags]     Pair controller with desktop host & run auto self-check
  riglink.exe status [--smoke] Diagnose route, RTT/loss, proxy/TUN, TLS pin, auth & GPU
  riglink.exe mcp              Start stdio JSON-RPC 2.0 MCP server (stdout JSON-only)
  riglink.exe print-mcp        Print mcpServers JSON snippet with current exe path
  riglink.exe update [--apply] Check GitHub Releases and apply SHA-256 verified update
  riglink.exe --version        Print current RigLink version`)
}
