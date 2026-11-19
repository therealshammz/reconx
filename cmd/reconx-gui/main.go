// reconx-gui — Cross-platform report viewer GUI
// Serves an interactive dashboard and opens the system browser.
// Works on Windows, Linux, and macOS.
package main

import (
	"embed"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"time"
)

//go:embed index.html
var guiFiles embed.FS

// version is a var (not a const) so the Makefile's
// -ldflags "-X main.version=..." injection works.
var version = "2.0.0"

func main() {
	port := "8484"
	if p := os.Getenv("RECONX_PORT"); p != "" {
		port = p
	}

	// Check for --no-browser flag
	noBrowser := false
	reportFile := ""
	for i, arg := range os.Args[1:] {
		switch arg {
		case "--no-browser", "-n":
			noBrowser = true
		case "--port", "-p":
			if i+1 < len(os.Args[1:]) {
				port = os.Args[1:][i+1]
			}
		case "--help", "-h":
			printHelp()
			return
		case "--version", "-v":
			fmt.Printf("reconx-gui v%s\n", version)
			return
		default:
			if _, err := os.Stat(arg); err == nil {
				reportFile = arg
			}
		}
	}

	// Create file server for embedded GUI
	guiFS, err := fs.Sub(guiFiles, ".")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	mux := http.NewServeMux()

	// Serve the GUI
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			data, err := guiFS.(fs.ReadFileFS).ReadFile("index.html")
			if err != nil {
				http.Error(w, "Internal error", 500)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(data)
			return
		}
		http.FileServer(http.FS(guiFS)).ServeHTTP(w, r)
	})

	// API: serve report data if a file was provided
	if reportFile != "" {
		mux.HandleFunc("/api/report", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Access-Control-Allow-Origin", "*")
			http.ServeFile(w, r, reportFile)
		})
	}

	// API: list reports in output directory
	mux.HandleFunc("/api/reports", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		// Look for report.json in common locations
		reports := []string{}
		dirs := []string{"./output", "./output_smoketest", "."}
		for _, dir := range dirs {
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if e.Name() == "report.json" {
					reports = append(reports, dir+"/"+e.Name())
				}
			}
		}
		if len(reports) == 0 {
			w.Write([]byte("[]"))
			return
		}
		w.Write([]byte("["))
		for i, r := range reports {
			if i > 0 {
				w.Write([]byte(","))
			}
			fmt.Fprintf(w, `{"path":"%s"}`, r)
		}
		w.Write([]byte("]"))
	})

	// Find available port
	listener, err := net.Listen("tcp", ":"+port)
	if err != nil {
		// Try random port
		listener, err = net.Listen("tcp", ":0")
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: cannot bind port: %v\n", err)
			os.Exit(1)
		}
		port = fmt.Sprintf("%d", listener.Addr().(*net.TCPAddr).Port)
	}

	url := fmt.Sprintf("http://localhost:%s", port)

	fmt.Printf("\n")
	fmt.Printf("  ╔══════════════════════════════════════════╗\n")
	fmt.Printf("  ║       RECONX Report Viewer v%s        ║\n", version)
	fmt.Printf("  ╚══════════════════════════════════════════╝\n")
	fmt.Printf("\n")
	fmt.Printf("  Dashboard: %s\n", url)
	if reportFile != "" {
		fmt.Printf("  Report:    %s\n", reportFile)
	}
	fmt.Printf("  Press Ctrl+C to stop\n")
	fmt.Printf("\n")

	// Open browser
	if !noBrowser {
		go func() {
			time.Sleep(500 * time.Millisecond)
			openBrowser(url)
		}()
	}

	// Handle graceful shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		fmt.Println("\nShutting down...")
		listener.Close()
		os.Exit(0)
	}()

	server := &http.Server{
		Handler:      mux,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	}

	if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "Server error: %v\n", err)
		os.Exit(1)
	}
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "linux":
		cmd = exec.Command("xdg-open", url)
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		fmt.Printf("  Open %s in your browser\n", url)
		return
	}
	cmd.Start()
}

func printHelp() {
	fmt.Printf(`reconx-gui v%s — Cross-platform report viewer

Usage:
  reconx-gui [options] [report.json]

Options:
  --port, -p PORT    Listen on PORT (default: 8484)
  --no-browser, -n   Don't open browser automatically
  --help, -h         Show this help
  --version, -v      Show version

Examples:
  reconx-gui                          # Open viewer, load report manually
  reconx-gui output/report.json       # Open with specific report
  reconx-gui --port 9090 report.json  # Custom port with report
  reconx-gui --no-browser             # Server only, no browser

Keyboard shortcuts in the GUI:
  Ctrl+O            Open report file
`, version)
}
