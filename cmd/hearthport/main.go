// Command hearthport is the Hearthport server.
//
//	hearthport [serve]               run the server (default)
//	hearthport healthcheck           exit 0 if the local server is healthy (Docker HEALTHCHECK)
//	hearthport reset-admin-password  put the local admin password back into the generated state
//	hearthport version               print the version
package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/kahooli/hearthport/internal/app"
	"github.com/kahooli/hearthport/internal/config"
)

// version is set at build time with -ldflags "-X main.version=…".
var version = "dev"

func main() {
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	var err error
	switch cmd {
	case "serve":
		err = run(false)
	case "reset-admin-password":
		err = run(true)
	case "healthcheck":
		err = healthcheck()
	case "version", "--version", "-v":
		fmt.Println(version)
	case "help", "--help", "-h":
		fmt.Println("usage: hearthport [serve | healthcheck | reset-admin-password | version]")
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\nusage: hearthport [serve | healthcheck | reset-admin-password | version]\n", cmd)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "hearthport:", err)
		os.Exit(1)
	}
}

// run serves, or with resetOnly just resets the admin password and exits.
func run(resetOnly bool) error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	log := app.NewLogger(cfg, os.Stderr)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	deps, err := app.Open(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer deps.Store.Close()

	if err := deps.Bootstrap(ctx, resetOnly || cfg.ResetAdminPassword, os.Stdout); err != nil {
		return err
	}
	if resetOnly {
		return nil
	}
	return deps.Serve(ctx, version)
}

func healthcheck() error {
	addr := os.Getenv("HEARTHPORT_LISTEN_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort("127.0.0.1", port)+"/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz returned %s", resp.Status)
	}
	return nil
}
