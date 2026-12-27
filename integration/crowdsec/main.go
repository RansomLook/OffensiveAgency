//go:build linux

package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

func synchronize(ctx context.Context, c config, client *http.Client, now time.Time, dryRun bool) error {
	if err := os.MkdirAll(c.StateDir, 0700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(c.StateDir, "sync.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("another synchronization may be running: %w", err)
	}
	path := filepath.Join(c.StateDir, "feed.json")
	previous := readCache(path)
	next, err := fetch(ctx, client, feedURL(c, now), previous)
	if err != nil {
		return err
	}
	ips, err := parseFeed(next.Body)
	if err != nil {
		return err
	}
	log.Printf("validated %d IPs (last %d days); dry_run=%t", len(ips), c.LookbackDays, dryRun)
	if dryRun {
		return nil
	}
	if len(ips) > 0 {
		importCtx, cancel := context.WithTimeout(ctx, c.ImportTimeout)
		defer cancel()
		cmd := exec.CommandContext(importCtx, c.CSCLI,
			"--config", c.CrowdSecConfig, "decisions", "import", "--input", "-",
			"--format", "values", "--scope", "Ip", "--type", "ban",
			"--duration", c.Duration, "--reason", c.Reason, "--batch", strconv.Itoa(c.Batch))
		cmd.Stdin = values(ips)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("cscli import failed (some batches may already be applied): %w", err)
		}
	}
	return writeCache(path, next)
}

func main() {
	path := flag.String("config", "/etc/crowdsec-offensive-agency/config.yaml", "connector configuration")
	dryRun := flag.Bool("dry-run", false, "validate feed without importing decisions or updating the cache")
	flag.Parse()
	c, err := loadConfig(*path)
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	client := &http.Client{Timeout: c.HTTPTimeout, CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return fmt.Errorf("feed redirects are not accepted")
	}}
	if err := synchronize(ctx, c, client, time.Now(), *dryRun); err != nil {
		log.Fatal(err)
	}
}
