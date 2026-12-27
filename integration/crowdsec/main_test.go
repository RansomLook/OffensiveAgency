//go:build linux

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func testConfig(t *testing.T) config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	c.StateDir = t.TempDir()
	return c
}

func TestConfiguration(t *testing.T) {
	for _, text := range []string{"unknown_key: 1", "duration: 3h", "lookback_days: 0", "batch: -1", "http_timeout: 0s", "import_timeout: 6m", "cscli: relative", "feed_url: http://example.com", "feed_url: https://example.com/?scope=active", "{}\n---\n{}"} {
		t.Run(text, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadConfig(path); err == nil {
				t.Fatal("accepted invalid configuration")
			}
		})
	}
	c := testConfig(t)
	u, err := url.Parse(feedURL(c, time.Date(2026, 1, 1, 0, 30, 0, 0, time.FixedZone("UTC+2", 7200))))
	if err != nil {
		t.Fatal(err)
	}
	want := url.Values{"scope": {"all"}, "level": {"confirmed"}, "include_cdn": {"0"}, "last_seen_from": {"2025-11-01"}}
	if !reflect.DeepEqual(u.Query(), want) {
		t.Fatalf("wrong feed filters or UTC cutoff: %v", u.Query())
	}
}

func TestParseFeed(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       []string
		invalid    bool
	}{
		{"normalization", "# comment\r\n192.0.2.1\r\n::ffff:192.0.2.1\n2001:db8::1\n\n", []string{"192.0.2.1", "2001:db8::1"}, false},
		{"empty", "\n# no matches\n", []string{}, false},
		{"partial invalid", "192.0.2.1\n<html>error</html>", nil, true},
		{"network", "192.0.2.0/24", nil, true},
		{"private", "10.0.0.1", nil, true},
		{"loopback", "::1", nil, true},
		{"multicast", "224.0.0.1", nil, true},
		{"zone", "2001:db8::1%eth0", nil, true},
		{"oversized line", strings.Repeat("1", 65536), nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseFeed(tc.body)
			if tc.invalid {
				if err == nil || got != nil {
					t.Fatal("invalid feed must fail entirely")
				}
			} else if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

func TestSynchronization(t *testing.T) {
	c := testConfig(t)
	t.Setenv("CAPTURE_DIR", c.StateDir)
	c.CSCLI = filepath.Join(c.StateDir, "cscli")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$CAPTURE_DIR/args\"\ncat > \"$CAPTURE_DIR/input\"\necho called >> \"$CAPTURE_DIR/calls\"\nexit \"${IMPORT_EXIT:-0}\"\n"
	if err := os.WriteFile(c.CSCLI, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	status, body, requestETag := http.StatusOK, "192.0.2.1\n192.0.2.1\n2001:db8::1\n", ""
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestETag = r.Header.Get("If-None-Match")
		w.Header().Set("ETag", `"feed-1"`)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
	client := &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Result(), nil
	})}
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	run := func(dry bool) error { return synchronize(context.Background(), c, client, now, dry) }
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(c.StateDir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if err := run(true); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"feed.json", "calls"} {
		if _, err := os.Stat(filepath.Join(c.StateDir, name)); !os.IsNotExist(err) {
			t.Fatalf("dry run wrote %s", name)
		}
	}
	t.Setenv("IMPORT_EXIT", "7")
	if err := run(false); err == nil {
		t.Fatal("cscli failure was ignored")
	}
	if _, err := os.Stat(filepath.Join(c.StateDir, "feed.json")); !os.IsNotExist(err) {
		t.Fatal("failed import updated the cache")
	}
	t.Setenv("IMPORT_EXIT", "0")
	if err := run(false); err != nil {
		t.Fatal(err)
	}
	wantArgs := []string{"--config", c.CrowdSecConfig, "decisions", "import", "--input", "-", "--format", "values", "--scope", "Ip", "--type", "ban", "--duration", "4h", "--reason", "offensive-agency", "--batch", "500"}
	if read("args") != strings.Join(wantArgs, "\n")+"\n" || read("input") != "192.0.2.1\n2001:db8::1\n" {
		t.Fatal("incorrect cscli arguments or IPs")
	}
	beforeCache := read("feed.json")
	status = http.StatusNotModified
	if err := run(false); err != nil || requestETag != `"feed-1"` || strings.Count(read("calls"), "called") != 3 {
		t.Fatalf("304 must renew cached decisions: etag=%q, err=%v", requestETag, err)
	}
	beforeCalls := read("calls")
	for _, tc := range []struct {
		name string
		code int
		body string
	}{
		{"invalid body", 200, "192.0.2.1\nnot an IP"},
		{"upstream error", 503, "unavailable"},
		{"oversized body", 200, strings.Repeat(" ", maxFeedBytes+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, body = tc.code, tc.body
			if err := run(false); err == nil {
				t.Fatal("invalid response was accepted")
			}
			if read("calls") != beforeCalls || read("feed.json") != beforeCache {
				t.Fatal("invalid response imported decisions or replaced the cache")
			}
		})
	}
	status = http.StatusNotModified
	now = now.AddDate(0, 0, 1)
	if err := run(false); err == nil || requestETag != "" {
		t.Fatal("a new window reused the previous window's cache")
	}
	status, body = http.StatusOK, ""
	if err := run(false); err != nil || read("calls") != beforeCalls {
		t.Fatalf("empty feed must succeed without invoking cscli: %v", err)
	}
	if err := os.WriteFile(filepath.Join(c.StateDir, "feed.json"), []byte("broken cache"), 0600); err != nil {
		t.Fatal(err)
	}
	status = http.StatusNotModified
	if err := run(false); err == nil || requestETag != "" {
		t.Fatal("corrupt cache must trigger an unconditional request")
	}
}

func TestConcurrentSynchronization(t *testing.T) {
	c := testConfig(t)
	lock, err := os.OpenFile(filepath.Join(c.StateDir, "sync.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: transportFunc(func(_ *http.Request) (*http.Response, error) {
		t.Fatal("second synchronization fetched the feed despite the lock")
		return nil, nil
	})}
	if err := synchronize(context.Background(), c, client, time.Now(), false); err == nil {
		t.Fatal("concurrent synchronization was accepted")
	}
}
