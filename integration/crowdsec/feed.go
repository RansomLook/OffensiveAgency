package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const maxFeedBytes = 16 << 20

type cache struct {
	URL  string
	ETag string
	Body string
}

func feedURL(c config, now time.Time) string {
	u, _ := url.Parse(c.FeedURL)
	q := url.Values{
		"scope": {"all"}, "level": {"confirmed"}, "include_cdn": {"0"},
		"last_seen_from": {now.UTC().AddDate(0, 0, -c.LookbackDays).Format("2006-01-02")},
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func parseFeed(body string) ([]string, error) {
	scanner := bufio.NewScanner(strings.NewReader(body))
	seen := make(map[netip.Addr]bool)
	ips := make([]string, 0)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ip, err := netip.ParseAddr(line)
		if err != nil || ip.Zone() != "" {
			return nil, fmt.Errorf("invalid IP in feed: %q", line)
		}
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() {
			return nil, fmt.Errorf("non-public IP in feed: %q", line)
		}
		if !seen[ip] {
			seen[ip] = true
			ips = append(ips, ip.String())
		}
		if len(ips) > 100000 {
			return nil, errors.New("feed exceeds 100000 unique IPs")
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return ips, nil
}

func fetch(ctx context.Context, client *http.Client, target string, previous cache) (cache, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return cache{}, err
	}
	req.Header.Set("User-Agent", "crowdsec-offensive-agency")
	if previous.URL == target && previous.ETag != "" {
		req.Header.Set("If-None-Match", previous.ETag)
	}
	res, err := client.Do(req)
	if err != nil {
		return cache{}, err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotModified {
		if req.Header.Get("If-None-Match") == "" {
			return cache{}, errors.New("unexpected 304 without a matching cache")
		}
		return previous, nil
	}
	if res.StatusCode != http.StatusOK {
		return cache{}, fmt.Errorf("feed returned HTTP %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxFeedBytes+1))
	if err != nil {
		return cache{}, err
	}
	if len(body) > maxFeedBytes {
		return cache{}, errors.New("feed exceeds 16 MiB")
	}
	return cache{URL: target, ETag: res.Header.Get("ETag"), Body: string(body)}, nil
}

func readCache(path string) cache {
	f, err := os.Open(path)
	if err != nil {
		return cache{}
	}
	defer f.Close()
	var previous cache
	if json.NewDecoder(io.LimitReader(f, 2*maxFeedBytes)).Decode(&previous) != nil {
		return cache{}
	}
	if _, err := parseFeed(previous.Body); err != nil {
		return cache{}
	}
	return previous
}

func writeCache(path string, next cache) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".feed-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := json.NewEncoder(f).Encode(next); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func values(ips []string) *bytes.Buffer {
	return bytes.NewBufferString(strings.Join(ips, "\n") + "\n")
}
