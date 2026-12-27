package main

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

type config struct {
	FeedURL        string        `yaml:"feed_url"`
	LookbackDays   int           `yaml:"lookback_days"`
	Duration       string        `yaml:"duration"`
	Reason         string        `yaml:"reason"`
	Batch          int           `yaml:"batch"`
	CSCLI          string        `yaml:"cscli"`
	CrowdSecConfig string        `yaml:"crowdsec_config"`
	StateDir       string        `yaml:"state_dir"`
	HTTPTimeout    time.Duration `yaml:"http_timeout"`
	ImportTimeout  time.Duration `yaml:"import_timeout"`
}

func loadConfig(path string) (config, error) {
	c := config{
		FeedURL:      "https://www.offensive.agency/api/v1/feeds/ips.txt",
		LookbackDays: 60, Duration: "4h", Reason: "offensive-agency", Batch: 500,
		CSCLI: "/usr/bin/cscli", CrowdSecConfig: "/etc/crowdsec/config.yaml",
		StateDir: "/var/lib/crowdsec-offensive-agency", HTTPTimeout: 120 * time.Second,
		ImportTimeout: 5 * time.Minute,
	}
	f, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer f.Close()
	d := yaml.NewDecoder(f)
	d.KnownFields(true)
	if err := d.Decode(&c); err != nil {
		return c, err
	}
	var extra any
	if err := d.Decode(&extra); !errors.Is(err, io.EOF) {
		return c, errors.New("configuration must contain exactly one YAML document")
	}
	u, err := url.Parse(c.FeedURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return c, errors.New("feed_url must be an HTTPS URL without credentials, query or fragment")
	}
	duration, err := time.ParseDuration(c.Duration)
	if err != nil || duration <= 3*time.Hour {
		return c, errors.New("duration must exceed the three-hour synchronization interval")
	}
	if c.LookbackDays < 1 || c.LookbackDays > 3660 || c.Batch < 1 || c.Batch > 10000 || c.Reason == "" {
		return c, errors.New("invalid lookback_days (1..3660), batch (1..10000) or reason")
	}
	if c.HTTPTimeout <= 0 || c.HTTPTimeout > 2*time.Minute || c.ImportTimeout <= 0 || c.ImportTimeout > 5*time.Minute {
		return c, errors.New("http_timeout must be in (0, 2m], import_timeout in (0, 5m]")
	}
	for _, path := range []string{c.CSCLI, c.CrowdSecConfig, c.StateDir} {
		if !filepath.IsAbs(path) {
			return c, fmt.Errorf("path must be absolute: %q", path)
		}
	}
	return c, nil
}
