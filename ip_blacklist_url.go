package caddywaf

import (
	"context"
	"crypto/sha256"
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

	"github.com/phemmer/go-iptrie"
	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
)

const (
	defaultIPBlacklistURLInterval = 24 * time.Hour
	defaultIPBlacklistURLTimeout  = 30 * time.Second
	defaultIPBlacklistURLMaxSize  = 10 << 20 // 10 MiB
)

// IPBlacklistURLConfig is an IP blacklist downloaded over HTTPS and refreshed on
// an interval. It has the format of ip_blacklist_file and is checked next to it.
// See ip_blacklist_url in docs/configuration.md.
type IPBlacklistURLConfig struct {
	URL            string         `json:"url"`
	UpdateInterval caddy.Duration `json:"update_interval,omitempty"`
	// Timeout covers a whole download, from connecting to the last byte.
	Timeout caddy.Duration `json:"timeout,omitempty"`
	// MaxSize is in bytes, after decompression.
	MaxSize int64 `json:"max_size,omitempty"`

	logger    *zap.Logger
	logURL    string             // URL without its query and password, which may hold a token
	apply     func(*iptrie.Trie) // puts a new list in use
	transport http.RoundTripper  // set by the tests, http.DefaultTransport otherwise
	cancel    context.CancelFunc // ends the update loop and a download in progress
	done      chan struct{}      // closed once the update loop has returned
}

// start validates the configuration, puts the copy of the last good list in use
// and starts the update loop, whose first download begins at once. Caddy does not
// wait for that download, so a slow or unreachable URL cannot delay a start or a
// reload.
func (c *IPBlacklistURLConfig) start(logger *zap.Logger, apply func(*iptrie.Trie)) error {
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("ip_blacklist_url must be an https:// URL")
	}
	if c.UpdateInterval < 0 || c.Timeout < 0 || c.MaxSize < 0 {
		return errors.New("ip_blacklist_url: update_interval, timeout and max_size cannot be negative")
	}
	if c.UpdateInterval == 0 {
		c.UpdateInterval = caddy.Duration(defaultIPBlacklistURLInterval)
	}
	if c.Timeout == 0 {
		c.Timeout = caddy.Duration(defaultIPBlacklistURLTimeout)
	}
	if c.MaxSize == 0 {
		c.MaxSize = defaultIPBlacklistURLMaxSize
	}
	c.logURL = (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
	c.logger = logger
	c.apply = apply

	c.loadCopy()

	ctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	c.done = make(chan struct{})
	go c.run(ctx)
	return nil
}

// stop ends the update loop, aborting a download in progress, and waits for it.
func (c *IPBlacklistURLConfig) stop() {
	if c == nil || c.cancel == nil {
		return
	}
	c.cancel()
	<-c.done
	c.cancel = nil
}

func (c *IPBlacklistURLConfig) run(ctx context.Context) {
	defer close(c.done)
	ticker := time.NewTicker(time.Duration(c.UpdateInterval))
	defer ticker.Stop()
	for {
		if err := c.update(ctx); err != nil && ctx.Err() == nil {
			c.logger.Error("Failed to update the IP blacklist from its URL, the last good list stays in use",
				zap.String("url", c.logURL), zap.Error(err))
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// update downloads the list and puts it in use. On any error the list in use
// and its copy on disk stay as they are.
func (c *IPBlacklistURLConfig) update(ctx context.Context) error {
	list, err := c.download(ctx)
	if err != nil {
		return err
	}
	trie, entries, err := parseIPBlacklist(list)
	if err != nil {
		return err
	}
	c.apply(trie)
	c.logger.Info("IP blacklist updated from its URL", zap.String("url", c.logURL), zap.Int("entries", entries))

	if err := c.saveCopy(list); err != nil {
		c.logger.Warn("Could not save a copy of the IP blacklist; after a restart it is empty until the URL answers",
			zap.String("path", c.copyPath()), zap.Error(err))
	}
	return nil
}

func (c *IPBlacklistURLConfig) download(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL, nil)
	if err != nil {
		return "", errors.New("invalid URL")
	}
	client := &http.Client{
		Timeout:   time.Duration(c.Timeout),
		Transport: c.transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return errors.New("redirected to a URL that is not https")
			}
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		// url.Error repeats the whole URL, with a token it may hold.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return "", fmt.Errorf("download failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download failed: status %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.MaxSize+1))
	if err != nil {
		return "", fmt.Errorf("download failed: %w", err)
	}
	if int64(len(body)) > c.MaxSize {
		return "", fmt.Errorf("the list is larger than max_size (%d bytes)", c.MaxSize)
	}
	return string(body), nil
}

// parseIPBlacklist reads the format of ip_blacklist_file. Unlike a file on disk,
// where a malformed line is skipped, a download with one is refused as a whole:
// it may be an error page or another format, and the last good list is better
// than part of a bad one.
func parseIPBlacklist(list string) (*iptrie.Trie, int, error) {
	trie := iptrie.NewTrie()
	entries, number := 0, 0
	for line := range strings.Lines(list) {
		number++
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cidr := line
		if !strings.Contains(cidr, "/") {
			cidr = appendCIDR(cidr)
		}
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return nil, 0, fmt.Errorf("invalid list: line %d is not an IP address or a CIDR range: %.40q", number, line)
		}
		trie.Insert(prefix.Masked(), nil)
		entries++
	}
	if entries == 0 {
		return nil, 0, errors.New("invalid list: it has no entries")
	}
	return trie, entries, nil
}

// copyPath is where the last good list is kept for the next start. It is in
// Caddy's data directory, which the caddy service user can write to, and is
// named after the URL, so two sites with different lists do not share a copy.
func (c *IPBlacklistURLConfig) copyPath() string {
	name := fmt.Sprintf("ip_blacklist_url_%x.txt", sha256.Sum256([]byte(c.URL)))
	return filepath.Join(caddy.AppDataDir(), "waf", name)
}

func (c *IPBlacklistURLConfig) loadCopy() {
	list, err := os.ReadFile(c.copyPath())
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var trie *iptrie.Trie
	var entries int
	if err == nil {
		trie, entries, err = parseIPBlacklist(string(list))
	}
	if err != nil {
		c.logger.Warn("Could not read the copy of the IP blacklist", zap.String("path", c.copyPath()), zap.Error(err))
		return
	}
	c.apply(trie)
	c.logger.Info("IP blacklist loaded from the copy of the last download", zap.String("url", c.logURL), zap.Int("entries", entries))
}

// saveCopy writes to a temp file and renames it, so a crash cannot leave half a
// list that loads as a shorter valid one.
func (c *IPBlacklistURLConfig) saveCopy(list string) error {
	path := c.copyPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".ip-blacklist-url-*.tmp")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // fails once renamed

	_, err = tmp.WriteString(list)
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
