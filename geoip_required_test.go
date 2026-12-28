package caddywaf

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A country or ASN filter whose database is missing or unreadable used to log
// "will be disabled" (or "Failed to load") and start; every request then
// failed its lookup and got 403 (internal_error). Provision must refuse
// instead, naming the path.
func TestProvisionRefusesAMissingGeoIPDatabase(t *testing.T) {
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules.json")
	require.NoError(t, os.WriteFile(rules, []byte(`[{"id": "r1", "phase": 1, "pattern": "x", "targets": ["URI"], "severity": "LOW", "action": "log", "score": 1}]`), 0o600))
	missing := filepath.Join(dir, "absent.mmdb")
	garbage := filepath.Join(dir, "garbage.mmdb")
	require.NoError(t, os.WriteFile(garbage, []byte("not a maxmind database"), 0o600))

	for _, tc := range []struct {
		name, path, wantErr string
		set                 func(m *Middleware, path string)
	}{
		{"country blacklist, missing", missing, "country filter needs the GeoIP country database", func(m *Middleware, p string) {
			m.CountryBlacklist = CountryAccessFilter{Enabled: true, CountryList: []string{"CN"}, GeoIPDBPath: p}
		}},
		{"country whitelist, missing", missing, "country filter needs the GeoIP country database", func(m *Middleware, p string) {
			m.CountryWhitelist = CountryAccessFilter{Enabled: true, CountryList: []string{"IT"}, GeoIPDBPath: p}
		}},
		{"country blacklist, not a database", garbage, "country filter needs the GeoIP country database", func(m *Middleware, p string) {
			m.CountryBlacklist = CountryAccessFilter{Enabled: true, CountryList: []string{"CN"}, GeoIPDBPath: p}
		}},
		{"asn, missing", missing, "block_asns needs the GeoIP ASN database", func(m *Middleware, p string) {
			m.BlockASNs = ASNAccessFilter{Enabled: true, BlockedASNs: []string{"64512"}, GeoIPDBPath: p}
		}},
		{"asn, not a database", garbage, "block_asns needs the GeoIP ASN database", func(m *Middleware, p string) {
			m.BlockASNs = ASNAccessFilter{Enabled: true, BlockedASNs: []string{"64512"}, GeoIPDBPath: p}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &Middleware{RuleFiles: []string{rules}, LogFilePath: filepath.Join(dir, "waf.log")}
			tc.set(m, tc.path)
			ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
			defer cancel()
			err := m.Provision(ctx)
			defer func() { _ = m.Shutdown(context.Background()) }()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
			assert.Contains(t, err.Error(), tc.path)
		})
	}
}
