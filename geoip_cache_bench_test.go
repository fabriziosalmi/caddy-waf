package caddywaf

import (
	"net"
	"os"
	"runtime"
	"testing"

	"github.com/oschwald/maxminddb-golang"
)

// The repository ships no MMDB file, so the benchmarks and the test that need
// one read it from CADDYWAF_GEOIP_BENCH_DB (for example MaxMind's
// GeoIP2-Country-Test.mmdb or a GeoLite2-Country.mmdb) or from
// testdata/GeoIP2-Country-Test.mmdb, and skip when neither exists.
//
//	CADDYWAF_GEOIP_BENCH_DB=/path/to/db.mmdb go test -run '^$' -bench GeoIP -benchmem .

// geoIPTestAddr is in MaxMind's test databases (GB).
const geoIPTestAddr = "81.2.69.142"

func openGeoIPTestDB(tb testing.TB) *maxminddb.Reader {
	tb.Helper()
	path := os.Getenv("CADDYWAF_GEOIP_BENCH_DB")
	if path == "" {
		path = "testdata/GeoIP2-Country-Test.mmdb"
	}
	if _, err := os.Stat(path); err != nil {
		tb.Skipf("no MMDB at %q (set CADDYWAF_GEOIP_BENCH_DB): %v", path, err)
	}
	db, err := maxminddb.Open(path)
	if err != nil {
		tb.Fatalf("open %s: %v", path, err)
	}
	tb.Cleanup(func() { _ = db.Close() })
	return db
}

// A cached answer is the same as the database's.
func TestGeoIPCacheAgreesWithTheDatabase(t *testing.T) {
	db := openGeoIPTestDB(t)
	uncached := NewGeoIPHandler(nil)
	cached := NewGeoIPHandler(nil)
	cached.WithGeoIPCache(0)

	want := uncached.GetCountryCode(geoIPTestAddr, db)
	if want == "" || want == "N/A" {
		t.Fatalf("%s has no country in this database (got %q); pick another address", geoIPTestAddr, want)
	}
	for i := 0; i < 2; i++ { // miss, then hit
		if got := cached.GetCountryCode(geoIPTestAddr, db); got != want {
			t.Fatalf("lookup %d: cached %q, database %q", i, got, want)
		}
		in, err := cached.IsCountryInList(geoIPTestAddr, []string{want}, db)
		if err != nil || !in {
			t.Fatalf("lookup %d: IsCountryInList(%s) = %v, %v", i, want, in, err)
		}
	}
}

// Uncached MMDB lookup against a cache hit and against a miss on a full cache
// (what a stream of new addresses costs).
func BenchmarkGeoIPCountryLookup(b *testing.B) {
	db := openGeoIPTestDB(b)
	ip := geoIPTestAddr
	parsed := net.ParseIP(ip)
	list := []string{"IT", "FR", "DE"}

	b.Run("uncached", func(b *testing.B) {
		gh := NewGeoIPHandler(nil)
		b.ReportAllocs()
		for b.Loop() {
			_, _ = gh.isCountryInListWithCache(ip, parsed, list, db)
		}
	})

	b.Run("cache_hit", func(b *testing.B) {
		gh := NewGeoIPHandler(nil)
		gh.WithGeoIPCache(0)
		_, _ = gh.isCountryInListWithCache(ip, parsed, list, db)
		b.ReportAllocs()
		for b.Loop() {
			_, _ = gh.isCountryInListWithCache(ip, parsed, list, db)
		}
	})

	b.Run("uncached_parallel", func(b *testing.B) {
		gh := NewGeoIPHandler(nil)
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				_, _ = gh.isCountryInListWithCache(ip, parsed, list, db)
			}
		})
	})

	b.Run("cache_hit_parallel", func(b *testing.B) {
		gh := NewGeoIPHandler(nil)
		gh.WithGeoIPCache(0)
		_, _ = gh.isCountryInListWithCache(ip, parsed, list, db)
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				_, _ = gh.isCountryInListWithCache(ip, parsed, list, db)
			}
		})
	})

	// A stream of distinct addresses: the same lookups without a cache and
	// with a full cache that every one of them misses. The difference is what
	// the insert and the resets cost.
	const n = 1 << 16
	addrs := make([]string, n)
	ips := make([]net.IP, n)
	for i := range addrs {
		addrs[i] = nthIPv6(i)
		ips[i] = net.ParseIP(addrs[i])
	}
	b.Run("new_addresses_uncached", func(b *testing.B) {
		gh := NewGeoIPHandler(nil)
		b.ReportAllocs()
		i := 0
		for b.Loop() {
			_, _ = gh.isCountryInListWithCache(addrs[i%n], ips[i%n], list, db)
			i++
		}
	})
	b.Run("new_addresses_cache_miss", func(b *testing.B) {
		gh := NewGeoIPHandler(nil)
		gh.WithGeoIPCache(n / 4) // smaller than the address set: every lookup misses
		b.ReportAllocs()
		i := 0
		for b.Loop() {
			_, _ = gh.isCountryInListWithCache(addrs[i%n], ips[i%n], list, db)
			i++
		}
	})
}

// A cache hit needs no database; this runs without one.
func BenchmarkGeoIPCacheHit(b *testing.B) {
	gh := NewGeoIPHandler(nil)
	gh.WithGeoIPCache(0)
	ip := "203.0.113.7"
	gh.cacheGeoIPRecord(ip, record("IT"))
	parsed := net.ParseIP(ip)
	list := []string{"FR", "IT"}

	b.Run("serial", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, _ = gh.isCountryInListWithCache(ip, parsed, list, nil)
		}
	})
	b.Run("parallel", func(b *testing.B) {
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				_, _ = gh.isCountryInListWithCache(ip, parsed, list, nil)
			}
		})
	})
}

// Heap held by a full cache of IPv6 addresses at the default bound, per entry.
func BenchmarkGeoIPCacheMemory(b *testing.B) {
	addrs := make([]string, DefaultGeoIPCacheSize)
	for i := range addrs {
		addrs[i] = nthIPv6(i)
	}
	var perEntry float64
	for b.Loop() {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		gh := NewGeoIPHandler(nil)
		gh.WithGeoIPCache(0)
		for _, a := range addrs {
			// A copy of the key, as a lookup builds a fresh string per request.
			gh.cacheGeoIPRecord(string([]byte(a)), record(string([]byte("US"))))
		}
		runtime.GC()
		runtime.ReadMemStats(&after)
		perEntry = float64(after.HeapAlloc-before.HeapAlloc) / float64(len(gh.geoIPCache))
		runtime.KeepAlive(gh)
	}
	b.ReportMetric(perEntry, "heapB/entry")
	b.ReportMetric(perEntry*float64(DefaultGeoIPCacheSize)/(1<<20), "heapMiB/full")
}
