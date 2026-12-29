package caddywaf

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/phemmer/go-iptrie"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// writeAtomic performs the standard atomic-update dance: write a temp file in
// the same directory, then os.Rename it over the target. The rename replaces
// the target's inode, which is precisely what a file-inode watch cannot follow.
func writeAtomic(t *testing.T, dir, target, content string) {
	t.Helper()
	tmp := filepath.Join(dir, ".tmp-"+filepath.Base(target))
	require.NoError(t, os.WriteFile(tmp, []byte(content), 0o644))
	require.NoError(t, os.Rename(tmp, target))
}

// TestFileWatcherReloadsOnAtomicRename pins the hot-reload path against atomic
// file updates.
//
// startFileWatcher used to call watcher.Add on the file path and react only to
// fsnotify.Write. An atomic update (write temp + os.Rename over the target)
// swaps the file's inode: fsnotify fires Rename/Remove on the old, now-dead
// inode, no Write ever arrives, and the watch is left permanently deaf. So a
// blocklist refreshed the standard way silently stopped hot-reloading.
//
// The fix watches the parent directory and treats Create/Rename/Write on the
// target basename as reload triggers. This test replaces a watched IP blacklist
// via rename and asserts the new entry is actually enforced, then writes the
// file in place to prove the watch survived the rename (the old code left it
// dead) and the original Write behaviour still works.
//
// The reload is asynchronous, so both assertions poll with Eventually rather
// than a fixed sleep.
func TestFileWatcherReloadsOnAtomicRename(t *testing.T) {
	logger := zap.NewNop()
	dir := t.TempDir()
	blFile := filepath.Join(dir, "ip_blacklist.txt")
	require.NoError(t, os.WriteFile(blFile, []byte("203.0.113.1\n"), 0o644))

	m := &Middleware{
		logger:          logger,
		blacklistLoader: NewBlacklistLoader(logger),
		IPBlacklistFile: blFile,
		ipBlacklist:     iptrie.NewTrie(),
	}
	require.NoError(t, m.loadIPBlacklist(blFile, m.ipBlacklist))
	require.True(t, m.isIPBlacklisted("203.0.113.1:1"), "seed entry must be enforced")
	require.False(t, m.isIPBlacklisted("198.51.100.9:1"))

	m.startFileWatcher([]string{blFile})
	// Give the goroutine a moment to arm its directory watch before we mutate.
	time.Sleep(150 * time.Millisecond)

	// 1) Atomic update: temp write + rename over the target (replaces the inode).
	writeAtomic(t, dir, blFile, "203.0.113.1\n198.51.100.9\n")
	require.Eventually(t, func() bool { return m.isIPBlacklisted("198.51.100.9:1") },
		3*time.Second, 25*time.Millisecond,
		"an atomic rename over the watched file must trigger a reload")

	// 2) The watch must still be alive after the rename: a subsequent in-place
	//    write is also picked up. This is the regression guard -- the old
	//    file-inode watch was left dead by the rename.
	require.NoError(t, os.WriteFile(blFile, []byte("203.0.113.1\n198.51.100.9\n192.0.2.5\n"), 0o644))
	require.Eventually(t, func() bool { return m.isIPBlacklisted("192.0.2.5:1") },
		3*time.Second, 25*time.Millisecond,
		"an in-place write after an atomic rename must still trigger a reload")
}

// TestFileWatcherSurvivesAnEntryVanishingDuringAdd: on macOS and the BSDs,
// fsnotify's Add lists the directory and stats every entry, and fails for the
// whole directory when an entry disappears in between, as the temp file of an
// atomic write does. The watcher gave up on that error, so the file was never
// reloaded again. The first Add here fails that way, after a feed has written
// the whitelist: the watcher must try again and read the file it missed.
func TestFileWatcherSurvivesAnEntryVanishingDuringAdd(t *testing.T) {
	logger := zap.NewNop()
	dir := t.TempDir()
	path := filepath.Join(dir, "ip_whitelist.txt")
	m := &Middleware{
		logger:          logger,
		blacklistLoader: NewBlacklistLoader(logger),
		IPWhitelistFile: path,
	}
	require.NoError(t, m.rebuildIPWhitelist())
	require.False(t, m.isIPWhitelisted("203.0.113.7:1"))

	var calls atomic.Int32
	m.addWatch = func(w *fsnotify.Watcher, d string) error {
		if calls.Add(1) == 1 {
			writeAtomic(t, dir, path, "203.0.113.7\n")
			return fmt.Errorf("%q: %w", filepath.Join(d, ".tmp-ip_whitelist.txt"), fs.ErrNotExist)
		}
		return w.Add(d)
	}
	m.startFileWatcher([]string{path})

	require.Eventually(t, func() bool { return m.isIPWhitelisted("203.0.113.7:1") },
		3*time.Second, 20*time.Millisecond,
		"the whitelist written while Add failed must be read once Add succeeds")
	assert.Equal(t, int32(2), calls.Load(), "one failed Add, one that succeeded")
}

// TestFileWatcherWatchesAfreshAFileReplacedDuringAdd: kqueue's Add opens each
// file of the directory and then watches it. A file replaced in between keeps
// a watch on the replaced file, which never fires again, and its name counts
// as known, so the replacement is never reported: hot reload was deaf for that
// file. The first Add here replaces the file and reports success without
// watching anything, which is what that dead watch looks like from outside.
func TestFileWatcherWatchesAfreshAFileReplacedDuringAdd(t *testing.T) {
	logger := zap.NewNop()
	dir := t.TempDir()
	path := filepath.Join(dir, "ip_whitelist.txt")
	require.NoError(t, os.WriteFile(path, []byte("203.0.113.7\n"), 0o644))
	m := &Middleware{
		logger:          logger,
		blacklistLoader: NewBlacklistLoader(logger),
		IPWhitelistFile: path,
	}
	require.NoError(t, m.rebuildIPWhitelist())
	require.False(t, m.isIPWhitelisted("198.51.100.9:1"))

	var calls atomic.Int32
	m.addWatch = func(w *fsnotify.Watcher, d string) error {
		if calls.Add(1) == 1 {
			writeAtomic(t, dir, path, "203.0.113.7\n198.51.100.9\n")
			return nil
		}
		return w.Add(d)
	}
	m.startFileWatcher([]string{path})

	require.Eventually(t, func() bool { return m.isIPWhitelisted("198.51.100.9:1") },
		3*time.Second, 20*time.Millisecond,
		"the file replaced during Add must be watched afresh and read")
	assert.Equal(t, int32(2), calls.Load(), "one Add during which the file was replaced, one after")
}
