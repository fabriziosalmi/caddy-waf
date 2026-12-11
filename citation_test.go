package caddywaf

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func readText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// onlyMatch returns the first group of the one match of pattern in text.
func onlyMatch(t *testing.T, text, pattern string) string {
	t.Helper()
	m := regexp.MustCompile(pattern).FindAllStringSubmatch(text, -1)
	if len(m) != 1 {
		t.Fatalf("%d matches of %s, want 1", len(m), pattern)
	}
	return m[0][1]
}

// GitHub's "Cite this repository" reads CITATION.cff. A citation that names the
// previous release points a reader at code that is not the code they ran.
func TestCitationNamesTheCurrentRelease(t *testing.T) {
	cff := readText(t, "CITATION.cff")
	version := onlyMatch(t, cff, `(?m)^version: "(.*)"$`)
	if "v"+version != wafVersionDefault {
		t.Errorf("CITATION.cff cites %q but wafVersionDefault is %q; .github/scripts/bump-version.sh moves both", version, wafVersionDefault)
	}

	released := onlyMatch(t, cff, `(?m)^date-released: "(.*)"$`)
	logged := onlyMatch(t, readText(t, "CHANGELOG.md"),
		`(?m)^## \[`+regexp.QuoteMeta(wafVersionDefault)+`\] - (\d{4}-\d{2}-\d{2})\s*$`)
	if released != logged {
		t.Errorf("CITATION.cff says %s was released on %s, CHANGELOG.md says %s", wafVersionDefault, released, logged)
	}
}

// The bump must move the version and the date, and no other line.
func TestBumpVersionMovesTheCitation(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not installed")
	}
	dir := t.TempDir()
	want := map[string]string{}
	for _, name := range []string{"caddywaf.go", "CITATION.cff"} {
		text := readText(t, name)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(text, "\n")
		for i, line := range lines {
			switch {
			case strings.HasPrefix(line, "const wafVersionDefault = "):
				lines[i] = `const wafVersionDefault = "v9.8.7"`
			case strings.HasPrefix(line, "version: "):
				lines[i] = `version: "9.8.7"`
			case strings.HasPrefix(line, "date-released: "):
				lines[i] = `date-released: "2031-02-03"`
			}
		}
		want[name] = strings.Join(lines, "\n")
	}

	cmd := exec.Command(bash, ".github/scripts/bump-version.sh", "v9.8.7", "2031-02-03")
	cmd.Env = append(os.Environ(), "WAF_ROOT="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("bump-version.sh: %v\n%s", err, out)
	}
	for name, text := range want {
		if got := readText(t, filepath.Join(dir, name)); got != text {
			t.Errorf("%s after the bump is not the expected text:\n%s", name, got)
		}
	}
}
