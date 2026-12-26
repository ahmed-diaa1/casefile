package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// newCase starts a case in a temporary directory and returns its path.
func newCase(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "case-2026-12")
	var out, errw bytes.Buffer
	if code := run([]string{"init", dir, "-name", "case-2026-12", "-by", "tester"}, &out, &errw); code != exitOK {
		t.Fatalf("init exit %d: %s", code, errw.String())
	}
	return dir
}

func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// runCLI runs a command and returns its exit code with everything it printed.
func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errw bytes.Buffer
	code := run(args, &out, &errw)
	return code, out.String(), errw.String()
}

func TestInitWritesAnOpeningRecordAndRefusesASecondOne(t *testing.T) {
	dir := newCase(t)
	c, err := OpenCase(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Records) != 1 || c.Records[0].Kind != "case" {
		t.Fatalf("the case should open with one case record, got %+v", c.Records)
	}
	if c.Name != "case-2026-12" {
		t.Errorf("case name = %q", c.Name)
	}
	if c.Records[0].By != "tester" {
		t.Errorf("the opening record does not say who opened it: %q", c.Records[0].By)
	}
	if c.Records[0].Hash == "" || c.Records[0].Hash != c.Records[0].digest() {
		t.Error("the opening record is not sealed")
	}

	code, _, errw := runCLI(t, "init", dir)
	if code != exitProblem {
		t.Fatalf("a second init exit %d, want %d", code, exitProblem)
	}
	if !strings.Contains(errw, "already holds a case") {
		t.Errorf("the error does not explain itself: %s", errw)
	}
}

func TestAddCopiesTheFileAndRecordsItsHash(t *testing.T) {
	dir := newCase(t)
	src := writeFile(t, t.TempDir(), "auth.log", "line one\nline two\n")

	code, out, errw := runCLI(t, "add", dir, src, "-note", "from the console")
	if code != exitOK {
		t.Fatalf("add exit %d: %s", code, errw)
	}
	if !strings.Contains(out, "e1") {
		t.Errorf("add did not name the exhibit it created:\n%s", out)
	}

	c, err := OpenCase(dir)
	if err != nil {
		t.Fatal(err)
	}
	ex := c.Exhibits()
	if len(ex) != 1 {
		t.Fatalf("%d exhibits, want 1", len(ex))
	}
	e := ex[0].Exhibit
	want := sha256.Sum256([]byte("line one\nline two\n"))
	if e.SHA256 != hex.EncodeToString(want[:]) {
		t.Errorf("recorded hash %s is not the hash of the file", e.SHA256)
	}
	if e.Size != 18 {
		t.Errorf("recorded size %d, want 18", e.Size)
	}
	if ex[0].Note != "from the console" {
		t.Errorf("the note was not recorded: %q", ex[0].Note)
	}
	if _, err := os.Stat(filepath.Join(dir, e.Path)); err != nil {
		t.Errorf("the file was recorded but not copied into the case: %v", err)
	}
	if e.Bundle {
		t.Error("a plain log file was recorded as a bundle")
	}
}

func TestAddTwiceIsANoOpAndADifferentFileWithTheSameNameIsRefused(t *testing.T) {
	dir := newCase(t)
	a := writeFile(t, t.TempDir(), "evidence.txt", "same bytes\n")

	if code, _, errw := runCLI(t, "add", dir, a); code != exitOK {
		t.Fatalf("first add exit %d: %s", code, errw)
	}
	code, out, _ := runCLI(t, "add", dir, a)
	if code != exitOK {
		t.Fatalf("adding the same file again exit %d, want %d", code, exitOK)
	}
	if !strings.Contains(out, "already an exhibit") {
		t.Errorf("the second add did not say the file was already there:\n%s", out)
	}

	b := writeFile(t, t.TempDir(), "evidence.txt", "different bytes\n")
	code, _, errw := runCLI(t, "add", dir, b)
	if code != exitProblem {
		t.Fatalf("adding a different file with the same name exit %d, want %d", code, exitProblem)
	}
	if !strings.Contains(errw, "rename") {
		t.Errorf("the refusal does not say what to do: %s", errw)
	}

	c, _ := OpenCase(dir)
	if n := len(c.Exhibits()); n != 1 {
		t.Errorf("%d exhibits after a refused add, want 1", n)
	}
}

func TestAddRecordsWhatABundleSaysAboutItself(t *testing.T) {
	dir := newCase(t)
	bundlePath := filepath.Join(t.TempDir(), "case.tar.gz")
	writeTestBundle(t, bundlePath, "box1", 3)

	if code, _, errw := runCLI(t, "add", dir, bundlePath); code != exitOK {
		t.Fatalf("add exit %d: %s", code, errw)
	}
	c, err := OpenCase(dir)
	if err != nil {
		t.Fatal(err)
	}
	e := c.Exhibits()[0].Exhibit
	if !e.Bundle {
		t.Fatal("the bundle was not recognised as one")
	}
	if e.Host != "box1" || e.Checks != 3 || e.Files != 2 {
		t.Errorf("bundle facts = host %q, %d checks, %d files; want box1, 3, 2", e.Host, e.Checks, e.Files)
	}
	if e.Collected != "2026-12-17T09:00:00Z" {
		t.Errorf("collected = %q", e.Collected)
	}
}

func TestVerifyIsIntactRightAfterIntake(t *testing.T) {
	dir := newCase(t)
	runCLI(t, "add", dir, writeFile(t, t.TempDir(), "a.log", "a\n"))
	runCLI(t, "add", dir, writeFile(t, t.TempDir(), "b.log", "b\n"))

	code, out, errw := runCLI(t, "verify", dir)
	if code != exitOK {
		t.Fatalf("verify exit %d: %s%s", code, out, errw)
	}
	for _, want := range []string{"chain     intact", "2 intact", "result    intact"} {
		if !strings.Contains(out, want) {
			t.Errorf("the report is missing %q:\n%s", want, out)
		}
	}
}

func TestVerifyCatchesAnExhibitThatChanged(t *testing.T) {
	dir := newCase(t)
	runCLI(t, "add", dir, writeFile(t, t.TempDir(), "a.log", "a\n"))

	if err := os.WriteFile(filepath.Join(dir, "exhibits", "a.log"), []byte("tampered\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, out, _ := runCLI(t, "verify", dir)
	if code != exitFailed {
		t.Fatalf("verify exit %d, want %d", code, exitFailed)
	}
	if !strings.Contains(out, "the file in this case is not the one that was taken in") {
		t.Errorf("the report does not say what happened:\n%s", out)
	}
}

func TestVerifyCatchesAMissingExhibit(t *testing.T) {
	dir := newCase(t)
	runCLI(t, "add", dir, writeFile(t, t.TempDir(), "a.log", "a\n"))
	if err := os.Remove(filepath.Join(dir, "exhibits", "a.log")); err != nil {
		t.Fatal(err)
	}

	code, out, _ := runCLI(t, "verify", dir)
	if code != exitFailed {
		t.Fatalf("verify exit %d, want %d", code, exitFailed)
	}
	if !strings.Contains(out, "the ledger records this exhibit and the file is gone") {
		t.Errorf("the report does not name the missing file:\n%s", out)
	}
}

func TestVerifyCatchesAFileNobodyRecorded(t *testing.T) {
	dir := newCase(t)
	runCLI(t, "add", dir, writeFile(t, t.TempDir(), "a.log", "a\n"))
	writeFile(t, filepath.Join(dir, exhibitDir), "planted.log", "not in any record\n")

	code, out, _ := runCLI(t, "verify", dir)
	if code != exitFailed {
		t.Fatalf("verify exit %d, want %d", code, exitFailed)
	}
	if !strings.Contains(out, "no record says where it came from") {
		t.Errorf("the report does not flag the unrecorded file:\n%s", out)
	}
}

func TestVerifyCatchesAnEditedLedgerRecord(t *testing.T) {
	dir := newCase(t)
	runCLI(t, "add", dir, writeFile(t, t.TempDir(), "a.log", "a\n"))

	// Rewrite the record's note without re-sealing it, which is what an
	// editor does when it changes one field of one line.
	path := filepath.Join(dir, ledgerName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(raw), `"by":"sandbox"`, `"by":"someone else"`, 1)
	if edited == string(raw) {
		t.Fatalf("the test did not change anything:\n%s", raw)
	}
	if err := os.WriteFile(path, []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}

	code, out, _ := runCLI(t, "verify", dir)
	if code != exitFailed {
		t.Fatalf("verify exit %d, want %d", code, exitFailed)
	}
	if !strings.Contains(out, "does not match its own hash") {
		t.Errorf("the report does not say the record was edited:\n%s", out)
	}
}

func TestVerifyCatchesARemovedRecord(t *testing.T) {
	dir := newCase(t)
	runCLI(t, "add", dir, writeFile(t, t.TempDir(), "a.log", "a\n"))
	runCLI(t, "add", dir, writeFile(t, t.TempDir(), "b.log", "b\n"))

	path := filepath.Join(dir, ledgerName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("%d ledger lines, want 3", len(lines))
	}
	// Drop the middle record: the chain then has a hole nobody can hide.
	kept := []string{lines[0], lines[2]}
	if err := os.WriteFile(path, []byte(strings.Join(kept, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, out, _ := runCLI(t, "verify", dir)
	if code != exitFailed {
		t.Fatalf("verify exit %d, want %d", code, exitFailed)
	}
	if !strings.Contains(out, "a record was removed or reordered") {
		t.Errorf("the report does not say a record is missing:\n%s", out)
	}
}

func TestVerifyCatchesReorderedRecords(t *testing.T) {
	dir := newCase(t)
	runCLI(t, "add", dir, writeFile(t, t.TempDir(), "a.log", "a\n"))
	runCLI(t, "add", dir, writeFile(t, t.TempDir(), "b.log", "b\n"))

	path := filepath.Join(dir, ledgerName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	lines[1], lines[2] = lines[2], lines[1]
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, out, _ := runCLI(t, "verify", dir)
	if code != exitFailed {
		t.Fatalf("verify exit %d, want %d", code, exitFailed)
	}
	if !strings.Contains(out, "chain     BROKEN") {
		t.Errorf("the report does not say the chain is broken:\n%s", out)
	}
}

func TestListAndJSONOutputs(t *testing.T) {
	dir := newCase(t)
	runCLI(t, "add", dir, writeFile(t, t.TempDir(), "a.log", "a\n"))

	code, out, _ := runCLI(t, "list", dir)
	if code != exitOK {
		t.Fatalf("list exit %d", code)
	}
	if !strings.Contains(out, "e1") || !strings.Contains(out, "exhibits/a.log") {
		t.Errorf("the list does not show the exhibit:\n%s", out)
	}

	code, out, _ = runCLI(t, "verify", dir, "-json")
	if code != exitOK {
		t.Fatalf("verify -json exit %d", code)
	}
	var res VerifyResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("verify -json does not parse: %v\n%s", err, out)
	}
	if !res.OK || res.Exhibits != 1 || res.Records != 2 {
		t.Errorf("verify -json = %+v", res)
	}

	code, out, _ = runCLI(t, "list", dir, "-json")
	if code != exitOK {
		t.Fatalf("list -json exit %d", code)
	}
	var doc struct {
		Name     string    `json:"name"`
		Exhibits []Exhibit `json:"exhibits"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("list -json does not parse: %v\n%s", err, out)
	}
	if doc.Name != "case-2026-12" || len(doc.Exhibits) != 1 {
		t.Errorf("list -json = %+v", doc)
	}
}

func TestShowReportsTheStateOfTheFileNow(t *testing.T) {
	dir := newCase(t)
	runCLI(t, "add", dir, writeFile(t, t.TempDir(), "a.log", "a\n"))

	code, out, _ := runCLI(t, "show", dir, "e1")
	if code != exitOK {
		t.Fatalf("show exit %d", code)
	}
	if !strings.Contains(out, "matches the record") {
		t.Errorf("show does not say the file matches:\n%s", out)
	}

	if err := os.WriteFile(filepath.Join(dir, "exhibits", "a.log"), []byte("changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, out, _ = runCLI(t, "show", dir, "e1")
	if !strings.Contains(out, "DOES NOT match the record") {
		t.Errorf("show does not say the file changed:\n%s", out)
	}

	if code, _, _ := runCLI(t, "show", dir, "e9"); code != exitProblem {
		t.Errorf("show with an unknown id exit %d, want %d", code, exitProblem)
	}
}

func TestCommandLinesThatMakeNoSense(t *testing.T) {
	dir := newCase(t)
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"no arguments", nil},
		{"unknown command", []string{"frobnicate"}},
		{"add with no files", []string{"add", dir}},
		{"verify with no directory", []string{"verify"}},
		{"verify a directory that is not a case", []string{"verify", t.TempDir()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if code, _, _ := runCLI(t, tc.args...); code != exitProblem {
				t.Errorf("exit %d, want %d", code, exitProblem)
			}
		})
	}
}

func TestVerifyOfADirectoryThatIsNotACaseSaysSo(t *testing.T) {
	empty := t.TempDir()
	code, _, errw := runCLI(t, "verify", empty)
	if code != exitProblem {
		t.Fatalf("exit %d, want %d", code, exitProblem)
	}
	if !strings.Contains(errw, "run casefile init") {
		t.Errorf("the error does not say what to do: %s", errw)
	}
}

// writeTestBundle writes a boxtriage-shaped bundle with the given host name
// and number of checks, so the intake path can be tested without a real case.
func writeTestBundle(t *testing.T, path, host string, checks int) {
	t.Helper()
	m := map[string]any{
		"format_version": 1,
		"tool":           "boxtriage",
		"version":        "0.1.0",
		"started":        time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC),
		"finished":       time.Date(2026, 12, 17, 9, 0, 2, 0, time.UTC),
		"host":           map[string]any{"hostname": host},
		"checks":         make([]any, checks),
		"files":          []any{map[string]any{"path": "raw/a.txt"}, map[string]any{"path": "raw/b.txt"}},
	}
	blob, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(name string, body []byte) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	add("raw/a.txt", []byte("a\n"))
	add("manifest.json", blob)
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}
