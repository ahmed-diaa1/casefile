// Command casefile keeps custody of evidence files and says whether they are
// still the ones that were handed over.
//
// boxtriage already puts a sha256 beside every file inside a bundle, so a
// bundle can prove that nothing inside it changed after it was collected. What
// that cannot prove is that the bundle you are holding today is the bundle
// somebody gave you: anyone who edits a file and then rewrites the manifest and
// its hash produces a bundle that verifies perfectly against itself.
//
// The only thing that catches that is a record made somewhere else, at the
// moment of intake. casefile writes that record into a case directory as an
// append-only ledger, where every line carries the hash of the line before it,
// so a record cannot be edited, removed or reordered without the chain
// breaking.
package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const version = "0.1.0"

const (
	ledgerName  = "case.jsonl"
	exhibitDir  = "exhibits"
	exitOK      = 0
	exitFailed  = 1
	exitProblem = 2
)

// ---------------------------------------------------------------- records

// Exhibit is one file taken into the case, with what it was when it arrived.
type Exhibit struct {
	ID        string `json:"id"`
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	Host      string `json:"host,omitempty"`
	Collected string `json:"collected,omitempty"`
	Checks    int    `json:"checks,omitempty"`
	Files     int    `json:"files,omitempty"`
	Bundle    bool   `json:"bundle,omitempty"`
}

// Record is one line of the ledger. Kind is "case" for the opening record and
// "exhibit" for everything added afterwards.
type Record struct {
	Seq     int       `json:"seq"`
	Kind    string    `json:"kind"`
	At      time.Time `json:"at"`
	By      string    `json:"by"`
	Note    string    `json:"note,omitempty"`
	Case    string    `json:"case,omitempty"`
	Exhibit *Exhibit  `json:"exhibit,omitempty"`
	Prev    string    `json:"prev"`
	Hash    string    `json:"hash"`
}

// digest is the hash of this record, computed over the record's own JSON with
// the hash field empty. That is what makes the chain checkable by anyone with
// a sha256 and the file: no shared secret and no signature key to lose.
func (r Record) digest() string {
	r.Hash = ""
	blob, err := json.Marshal(r)
	if err != nil {
		// Every field in Record is a plain JSON value, so this cannot fail.
		panic(err)
	}
	sum := sha256.Sum256(blob)
	return hex.EncodeToString(sum[:])
}

func (r Record) sealed() Record {
	r.Hash = r.digest()
	return r
}

// ---------------------------------------------------------------- case

// Case is one opened case directory.
type Case struct {
	Dir     string
	Name    string
	Records []Record
}

// OpenCase reads the ledger of an existing case.
func OpenCase(dir string) (*Case, error) {
	raw, err := os.ReadFile(filepath.Join(dir, ledgerName))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%s has no %s, so it is not a case yet: run casefile init %s first", dir, ledgerName, dir)
		}
		return nil, err
	}
	c := &Case{Dir: dir}
	for i, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var r Record
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			return nil, fmt.Errorf("%s line %d is not a record: %v", ledgerName, i+1, err)
		}
		if r.Kind == "case" {
			c.Name = r.Case
		}
		c.Records = append(c.Records, r)
	}
	if len(c.Records) == 0 {
		return nil, fmt.Errorf("%s is empty, so this case has no opening record", ledgerName)
	}
	return c, nil
}

// Append adds a record to the ledger and returns the sealed version that was
// written. The record is written before the caller says anything to the user,
// so a case never claims something it did not record.
func (c *Case) Append(r Record) (Record, error) {
	last := ""
	if len(c.Records) > 0 {
		last = c.Records[len(c.Records)-1].Hash
	}
	r.Seq = len(c.Records) + 1
	r.Prev = last
	r.Hash = ""
	r = r.sealed()

	f, err := os.OpenFile(filepath.Join(c.Dir, ledgerName), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return Record{}, err
	}
	defer f.Close()
	blob, err := json.Marshal(r)
	if err != nil {
		return Record{}, err
	}
	if _, err := f.Write(append(blob, '\n')); err != nil {
		return Record{}, err
	}
	if err := f.Sync(); err != nil {
		return Record{}, err
	}
	c.Records = append(c.Records, r)
	return r, nil
}

// Exhibits returns the exhibit records in the order they were added.
func (c *Case) Exhibits() []Record {
	var out []Record
	for _, r := range c.Records {
		if r.Kind == "exhibit" && r.Exhibit != nil {
			out = append(out, r)
		}
	}
	return out
}

// ---------------------------------------------------------------- hashing

// HashFile hashes a file without loading it into memory, because an exhibit
// can be a disk image.
func HashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// ---------------------------------------------------------------- bundle facts

// bundleFacts reads what a boxtriage bundle says about itself. It is read
// without trusting it: the numbers are recorded as the file's claim, and the
// hash taken here is what the case actually holds.
func bundleFacts(path string) (host, collected string, checks, files int, ok bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", "", 0, 0, false
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", "", 0, 0, false
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err != nil {
			return "", "", 0, 0, false
		}
		if hdr.Name != "manifest.json" {
			continue
		}
		var m struct {
			Host struct {
				Hostname string `json:"hostname"`
			} `json:"host"`
			Started time.Time         `json:"started"`
			Checks  []json.RawMessage `json:"checks"`
			Files   []json.RawMessage `json:"files"`
		}
		if err := json.NewDecoder(tr).Decode(&m); err != nil {
			return "", "", 0, 0, false
		}
		when := ""
		if !m.Started.IsZero() {
			when = m.Started.UTC().Format(time.RFC3339)
		}
		return m.Host.Hostname, when, len(m.Checks), len(m.Files), true
	}
}

// ---------------------------------------------------------------- verify

// VerifyResult is the answer to "is this case still what it says it is".
type VerifyResult struct {
	Dir          string   `json:"dir"`
	Name         string   `json:"name"`
	Records      int      `json:"records"`
	Exhibits     int      `json:"exhibits"`
	Head         string   `json:"head"`
	ChainOK      bool     `json:"chain_ok"`
	ChainProblem string   `json:"chain_problem,omitempty"`
	Changed      []string `json:"changed,omitempty"`
	Missing      []string `json:"missing,omitempty"`
	Extra        []string `json:"extra,omitempty"`
	OK           bool     `json:"ok"`
}

// Verify checks the ledger chain and re-hashes every exhibit.
func Verify(c *Case) VerifyResult {
	res := VerifyResult{Dir: c.Dir, Name: c.Name, Records: len(c.Records), Exhibits: len(c.Exhibits())}
	if n := len(c.Records); n > 0 {
		res.Head = c.Records[n-1].Hash
	}

	// The chain first: if the ledger was edited, the record of what the files
	// should hash to is not worth checking against.
	prev := ""
	for i, r := range c.Records {
		switch {
		case r.Hash != r.digest():
			res.ChainProblem = fmt.Sprintf("record %d does not match its own hash, so it was edited after it was written", r.Seq)
		case r.Seq != i+1:
			res.ChainProblem = fmt.Sprintf("record %d is in position %d, so a record was removed or reordered", r.Seq, i+1)
		case r.Prev != prev:
			res.ChainProblem = fmt.Sprintf("record %d does not point at the record before it, so the ledger was rewritten", r.Seq)
		}
		if res.ChainProblem != "" {
			break
		}
		prev = r.Hash
	}
	res.ChainOK = res.ChainProblem == ""

	known := map[string]bool{}
	for _, r := range c.Exhibits() {
		e := r.Exhibit
		known[e.Path] = true
		full := filepath.Join(c.Dir, e.Path)
		sum, size, err := HashFile(full)
		switch {
		case err != nil:
			res.Missing = append(res.Missing, e.Path)
		case sum != e.SHA256 || size != e.Size:
			res.Changed = append(res.Changed, e.Path)
		}
	}

	// A file that appeared in the case directory without a record is the other
	// half of custody: an exhibit nobody took in is an exhibit nobody can cite.
	err := filepath.WalkDir(filepath.Join(c.Dir, exhibitDir), func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, relErr := filepath.Rel(c.Dir, path)
		if relErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if !known[rel] {
			res.Extra = append(res.Extra, rel)
		}
		return nil
	})
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		res.Extra = append(res.Extra, fmt.Sprintf("the exhibits directory could not be read: %v", err))
	}
	sort.Strings(res.Extra)

	res.OK = res.ChainOK && len(res.Changed) == 0 && len(res.Missing) == 0 && len(res.Extra) == 0
	return res
}
