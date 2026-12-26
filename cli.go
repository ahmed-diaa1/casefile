package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const usage = `casefile ` + version + `

Keeps custody of evidence files: what was taken in, when, by whom, and whether
it is still the same file today.

  casefile init   DIR [-name NAME] [-note TEXT] [-by WHO]
  casefile add    DIR FILE... [-note TEXT] [-by WHO]
  casefile verify DIR [-json]
  casefile list   DIR [-json]
  casefile show   DIR ID [-json]
  casefile version

init    starts a case directory and writes its opening ledger record
add     hashes each file, copies it into DIR/exhibits/, and records it
verify  re-hashes every exhibit and checks the ledger chain
list    prints the exhibits in the order they were added
show    prints one exhibit's record and its state now

Exit codes: 0 intact, 1 something does not match, 2 the command line or the
case could not be read.
`

// errUsage marks a command line that did not make sense.
var errUsage = fmt.Errorf("usage")

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, out, errw io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(errw, usage)
		return exitProblem
	}
	cmd, rest := args[0], args[1:]

	var err error
	switch cmd {
	case "init":
		err = initCase(rest, out, errw)
	case "add":
		err = addExhibit(rest, out, errw)
	case "verify":
		err = verifyCase(rest, out, errw)
	case "list":
		err = listCase(rest, out, errw)
	case "show":
		err = showExhibit(rest, out, errw)
	case "version", "-version", "--version":
		fmt.Fprintln(out, "casefile "+version)
		return exitOK
	case "help", "-h", "--help":
		fmt.Fprint(out, usage)
		return exitOK
	default:
		fmt.Fprintf(errw, "casefile: unknown command %q\n\n", cmd)
		fmt.Fprint(errw, usage)
		return exitProblem
	}

	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, errUsage):
		return exitProblem
	case errors.Is(err, errNotIntact):
		return exitFailed
	default:
		fmt.Fprintf(errw, "casefile: %v\n", err)
		return exitProblem
	}
}

// errNotIntact says the case is readable but something in it does not match.
// It is separate from a plain error because it has its own exit code: a
// nightly verify that returns 0 is how a case stops being checked by hand.
var errNotIntact = fmt.Errorf("not intact")

func initCase(args []string, out, errw io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(errw)
	name := fs.String("name", "", "a name for the case")
	note := fs.String("note", "", "a note on the opening record")
	by := fs.String("by", "", "who is opening the case")
	if err := fs.Parse(reorder(args, map[string]bool{"-name": true, "--name": true, "-note": true, "--note": true, "-by": true, "--by": true})); err != nil {
		return errUsage
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("init needs one directory: %w", errUsage)
	}
	dir := fs.Arg(0)
	if *name == "" {
		*name = filepath.Base(filepath.Clean(dir))
	}

	if _, err := os.Stat(filepath.Join(dir, ledgerName)); err == nil {
		return fmt.Errorf("%s already holds a case; adding to it is what add is for", dir)
	}
	if err := os.MkdirAll(filepath.Join(dir, exhibitDir), 0o755); err != nil {
		return err
	}
	c := &Case{Dir: dir}
	rec, err := c.Append(Record{Kind: "case", At: time.Now().UTC(), By: who(*by), Note: *note, Case: *name})
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "case      %s\n", dir)
	fmt.Fprintf(out, "name      %s\n", *name)
	fmt.Fprintf(out, "opened    %s by %s\n", rec.At.Format("2006-01-02 15:04:05Z"), rec.By)
	fmt.Fprintf(out, "ledger    %s  record 1  sha256 %s\n", ledgerName, short(rec.Hash))
	return nil
}

func addExhibit(args []string, out, errw io.Writer) error {
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	fs.SetOutput(errw)
	note := fs.String("note", "", "a note on each record added")
	by := fs.String("by", "", "who is adding the exhibit")
	if err := fs.Parse(reorder(args, map[string]bool{"-note": true, "--note": true, "-by": true, "--by": true})); err != nil {
		return errUsage
	}
	if fs.NArg() < 2 {
		return fmt.Errorf("add needs a case directory and at least one file: %w", errUsage)
	}
	dir, paths := fs.Arg(0), fs.Args()[1:]
	c, err := OpenCase(dir)
	if err != nil {
		return err
	}

	for _, src := range paths {
		sum, size, err := HashFile(src)
		if err != nil {
			return err
		}
		name := filepath.Base(src)
		rel := exhibitDir + "/" + name
		dest := filepath.Join(dir, rel)

		if prev, ok := exhibitByPath(c, rel); ok {
			if prev.SHA256 == sum {
				fmt.Fprintf(out, "%s  already an exhibit as %s, nothing added\n", name, prev.ID)
				continue
			}
			return fmt.Errorf("%s already holds a different file; rename one of them so both can be kept", rel)
		}

		if err := copyFile(src, dest); err != nil {
			return err
		}
		host, collected, checks, files, isBundle := bundleFacts(dest)
		e := &Exhibit{
			ID:        fmt.Sprintf("e%d", len(c.Exhibits())+1),
			Path:      rel,
			SHA256:    sum,
			Size:      size,
			Host:      host,
			Collected: collected,
			Checks:    checks,
			Files:     files,
			Bundle:    isBundle,
		}
		rec, err := c.Append(Record{Kind: "exhibit", At: time.Now().UTC(), By: who(*by), Note: *note, Exhibit: e})
		if err != nil {
			// Do not leave a file behind that no record points at.
			os.Remove(dest)
			return err
		}
		fmt.Fprintf(out, "%s  %s  %s  %s\n", e.ID, rel, humanSize(size), short(sum))
		if isBundle {
			fmt.Fprintf(out, "     bundle from %s collected %s, %d checks, %d files\n", host, stamp(collected), checks, files)
		}
		fmt.Fprintf(out, "     record %d, chained to %s\n", rec.Seq, short(rec.Prev))
	}
	return nil
}

func verifyCase(args []string, out, errw io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(errw)
	asJSON := fs.Bool("json", false, "machine readable result")
	if err := fs.Parse(reorder(args, map[string]bool{})); err != nil {
		return errUsage
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("verify needs one case directory: %w", errUsage)
	}
	c, err := OpenCase(fs.Arg(0))
	if err != nil {
		return err
	}
	res := Verify(c)

	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return err
		}
	} else {
		printVerify(out, res)
	}
	if !res.OK {
		return fmt.Errorf("%w: this case is not the one that was recorded", errNotIntact)
	}
	return nil
}

func printVerify(w io.Writer, res VerifyResult) {
	fmt.Fprintf(w, "case      %s\n", res.Dir)
	fmt.Fprintf(w, "name      %s\n", res.Name)
	fmt.Fprintf(w, "records   %d  exhibits %d\n", res.Records, res.Exhibits)
	if res.ChainOK {
		fmt.Fprintf(w, "chain     intact: every record matches its hash and the record before it\n")
	} else {
		fmt.Fprintf(w, "chain     BROKEN: %s\n", res.ChainProblem)
	}
	fmt.Fprintf(w, "head      %s\n", res.Head)
	fmt.Fprintf(w, "exhibits  %d intact  %d changed  %d missing  %d not in the ledger\n",
		res.Exhibits-len(res.Changed)-len(res.Missing), len(res.Changed), len(res.Missing), len(res.Extra))

	for _, p := range res.Changed {
		fmt.Fprintf(w, "\nchanged\n  %s\n    the file in this case is not the one that was taken in\n", p)
	}
	for _, p := range res.Missing {
		fmt.Fprintf(w, "\nmissing\n  %s\n    the ledger records this exhibit and the file is gone\n", p)
	}
	for _, p := range res.Extra {
		fmt.Fprintf(w, "\nnot in the ledger\n  %s\n    this file is in the case and no record says where it came from\n", p)
	}

	fmt.Fprintln(w)
	if res.OK {
		fmt.Fprintf(w, "result    intact: this case holds what was recorded when it was taken in\n")
	} else {
		fmt.Fprintf(w, "result    NOT intact: at least one file, or the ledger itself, is not what it was\n")
	}
}

func listCase(args []string, out, errw io.Writer) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(errw)
	asJSON := fs.Bool("json", false, "machine readable list")
	if err := fs.Parse(reorder(args, map[string]bool{})); err != nil {
		return errUsage
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("list needs one case directory: %w", errUsage)
	}
	c, err := OpenCase(fs.Arg(0))
	if err != nil {
		return err
	}
	exhibits := c.Exhibits()

	if *asJSON {
		doc := struct {
			Name     string    `json:"name"`
			Dir      string    `json:"dir"`
			Exhibits []Exhibit `json:"exhibits"`
		}{Name: c.Name, Dir: c.Dir}
		for _, r := range exhibits {
			doc.Exhibits = append(doc.Exhibits, *r.Exhibit)
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(doc)
	}

	fmt.Fprintf(out, "case      %s  %s  %d records\n\n", c.Dir, c.Name, len(c.Records))
	if len(exhibits) == 0 {
		fmt.Fprintln(out, "no exhibits yet")
		return nil
	}
	fmt.Fprintf(out, "%-4s %-20s %-12s %-20s %-10s %s\n", "id", "added", "host", "collected", "size", "file")
	for _, r := range exhibits {
		e := r.Exhibit
		fmt.Fprintf(out, "%-4s %-20s %-12s %-20s %-10s %s\n",
			e.ID, r.At.Format("2006-01-02 15:04:05Z"), orDash(e.Host), orDash(stamp(e.Collected)), humanSize(e.Size), e.Path)
	}
	return nil
}

func showExhibit(args []string, out, errw io.Writer) error {
	fs := flag.NewFlagSet("show", flag.ContinueOnError)
	fs.SetOutput(errw)
	asJSON := fs.Bool("json", false, "machine readable record")
	if err := fs.Parse(reorder(args, map[string]bool{})); err != nil {
		return errUsage
	}
	if fs.NArg() != 2 {
		return fmt.Errorf("show needs a case directory and an exhibit id: %w", errUsage)
	}
	c, err := OpenCase(fs.Arg(0))
	if err != nil {
		return err
	}
	id := fs.Arg(1)

	var found *Record
	for i, r := range c.Records {
		if r.Kind == "exhibit" && r.Exhibit != nil && r.Exhibit.ID == id {
			found = &c.Records[i]
			break
		}
	}
	if found == nil {
		return fmt.Errorf("no exhibit in this case has the id %q", id)
	}

	now, size, err := HashFile(filepath.Join(c.Dir, found.Exhibit.Path))
	state := "matches the record"
	switch {
	case err != nil:
		state = "the file is gone"
	case now != found.Exhibit.SHA256:
		state = "DOES NOT match the record"
	}

	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"record": found,
			"now": map[string]any{
				"sha256": now,
				"size":   size,
				"state":  state,
			},
		})
	}

	e := found.Exhibit
	fmt.Fprintf(out, "id        %s\n", e.ID)
	fmt.Fprintf(out, "file      %s\n", e.Path)
	fmt.Fprintf(out, "taken in  %s by %s\n", found.At.Format("2006-01-02 15:04:05Z"), found.By)
	fmt.Fprintf(out, "sha256    %s  %s\n", e.SHA256, humanSize(e.Size))
	if found.Note != "" {
		fmt.Fprintf(out, "note      %s\n", found.Note)
	}
	if e.Bundle {
		fmt.Fprintf(out, "bundle    host %s  collected %s  %d checks  %d files\n", e.Host, stamp(e.Collected), e.Checks, e.Files)
	}
	fmt.Fprintf(out, "record    %d  prev %s  hash %s\n", found.Seq, short(found.Prev), short(found.Hash))
	fmt.Fprintf(out, "now       %s\n", state)
	return nil
}

// ---------------------------------------------------------------- helpers

func exhibitByPath(c *Case, rel string) (Exhibit, bool) {
	for _, r := range c.Exhibits() {
		if r.Exhibit.Path == rel {
			return *r.Exhibit, true
		}
	}
	return Exhibit{}, false
}

func copyFile(src, dest string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	tmp := dest + ".part"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dest)
}

func who(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	for _, k := range []string{"USER", "LOGNAME"} {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return "unknown"
}

func short(hash string) string {
	if len(hash) > 12 {
		return hash[:12]
	}
	return hash
}

// stamp prints a recorded time the way a reader expects to read it, and leaves
// anything it cannot parse alone rather than hiding it.
func stamp(s string) string {
	if s == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return s
	}
	return t.UTC().Format("2006-01-02 15:04:05Z")
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGT"[exp])
}

// reorder moves flags to the front so they may follow the positional
// arguments, which is how the usage text writes them.
func reorder(args []string, withValue map[string]bool) []string {
	var flags, rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if withValue[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		rest = append(rest, a)
	}
	return append(flags, rest...)
}
