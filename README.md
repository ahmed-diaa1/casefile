# casefile

[boxtriage](https://github.com/ahmed-diaa1/boxtriage) puts a sha256 beside
every file inside a bundle, so a bundle can prove that nothing inside it
changed after it was collected. It cannot prove that the bundle you are holding
today is the one somebody handed you. Anyone who edits a raw file, rewrites the
manifest and rewrites the hash of the manifest produces a bundle that verifies
perfectly against itself.

That is not a flaw in boxtriage. It is the shape of the problem: a file cannot
carry proof of its own history. The only thing that catches a consistent
forgery is a record made somewhere else, at the moment of intake.

casefile makes that record. Every file taken in is hashed and copied into a
case directory, and the record is appended to a ledger where each line carries
the hash of the line before it. Editing a record, removing one, or putting two
back in the wrong order breaks the chain.

## The run below is real

A bundle is taken in, then a copy of it is forged the way a careful forger
would: one line of `sshd_config` changed, every hash in the manifest recomputed,
the manifest's own hash recomputed. `boxtriage verify` says the forged copy is
intact, because it is: it is a well-formed bundle that agrees with itself.

```
$ boxtriage verify /tmp/forged.tar.gz
files     8 listed  8 verified  0 missing  0 added  0 changed

result    intact: every file matches the hash recorded when it was collected
$ echo $?
0
```

casefile was holding the hash from before the forgery existed:

```
$ casefile verify /tmp/case-demo
case      /tmp/case-demo
name      case-2026-12
records   3  exhibits 2
chain     intact: every record matches its hash and the record before it
head      a27ae70abcbf130a0484694dd53827bed131276d34e3b9c97fc48842e03bf1ba
exhibits  1 intact  1 changed  0 missing  0 not in the ledger

changed
  exhibits/demo.tar.gz
    the file in this case is not the one that was taken in

result    NOT intact: at least one file, or the ledger itself, is not what it was
$ echo $?
1
```

Both tools are right. The bundle is internally consistent, and it is not the
file that was handed over.

## Taking a case in

```
$ casefile init case-2026-12 -name "case-2026-12" -by a.diaa
case      case-2026-12
name      case-2026-12
opened    2026-12-26 11:12:08Z by a.diaa
ledger    case.jsonl  record 1  sha256 b978fb8bca46

$ casefile add case-2026-12 /media/usb/case.tar.gz \
    -note "handed over on a USB stick at the desk" -by a.diaa
e1  exhibits/case.tar.gz  1.8 KiB  bd9879f4d76f
     bundle from demo collected 2026-12-25 09:00:00Z, 9 checks, 8 files
     record 2, chained to b978fb8bca46

$ casefile add case-2026-12 ~/auth.log -note "exported by the client" -by a.diaa
e2  exhibits/auth.log  86 B  519233c80cc7
     record 3, chained to f8fc3044faa6
```

`add` copies the file into `exhibits/` and records its hash, its size, who took
it in, and when. When the file is a boxtriage bundle it also records what the
bundle says about itself: the host, when it was collected, how many checks and
how many files. Those are recorded as the bundle's claim, not as fact; the hash
beside them is the fact.

Adding the same file twice does nothing and says so. Adding a different file
under a name already in the case is refused, because one of the two would then
have no record of its own.

```
$ casefile list case-2026-12
case      case-2026-12  case-2026-12  3 records

id   added                host         collected            size       file
e1   2026-12-26 11:12:08Z demo         2026-12-25 09:00:00Z 1.8 KiB    exhibits/case.tar.gz
e2   2026-12-26 11:12:08Z -            -                    86 B       exhibits/auth.log
```

## The ledger

`case.jsonl` is one JSON object per line, append only:

```json
{"seq":2,"kind":"exhibit","at":"2026-12-26T11:12:08Z","by":"a.diaa","note":"handed over on a USB stick at the desk","exhibit":{"id":"e1","path":"exhibits/demo.tar.gz","sha256":"bd9879f4d76f...","size":1837,"host":"demo","collected":"2026-12-25T09:00:00Z","checks":9,"files":8,"bundle":true},"prev":"b978fb8bca46...","hash":"f8fc3044faa6..."}
```

`hash` is the sha256 of that record's own JSON with the `hash` field empty, and
`prev` is the hash of the record before it. No key, no signature file, nothing
to lose: anyone with `sha256sum` and the file can recompute the chain by hand.

`verify` checks three things, in this order:

1. every record matches its own hash, so nothing was edited in place;
2. the records are numbered 1, 2, 3 with no gap, so nothing was removed;
3. each record points at the one before it, so nothing was reordered;
4. every exhibit still hashes to what was recorded, and nothing in `exhibits/`
   was added without a record.

A broken chain stops the report at the first broken record, because a ledger
that was edited is not a trustworthy list of what the files should hash to.

## What this does not do

**It does not stop someone who rewrites the whole ledger.** A hash chain proves
that nobody edited the records that exist. It cannot prove that these are the
only records that ever existed: anyone with write access to the directory can
build a fresh, internally consistent ledger with different contents. The
defence is to keep the head hash somewhere the other person does not control.
`verify` prints it for exactly that reason:

```
head      a27ae70abcbf130a0484694dd53827bed131276d34e3b9c97fc48842e03bf1ba
```

Write it in the case notes, mail it to yourself, or paste it into the ticket
when the case opens. A ledger that has been rebuilt will not end on the head
hash you wrote down.

**It does not encrypt anything.** The case is plain files in a directory. If
the exhibits are sensitive, the directory needs to be on encrypted storage;
casefile says what a file is, not who may read it.

**It does not sign anything.** There is no key to manage and no certificate to
expire, which is also why it cannot tell you *who* made a record beyond the
name typed into `-by`. That name is a note, not an identity.

**It does not read the evidence.** It hashes files and reads a bundle's
manifest. Whether a bundle's contents are good is boxtriage's and
[boxpolicy](https://github.com/ahmed-diaa1/boxpolicy)'s question.

## Commands and exit codes

```
casefile init   DIR [-name NAME] [-note TEXT] [-by WHO]
casefile add    DIR FILE... [-note TEXT] [-by WHO]
casefile verify DIR [-json]
casefile list   DIR [-json]
casefile show   DIR ID [-json]
```

| exit | meaning |
| --- | --- |
| 0 | intact |
| 1 | something does not match: a changed exhibit, a missing one, a file with no record, or a broken chain |
| 2 | the command line, the case directory or the ledger could not be read |

`show DIR ID` prints one record beside the state of the file right now, which
is what a reviewer asks for first:

```
$ casefile show case-2026-12 e1
id        e1
file      exhibits/demo.tar.gz
taken in  2026-12-26 11:12:08Z by a.diaa
sha256    bd9879f4d76f...  1.8 KiB
note      handed over on a USB stick at the desk
bundle    host demo  collected 2026-12-25 09:00:00Z  9 checks  8 files
record    2  prev b978fb8bca46  hash f8fc3044faa6
now       matches the record
```

## Building and testing

```
go build -o casefile .
go test ./...
```

Standard library only. Go 1.22 or newer.

The tests take a case from empty to verified and then break it in each of the
ways the tool claims to catch: an exhibit edited in place, an exhibit deleted,
a file dropped into `exhibits/` with no record, a ledger record edited, a
record removed from the middle, two records swapped. They also check that
adding the same file twice is a no-op, that a different file with the same name
is refused, that bundle facts are recorded when the exhibit is a bundle and
left empty when it is not, that `-json` carries the same answers as the text,
and that a directory which is not a case says so instead of looking empty.

## Continuous integration

`ci.yml` runs `gofmt`, `go vet`, `go test` and a build. It sits outside
`.github/workflows/` because the token that publishes these repositories cannot
create workflow files, and GitHub rejects the whole push when one is included:

```
mkdir -p .github/workflows && git mv ci.yml .github/workflows/ci.yml
```

## License

MIT
