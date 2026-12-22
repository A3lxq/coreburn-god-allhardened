# Fenwick Systems -- coreburnd (god/allhardened build)

![banner](banner.jpeg)

**Difficulty: God tier.** The eighth and final box of **Coreburn**,
an 8-tier binary-exploitation/pwn ladder -- a separate ladder from
[The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, auditing "Fenwick Systems," a legacy C-services vendor that
never modernized, one network service per tier, mitigations toggled
on deliberately as the ladder climbs. This is the last unit on the
list, and it has every mitigation this ladder knows how to turn on.

This box chains two primitives the ladder already built separately,
rather than introducing a third bug class. `NOTE <len>\n<data>`
passes attacker bytes straight to `dprintf()` with no arguments --
the same format-string bug as tiers 3 and 4 -- and scanning `%N$p`
reveals both a live heap pointer and a PIE-relative pointer into the
binary's own data segment. `ALLOC`/`FREE`/`WRITE` manage the same
heap "note" slots as tier 7's tcache-poisoning primitive, with the
same bug: `WRITE` never checks whether a slot was already `FREE`d.
The format-string leak supplies everything the tcache-poisoning
write needs -- no honest `LEAK`/`STAT` command exists on this build.
10 real scoring flags, no decoys.

**Mitigations compiled into this build: everything.** NX, canary,
PIE, ASLR (the platform default throughout this entire ladder --
nothing in any tier ever disabled it), `_FORTIFY_SOURCE=2`, and full
RELRO (`-z relro -z now`). FORTIFY hardens libc calls that have a
compile-time-known destination size against overflow; it has nothing
to say about a format string with no arguments, or about what's
sitting in memory that was already `free()`d. Full RELRO locks the
GOT; the write in this chain never goes near it, aiming at an
ordinary writable `.data` function pointer (`g_dispatch`) instead,
exactly as it did in tier 7.

**The leak, in detail.** Position 14 of the format-string scan is a
live heap pointer -- slot 0's own address, needed to compute
safe-linking's XOR mask for the tcache write, same role tier 7's
`LEAK` command played, just reached through the bug instead of asked
for. Position 38 is a pointer into this binary's own data segment, a
fixed `0x2470` bytes above wherever the binary happened to load this
run -- confirmed during development by comparing the leaked value
against the running process's own `/proc/<pid>/maps`, and found
stable across rebuilds. From that, `pie_base = leaked - 0x2470`, and
every other address in the binary (`g_dispatch`, `win_shell`,
`default_dispatch`) follows from their own static offsets, read
straight off the downloaded binary via `nm` -- exactly the same
"leak one anchor, derive the rest from the symbol table" technique
every earlier PIE tier in this ladder already used.

> "coreburnd on this unit has everything: NX, canary, PIE, FORTIFY,
> full RELRO. All five. None of them check a format string for
> missing arguments, and none of them check whether a heap slot was
> already freed before something writes into it again." — see
> [`STORY.md`](STORY.md) for the final case file.

## The service

Connect with `nc <host> <port>`. Commands:

- `HELP` -- usage text.
- `ALLOC <idx 0..3> <size 24..120>` -- allocate a note into a slot.
- `WRITE <idx> <len>\n<data>` -- write up to that note's own
  allocated size into it. Works even if the slot was already `FREE`d
  -- the actual heap bug.
- `FREE <idx>` -- release a note's memory.
- `NOTE <len>\n<data>` -- logged verbatim through `dprintf()` with no
  arguments -- the actual format-string bug.
- `PROVE <hex>` -- checkpoint: submit `g_dispatch`'s current
  (PIE-relative) value.
- `DISPATCH` -- call through `g_dispatch`, whatever it currently
  points at.

The compiled service binary (with your deployment's own flag 2 already
patched in) is downloadable read-only from the second exposed port,
e.g. `GET /coreburnd`.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/coreburnd.c`, `docker/entrypoint.sh`,
the per-team `CTF_SECRET`/HMAC flag scheme) which the orchestrator
pulls in as a git submodule under its own
`boxes-src/coreburn-god-allhardened/`.

To build and run it standalone for testing (from this repo's root):
```bash
docker build -t ctf-boxes/coreburn-god-allhardened:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 7608:7608 -p 7708:7708 \
    ctf-boxes/coreburn-god-allhardened:latest
```

`docker/exploit_test.py <port>` is a reference solve script: it reads
`default_dispatch`/`win_shell`/`g_dispatch`'s static offsets from the
downloaded binary itself (never hardcoded), scans the format string
for both leaks, forges the safe-linking encoded `next` pointer, and
drives the full intended path (leak → poison → reclaim at
`&g_dispatch` → forged handler → `DISPATCH` → spawned shell →
OS-foothold chain) end to end against a running instance.

## More

- [`STORY.md`](STORY.md) — the in-universe case file
