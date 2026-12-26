# bitwrap as a "GitHub for music" — draft plan

Status: draft, 2026-11-17. Not a commitment. Source of truth is project-datum
record 6553; this document checks that decision against the product
imperatives and names the smallest next step for each.

Honest framing: the name is ambitious. The idea underneath is small. It is a
public place where music objects have stable content IDs, a parent link, and a
license, and where a Claude user can find them over MCP. Everything else in
this document is either already built somewhere in the suite or is optional.

## The plan in one paragraph

The target user is now someone using Claude who discovers the bitwrap suite
over MCP and then forks the tools, or remixes the tracks, to do their own
DJing and mixing (6553, superseding the "music fiddler" persona, 6480).
bitwrap.io becomes the entry point. Tracks, loop sets, set playlists and
live-code programs are content-addressed objects. Forking a track is remixing,
and the new object records its parent CIDs. There is a public feed and a page
per track that shows its license and fork tree, plus an MCP endpoint. The code
stays open source; the value is the network of people and their discoveries
(6506). Identity and storage sit on the private Rust ledger (6503). The genre
vocabulary comes from beatscript.app/ontology (6505). djrust is the public MIT
engine (6502).

### Licensing

- Generated deterministic snapshots stay **CC0**.
- Tracks made in the desktop app default to **CC0**. The author can change it
  to **CC BY** (forks carry attribution) or **All rights reserved**. Never
  label the last one "unlicensed".
- **Visibility** (public or private) is a separate setting from the license.
  A private CC0 track is valid; an "All rights reserved" public track is valid.
- In progress: run f0096de8, branch `feat/track-license` in djrust-vevr-se.

## What already exists

Most of the plumbing is in place. That is why this is a small idea.

| Piece | Where | State |
|---|---|---|
| Content-addressed share envelopes | beats-bitwrap-io `PUT /o/{cid}`, `internal/share` | live |
| Parent-CID lineage | `parents` in `beats-share.schema.json` (max 8, newest first) | in schema, written by `collect.js` when a share is re-shared |
| Public stateless MCP | beats.bitwrap.io `/mcp`: `generate_share`, `list_genres`, `get_song`, `get_render_status` | live, but on beats, not bitwrap.io |
| Per-share page | `internal/share/share_page.go` | live, no license, no fork tree |
| Stems for remixers | composition schema `stems` | live in the render worker |
| Genre ontology | beatscript.app/ontology (MCP at beatscript.app/ontology/mcp) | live |
| Track license field | djrust-vevr-se `feat/track-license` | in progress |
| Identity ledger | bitwrap-storage-vevr-se | decided, private |

Missing: a license field in the share schema, a fork-tree view, a feed, an
MCP endpoint on bitwrap.io itself, and any object type besides a beats share
(loop set, set playlist, live-code program).

## Against each imperative

### bitwrap 1 — Target user

> Someone fiddling with music like a DJ, not a serious producer.

- **Meets it:** the new user still DJs and mixes rather than produces. Remixing
  by forking a CID is a fiddler's action, not a producer's.
- **Falls short:** the skill still names the old persona. 6553 changes who
  arrives (a Claude user over MCP) and adds that they fork the *tools*, not
  just the tracks. The imperative and record 6480 are now out of date, so
  scoping against them gives the wrong answer.
- **Smallest next step:** update bitwrap imperative 1 in the
  `product-imperatives` skill to the 6553 wording and mark 6480 superseded.

### bitwrap 2 — djrust is the hub

> All hardware, all features carried over; always falls back to software.

- **Meets it:** the plan adds nothing to the engine. Objects are data, and the
  engine plays them. The license setting is being built in djrust-vevr-se, so
  it lands in the hub first.
- **Falls short:** the public object today is a *beats* share envelope, a Go/JS
  format. If "GitHub for music" means djrust objects, the canonical schema has
  to be owned by the public djrust crate (6502), not by beats.
- **Smallest next step:** decide which repo owns the object schema. Recommend
  publishing it under `bitwrap.io/schema/` (as 6503 already requires for public
  schemas) and having both beats and djrust validate against it.

### bitwrap 3 — CID sharing everywhere

> Web/WASM, Android, iPad. Next: shareable whole-app state, after the identity wallet.

- **Meets it:** this plan is CID sharing with a parent pointer. It is the
  imperative's natural next step.
- **Falls short:** lineage is in the web share only. Android and the Swift app
  don't write `parents`, and nothing writes a license yet. Whole-app state (a
  set playlist is close to it) is gated on the identity wallet, which is not
  built.
- **Smallest next step:** add `license` (`CC0` default, `CC-BY-4.0`,
  `all-rights-reserved`) and `visibility` to the share schema. Both fields go
  into the CID, so a license change is a new object, which is the honest
  behaviour.

### bitwrap 4 — Headless and MCP-drivable

> With offline rendering of anything the live app plays.

- **Meets it:** this is the plan's discovery channel. beats.bitwrap.io already
  serves a public MCP endpoint, and the render worker produces audio and stems
  offline.
- **Falls short:** the endpoint lives on beats.bitwrap.io, not bitwrap.io, and
  it can generate and fetch but cannot fork, list a lineage, or search by
  genre. A Claude user can't yet "discover and remix" with it.
- **Smallest next step:** add two read-only tools to the public MCP:
  `fork_share(cid, changes)` (returns a new envelope with `parents=[cid]`) and
  `get_lineage(cid)`. Then link it from bitwrap.io's `llms.txt`.

### bitwrap 5 — No-network build

> Compile-time feature flag in the Rust engine.

- **Meets it:** CIDs are computed locally. A track can be made, licensed and
  hashed with no network.
- **Falls short:** nothing yet, but publishing, feeds and fork trees are
  network features and will be tempting to wire into djrust.
- **Smallest next step:** keep publish behind the existing configurable publish
  base (6502) and behind the network feature flag. Add a test that the
  no-network build still computes the same CID.

### Cross-cutting — Build in Rust

- **Meets it:** the ledger (6503) and the engine (6502) are Rust.
- **Falls short:** the existing CID, share and MCP code is Go and JS
  (beats-bitwrap-io). bitwrap.io's own server is Go.
- **Smallest next step:** don't port anything now. Pin CID parity between the
  Go seal and djrust with shared test vectors, the same way `seal` already
  pins Go/JS parity.

### Cross-cutting — Clean sources only

- **Meets it:** CC0 by default is the cleanest possible start, and the engine
  is MIT.
- **Falls short:** a "GitHub for music" invites uploads of samples the uploader
  doesn't own. Today everything is generated, so the risk is zero; it stops
  being zero the day audio uploads are allowed.
- **Smallest next step:** v1 accepts only generated or engine-native objects
  (envelopes, programs), no uploaded audio. Write that down as the rule.

### Cross-cutting — Contribution policy

> Feature requests welcome; no outside code or PRs.

- **Conflict, flagged.** "GitHub for music" and "forks the tools" invite
  exactly the outside contributions this policy rules out. They can coexist
  only if forking is the *only* path: people fork and keep their changes, and
  nothing flows back as a PR. That is consistent with 6506 (open code, the
  network is the value), but it should be said out loud, because the
  "GitHub" name implies pull requests.
- **Smallest next step:** add one sentence to the bitwrap.io landing and
  README: "Fork freely; we don't take pull requests. Feature requests welcome."

### pflow imperatives

Not directly in scope. One rule carries over: pflow 6, no hook-chasing. "GitHub
for music" is a headline. Use it internally; public copy should describe what
a visitor can actually do today.

## What not to build yet

- No feed ranking, stars, follows or comments. A plain reverse-chronological
  feed is enough until there are people.
- No audio uploads (see clean sources).
- No private-visibility enforcement beyond "not in the feed" until the
  identity ledger exists. Anything stored at a public CID URL is public; say so
  in the UI.
- No new domain. bitwrap.io is the entry point; beats.bitwrap.io keeps serving.

## Top three gaps

1. **The imperatives are stale.** bitwrap 1 still describes the superseded
   persona, and the contribution policy contradicts "GitHub" unless the plan
   says forks never come back as PRs. Fix the skill before scoping more work
   against it.
2. **No license in the CID.** Lineage exists, but nothing records a license or
   visibility, so a fork tree can't show what a remixer may do. The
   `feat/track-license` work in djrust-vevr-se needs a matching field in the
   public share schema, and the schema needs one owner.
3. **The MCP door is on the wrong host and can't fork.** The public MCP is on
   beats.bitwrap.io and has no fork or lineage tools, so the new target user
   can't do the one thing the plan is about.

## Related records

project-datum 6553 (this decision), 6506, 6503, 6505, 6502, 6480 (superseded).
