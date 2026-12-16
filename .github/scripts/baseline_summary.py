#!/usr/bin/env python3
"""Render the shifted baselines integrationTest wrote as a GitHub Actions job summary.

CI runs integrationTest with -PignoreBaselines=true, so a counter that leaves its committed
baseline does not stop the tests; it writes a shifted copy under build/test-output/shifted-baselines/,
and the job's last step fails on it instead. This compares each shifted copy with the committed file
it shifted from and prints, as Markdown, one table per fixture or scorecard case, marking a move with
✅ or ❌ where the counter has a better direction (a scorecard's -tp up, its -fp or -fn down, an import
counter that DEFECT_RULES counts as a defect down). An import table has a row per counter: committed value, new
value, delta. A scorecard table has a row per attribute: its TP, FP and FN, precision and recall, each
cell `committed ±change ✅`, the change in points for a percentage.
With no shifted baselines it prints a one-line all-clear.

With --since REF it compares committed baselines instead: each baseline file at REF against the same file
in the working tree, so on a PR's merge commit (REF = HEAD^1, the base) it shows the baseline shifts the PR
commits, whatever integrationTest wrote. CI posts that as one PR comment, updated on each run.

Two layouts:
  * stabs import baselines: <root>/build/test-output/shifted-baselines/<fixture>-baseline.json against
    <root>/src/test/resources/baselines/, counters as {"counters": {name: {"min", "max", "degrades"}}}.
  * ghicpp scorecards: <root>/ghicpp/build/test-output/shifted-baselines/scorecard-<case>.json against
    <root>/ghicpp/src/test/resources/ghicpp/scorecard/baselines/<case>.json, a flat {name: count} map,
    and scorecard-<case>.instances.txt against <case>.instances.txt, a line `<counter> <instance>` per
    false positive and false negative. An instance that came or went moves the scorecard as a counter
    does; the summary lists them under its table, and the patch carries both files.

Usage: baseline_summary.py [repo-root] [--artifact NAME] [--summary FILE] [--output FILE]
                           [--patch DIR [--patch-artifact NAME]] [--since REF]
  --summary  append the Markdown there (CI passes $GITHUB_STEP_SUMMARY) instead of printing it
  --output   append `moved=<count>` there (CI passes $GITHUB_OUTPUT), so a later step can fail the job
  --patch    when a counter moved, write shifted-baselines.diff in DIR: every moved baseline's committed
             file turned into its shifted copy, ready for `git apply` at the repository root
  --since    compare the baselines at git revision REF with the working tree's, not with shifted copies;
             takes neither --artifact nor --patch
  --comment  also write the Markdown to FILE, with fewer instances listed or cut short to fit a PR comment
With --summary, it also prints one `::warning` workflow command per moved baseline, which GitHub shows
as an annotation on the run and the PR.
"""
import argparse
import difflib
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

SHIFTED = Path("build/test-output/shifted-baselines")
STABS_BASELINES = Path("src/test/resources/baselines")
SCORECARD_BASELINES = Path("ghicpp/src/test/resources/ghicpp/scorecard/baselines")
# The patch's file name inside its artifact.
PATCH_NAME = "shifted-baselines.diff"
# How many degraded targets to name per counter before eliding the rest.
MAX_TARGETS = 6
# How many scorecard instances that came or went to list per case before eliding the rest.
MAX_INSTANCES = 100
# A GitHub comment's limit is 65536 characters; this leaves room for the marker the workflow adds.
COMMENT_LIMIT = 65000


def load(path):
    try:
        return parse(path.read_text())
    except OSError:
        return None


def parse(text):
    try:
        return json.loads(text) if text is not None else None
    except ValueError:
        return None


def stabs_counters(doc):
    """{name: (min, max, degrades)} from a stabs baseline document."""
    out = {}
    for name, r in (doc or {}).get("counters", {}).items():
        out[name] = (int(r.get("min", 0)), int(r.get("max", 0)), tuple(r.get("degrades", ())))
    return out


def scorecard_counters(doc):
    return {name: (int(v), int(v), ()) for name, v in (doc or {}).items() if isinstance(v, (int, float))}


def fmt_range(r):
    if r is None:
        return "—"
    lo, hi, _ = r
    return f"{lo}" if lo == hi else f"{lo}..{hi}"


def fmt_delta(old, new):
    if old is None or new is None:
        return "new" if old is None else "removed"

    def signed(n):
        return f"+{n}" if n > 0 else f"{n}" if n < 0 else "0"

    (olo, ohi, _), (nlo, nhi, _) = old, new
    if olo == ohi and nlo == nhi:
        return signed(nlo - olo)
    if nlo - olo == nhi - ohi:
        return signed(nlo - olo)
    return f"{signed(nlo - olo)} / {signed(nhi - ohi)}"


GOOD, BAD = "✅", "❌"


# Which import counters count a defect, so that more of one is worse: (pattern, class), first full match
# wins. Kept in step with the classification of the baseline-defects charts. The classes:
#   degradation  emitted through degradation(), or carries `degrades`: an artifact shipped damaged
#   error        emitted at err() level
#   warn         emitted at warn() level: an input item was lost or mishandled
#   suspect      debug level, but the name and call site describe lost or unresolved input
#   ok           bookkeeping, successes, volume, or a subset of another defect counter
DEFECT_RULES = [(re.compile(rx), cls) for rx, cls in [
    (r"vtable-failed-truly-missing", "ok"),  # a subset of vtable-failed
    (r"value-dropped-(bnsym|ensym)", "ok"),  # BNSYM/ENSYM values are redundant markers, not lost data
    (r"param-unnamed-padded", "ok"),  # a parameter the source leaves unnamed, rebuilt from the mangled name
    (r"param-typed-anonymous", "ok"),  # pointer-to-member parameters laid out right, only named Anon_
    (r"vtable-reconstructed", "ok"),  # a vtable stabs never describe, partly recovered
    (r"dtm-conflicts-(pre|post)", "ok"),  # totals; dtm-conflicts-created is the defect
    (r"array-count-substituted|base-synthesized|base-layout-failed|body-pointer-pointee|body-reference-referent|"
     r"dangling-ref|field-dropped|field-type|global-typed-.*|global-untyped|local-typed-.*|local-untyped|local-dropped|"
     r"param-typed-.*|param-untyped|placeholder-undefined-fields|placeholder-unresolved|"
     r"reglocal-unmapped-regnum|static-typed-.*|struct-mostly-undefined|struct-truncated|vtable-failed(-.*)?|"
     r"vtable-swept-empty|vtable-vbase-count-mismatch|xref-stub-in-array-element|dtm-conflicts-created|"
     r"function-this-synthesized|method-demangle-fallback|method-no-mangled|method-physname-ambiguous|"
     r"vftable-slot-name-collision|vtable-abi-assumed|vtable-gcc2-layout|method-this-cls|vbase-layout-failed|"
     r"param-unnamed-untyped|method-stub-param-untyped|vftable-slot-this-untyped|struct-longer-than-stab|"
     r"vbase-offset-unreadable", "degradation"),
    (r"apply-error.*|parse-error|harvest-parse-errors|inheritance-failed", "error"),
    (r"canonical-key-multi-kind|class-not-struct|global-applied-then-overwritten|global-offcut-in-larger-data|"
     r"local-var-error|named-typedef-unresolved|stab-string-create-failed|textrange-rejected|unparsed-trailing|"
     r"value-dropped-.*|sourcemap-entry-unmapped|sourcemap-entry-rejected|sourcemap-error-.*", "warn"),
    (r"text-undisassembled-code|text-data-no-coverage|data-no-coverage|unresolved-xref|xref-undefined|"
     r"unresolved-symbol|static-member-unresolved|vtable-virtual-no-function|vtable-virtual-no-impl|"
     r"demangle-not-applied|demangle-failed.*|desc-dropped-.*|contenthash-collision|typeinfo-unread|"
     r"demangler-unbound-stub", "suspect"),
]]


def defect_class(name, has_degrades=False):
    """An import counter's class in DEFECT_RULES; past those, `degradation` when it names what it degrades."""
    name = name.removeprefix("degraded-")
    for rx, cls in DEFECT_RULES:
        if rx.fullmatch(name):
            return cls
    return "degradation" if has_degrades else "ok"


def direction(name, old, new):
    """+1 when a counter's rise is an improvement, -1 when it is a regression, 0 when it says neither.

    A scorecard's `-tp` is a match, its `-fp` and `-fn` are misses; an import counter of any class in
    DEFECT_RULES but `ok` counts a defect, so more of it is worse. Any other counter only tallies.
    """
    if name.endswith("-tp"):
        return 1
    if name.endswith(("-fp", "-fn")):
        return -1
    return -1 if defect_class(name, bool((old and old[2]) or (new and new[2]))) != "ok" else 0


def marker(sign):
    return GOOD if sign > 0 else BAD if sign < 0 else ""


def fmt_coloured_delta(name, old, new):
    """The delta, led by ✅ or ❌ when the counter has a better direction and moved one way."""
    text = fmt_delta(old, new)
    # A counter that came or went moved from or to nothing.
    before, after = old or (0, 0, ()), new or (0, 0, ())
    moved = (after[0] - before[0]) + (after[1] - before[1])
    sign = direction(name, old, new) * ((moved > 0) - (moved < 0))
    return f"{marker(sign)} {text}".strip()


def ratio(num, den):
    return num / den if den else None


def fmt_pct(x):
    return "—" if x is None else f"{100 * x:.1f}%"


def fmt_ratio_move(old, new):
    """`old ±points ✅`: precision and recall are better higher; the old value alone when it held."""
    if old is None or new is None:
        return fmt_pct(old if new is None else new)
    d = 100 * (new - old)
    if abs(d) < 0.05:
        return fmt_pct(old)
    return f"{fmt_pct(old)} {d:+.1f} {marker(d)}"


def fmt_count(name, old, new):
    """A scorecard counter as `old ±delta ✅`, the old value alone when it held."""
    if old is None and new is None:
        return "—"
    if old is None:
        return f"new {new[0]}"
    if new is None:
        return f"{old[0]} removed"
    d = new[0] - old[0]
    if d == 0:
        return f"{old[0]}"
    return f"{old[0]} {d:+d} {marker(direction(name, old, new) * ((d > 0) - (d < 0)))}"


SCORE_KINDS = ("tp", "fp", "fn")


def render_scorecard(f):
    """A scorecard's moved counters: one row per attribute, its TP, FP and FN, precision and recall in columns;
    a counter that is no attribute's after the table, one per line."""
    pr = {attr: rest for attr, *rest in precision_recall(f.committed, f.shifted, f.rows)}
    lines = []
    if pr:
        lines += ["| Attribute | TP | FP | FN | Precision | Recall |", "|---|---:|---:|---:|---:|---:|"]
        for attr, (p0, p1, r0, r1) in pr.items():
            cells = [fmt_count(f"{attr}-{k}", f.committed.get(f"{attr}-{k}"), f.shifted.get(f"{attr}-{k}"))
                     for k in SCORE_KINDS]
            lines.append(f"| `{attr}` | {' | '.join(cells)} | {fmt_ratio_move(p0, p1)} | {fmt_ratio_move(r0, r1)} |")
    others = [(n, o, w) for n, o, w in f.rows if not n.endswith(tuple(f"-{k}" for k in SCORE_KINDS))]
    if others:
        lines += [""] if lines else []
        lines += [f"- `{n}`: {fmt_count(n, o, w)}" for n, o, w in others]
    return lines


def precision_recall(committed, shifted, rows):
    """Rows (attribute, P old, P new, R old, R new) for each scorecard attribute with a moved counter."""
    moved = sorted({name.rsplit("-", 1)[0] for name, _, _ in rows if name.endswith(("-tp", "-fp", "-fn"))})
    out = []
    for attr in moved:
        def get(side, kind):
            r = side.get(f"{attr}-{kind}")
            return r[0] if r else 0
        pr = []
        for side in (committed, shifted):
            tp, fp, fn = get(side, "tp"), get(side, "fp"), get(side, "fn")
            pr.append((ratio(tp, tp + fp), ratio(tp, tp + fn)))
        out.append((attr, pr[0][0], pr[1][0], pr[0][1], pr[1][1]))
    return out


def fmt_targets(old, new):
    was = set(old[2]) if old else set()
    now = set(new[2]) if new else set()
    moved = sorted([f"+{t}" for t in now - was] + [f"-{t}" for t in was - now])
    if not moved:
        return ""
    shown = ", ".join(f"`{t}`" for t in moved[:MAX_TARGETS])
    return shown + (f" … (+{len(moved) - MAX_TARGETS} more)" if len(moved) > MAX_TARGETS else "")


def moves(committed, shifted):
    """Rows (name, old, new) for every counter whose range differs, sorted by name."""
    rows = []
    for name in sorted(set(committed) | set(shifted)):
        old, new = committed.get(name), shifted.get(name)
        if old is None and new is not None and new[0] == new[1] == 0:
            continue  # a counter that appears at 0 everywhere has not moved anything
        # Only a range change is a move, as the drift check sees it; a changed target list alone is not.
        if old is None or new is None or old[:2] != new[:2]:
            rows.append((name, old, new))
    return rows


def load_lines(path):
    try:
        return split_lines(path.read_text())
    except OSError:
        return []


def split_lines(text):
    return [line for line in (text or "").splitlines() if line]


@dataclass
class Found:
    """A shifted baseline: its moved rows, both sides' counters, and where each file is."""
    kind: str
    label: str
    rows: list
    committed: dict
    shifted: dict
    path: Path  # the committed file, relative to the repository root
    source: Path  # the shifted file
    # For a scorecard: the instance lines only the shifted file has (added), the lines only the committed file
    # has (removed), and the paths of both files.
    added: tuple = ()
    removed: tuple = ()
    instances_path: Path = None
    instances_source: Path = None

    @property
    def moved(self):
        """Its moved counters and instances, one each."""
        return len(self.rows) + len(self.added) + len(self.removed)


def collect(root):
    """[Found] for every shifted baseline under root."""
    found = []
    stabs_dir = root / SHIFTED
    for f in sorted(stabs_dir.glob("*.json")) if stabs_dir.is_dir() else []:
        label = f.name.removesuffix("-baseline.json").removesuffix(".json")
        base = STABS_BASELINES / f.name
        committed, shifted = stabs_counters(load(root / base)), stabs_counters(load(f))
        found.append(Found("Import baseline", label, moves(committed, shifted), committed, shifted, base, f))
    score_dir = root / "ghicpp" / SHIFTED
    for f in sorted(score_dir.glob("scorecard-*.json")) if score_dir.is_dir() else []:
        case = f.name.removeprefix("scorecard-").removesuffix(".json")
        base = SCORECARD_BASELINES / f"{case}.json"
        committed, shifted = scorecard_counters(load(root / base)), scorecard_counters(load(f))
        base_instances = SCORECARD_BASELINES / f"{case}.instances.txt"
        shifted_instances = f.with_name(f"scorecard-{case}.instances.txt")
        was, now = load_lines(root / base_instances), load_lines(shifted_instances)
        added = tuple(sorted(set(now) - set(was))) if shifted_instances.is_file() else ()
        removed = tuple(sorted(set(was) - set(now))) if shifted_instances.is_file() else ()
        found.append(Found("Scorecard", case, moves(committed, shifted), committed, shifted, base, f,
                           added, removed, base_instances, shifted_instances))
    return found


def git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True).stdout


def show(root, ref, path):
    """The text of path at git revision ref, or None when it has no such file."""
    try:
        return git(root, "show", f"{ref}:{path.as_posix()}")
    except subprocess.CalledProcessError:
        return None


def read(path):
    try:
        return path.read_text()
    except OSError:
        return None


def collect_since(root, ref):
    """[Found] for every baseline that differs between git revision ref and the working tree.

    A baseline the working tree lacks compares with nothing, so all its counters read as removed; one
    that ref lacks reads as all new.
    """
    changed = git(root, "diff", "--name-only", "--no-renames", ref, "--",
                  STABS_BASELINES.as_posix(), SCORECARD_BASELINES.as_posix()).splitlines()
    stabs, cases = set(), set()
    for name in map(Path, changed):
        if name.parent == STABS_BASELINES and name.suffix == ".json":
            stabs.add(name)
        elif name.parent == SCORECARD_BASELINES:
            if name.name.endswith(".instances.txt"):
                cases.add(name.name.removesuffix(".instances.txt"))
            elif name.suffix == ".json":
                cases.add(name.stem)
    found = []
    for base in sorted(stabs):
        label = base.name.removesuffix("-baseline.json").removesuffix(".json")
        committed = stabs_counters(parse(show(root, ref, base)))
        shifted = stabs_counters(parse(read(root / base)))
        found.append(Found("Import baseline", label, moves(committed, shifted), committed, shifted, base, root / base))
    for case in sorted(cases):
        base = SCORECARD_BASELINES / f"{case}.json"
        committed = scorecard_counters(parse(show(root, ref, base)))
        shifted = scorecard_counters(parse(read(root / base)))
        base_instances = SCORECARD_BASELINES / f"{case}.instances.txt"
        was = split_lines(show(root, ref, base_instances))
        now = split_lines(read(root / base_instances))
        found.append(Found("Scorecard", case, moves(committed, shifted), committed, shifted, base, root / base,
                           tuple(sorted(set(now) - set(was))), tuple(sorted(set(was) - set(now))),
                           base_instances, root / base_instances))
    return found


def patch_text(root, found):
    """A unified diff, from each committed baseline to its shifted copy, that `git apply` takes."""
    out = []

    def diff(path, source):
        committed = root / path
        a = committed.read_text().splitlines(keepends=True) if committed.is_file() else []
        b = source.read_text().splitlines(keepends=True)
        old = f"a/{path.as_posix()}" if committed.is_file() else "/dev/null"
        for line in difflib.unified_diff(a, b, old, f"b/{path.as_posix()}"):
            # A last line with no newline needs git's marker, or the hunk after it is unreadable.
            out.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")

    for f in found:
        if not f.moved:
            continue
        if f.rows:
            diff(f.path, f.source)
        if f.added or f.removed:
            diff(f.instances_path, f.instances_source)
    return "".join(out)


def render(found, artifact=None, patch=None, since=None, max_instances=MAX_INSTANCES):
    """The Markdown summary; with since, of the shifts committed since that revision, which fail nothing."""
    lines = ["## Committed baseline shifts" if since else "## Baseline counters"]
    moved = [f for f in found if f.moved]
    if not moved:
        if since:
            lines += ["", f"No committed baseline counter moved since `{since}`."]
        else:
            lines += ["", "No baseline counter moved." if not found else
                      "Shifted baselines were written, but no counter differs from the committed ones."]
        return "\n".join(lines) + "\n"
    total = sum(len(f.rows) for f in moved)
    instances = sum(len(f.added) + len(f.removed) for f in moved)
    what = f"**{total}** counter{'s' if total != 1 else ''}"
    if instances:
        what += f" and **{instances}** scorecard instance{'s' if instances != 1 else ''}"
    where = f"**{len(moved)}** baseline{'s' if len(moved) != 1 else ''}"
    if since:
        lines += ["", f"{what} moved in {where} committed since `{since}`. "
                  "In an import table, Committed is the value there and New the one committed now."]
    else:
        lines += ["", f"{what} moved in {where}. The job fails on them once the rest of it has run."]
    if artifact:
        lines.append(f"The new baselines are in the `{artifact}` artifact.")
    if patch:
        lines.append(f"To commit them, download the `{patch}` artifact and run `git apply {PATCH_NAME}` "
                     "at the repository root.")
    lines.append(f"{GOOD} marks a move for the better, {BAD} one for the worse. A scorecard cell is the committed "
                 "value and its change, in points for a percentage.")
    for f in moved:
        any_targets = any(fmt_targets(o, n) for _, o, n in f.rows)
        pr = {attr: rest for attr, *rest in precision_recall(f.committed, f.shifted, f.rows)}
        lines += ["", f"### {f.kind}: `{f.label}`", ""]
        if not f.rows:
            lines += ["No counter moved.", "", *render_instances(f, max_instances, "in the PR's diff" if since else "in the patch")]
            continue
        if f.kind == "Scorecard":
            lines += render_scorecard(f)
            if f.added or f.removed:
                lines += ["", *render_instances(f, max_instances, "in the PR's diff" if since else "in the patch")]
            continue
        header = "| Counter | Committed | New | Δ |" + (" Precision | Recall |" if pr else "") \
            + (" What moved |" if any_targets else "")
        lines += [header, "|---|---:|---:|---:|" + ("---:|---:|" if pr else "") + ("---|" if any_targets else "")]
        shown = set()
        for name, old, new in f.rows:
            row = f"| `{name}` | {fmt_range(old)} | {fmt_range(new)} | {fmt_coloured_delta(name, old, new)} |"
            if pr:
                # An attribute's precision and recall go on the first of its rows only.
                attr = name.rsplit("-", 1)[0]
                if attr in pr and attr not in shown:
                    shown.add(attr)
                    p0, p1, r0, r1 = pr[attr]
                    row += f" {fmt_ratio_move(p0, p1)} | {fmt_ratio_move(r0, r1)} |"
                else:
                    row += " | |"
            lines.append(row + (f" {fmt_targets(old, new)} |" if any_targets else ""))
        if f.added or f.removed:
            lines += ["", *render_instances(f, max_instances, "in the PR's diff" if since else "in the patch")]
    return "\n".join(lines) + "\n"


def render_instances(f, max_instances=MAX_INSTANCES, rest="in the patch"):
    """A scorecard's instances that came (❌, a new miss) or went (✅, a miss fixed), folded."""
    moved = [(BAD, "+", line) for line in f.added] + [(GOOD, "−", line) for line in f.removed]
    # Sort by counter, then by instance, so that one counter's added and removed lines sit together.
    moved.sort(key=lambda m: (m[2].split(" ", 1)[0], m[2]))
    out = ["<details>", f"<summary>Instances: {len(f.added)} came, {len(f.removed)} went</summary>", ""]
    for mark, sign, line in moved[:max_instances]:
        counter, _, what = line.partition(" ")
        out.append(f"- {mark} {sign} `{counter}` {what}")
    if len(moved) > max_instances:
        out.append(f"- … (+{len(moved) - max_instances} more, {rest})")
    return out + ["", "</details>"]


def fit(render_with, limit, more):
    """render_with(max_instances), made to fit limit characters: fewer instances listed, then cut at a line.

    more is the note that replaces what a cut leaves out.
    """
    for max_instances in (MAX_INSTANCES, 20, 0):
        text = render_with(max_instances)
        if len(text) <= limit:
            return text
    note = f"\n\n_… cut to fit; {more}_\n"
    return text[:text.rfind("\n", 0, limit - len(note))] + note


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("root", nargs="?", default=".", type=Path)
    p.add_argument("--artifact", help="name of the uploaded shifted-baselines artifact, to point readers at")
    p.add_argument("--summary", type=Path, help="file to append the Markdown to, instead of stdout")
    p.add_argument("--output", type=Path, help="file to append `moved=<count>` to")
    p.add_argument("--patch", type=Path, metavar="DIR",
                   help=f"write {PATCH_NAME} there when a counter moved: the committed baselines' diff to the shifted ones")
    p.add_argument("--patch-artifact", help="name of the artifact the patch is uploaded as, to point readers at")
    p.add_argument("--since", metavar="REF",
                   help="compare the baselines committed at this git revision with the working tree's")
    p.add_argument("--comment", type=Path, metavar="FILE",
                   help="also write the Markdown there, cut to fit a GitHub comment, to post on a PR")
    p.add_argument("--comment-more", default="see the run summary for the whole list.",
                   help="what a cut comment points readers at for the rest")
    args = p.parse_args(argv)
    if args.since and (args.artifact or args.patch):
        p.error("--since takes neither --artifact nor --patch")
    found = collect_since(args.root, args.since) if args.since else collect(args.root)
    moved = sum(f.moved for f in found)
    if args.patch is not None and moved:
        args.patch.mkdir(parents=True, exist_ok=True)
        (args.patch / PATCH_NAME).write_text(patch_text(args.root, found))
    patch_artifact = args.patch_artifact if moved else None
    text = render(found, args.artifact, patch_artifact, args.since)
    if args.comment is not None:
        args.comment.write_text(fit(lambda n: render(found, args.artifact, patch_artifact, args.since, n),
                                    COMMENT_LIMIT, args.comment_more))
    if args.summary is None:
        sys.stdout.write(text)
    else:
        with args.summary.open("a") as out:
            out.write(text)
        # Committed shifts are the PR's intent, not drift to warn about.
        for f in found if not args.since else ():
            if f.moved:
                names = ", ".join(name for name, _, _ in f.rows[:8]) + (" …" if len(f.rows) > 8 else "")
                changed = f"{len(f.added) + len(f.removed)} instance(s) changed" if f.added or f.removed else ""
                what = "; ".join(x for x in (f"{len(f.rows)} counter(s) moved: {names}" if f.rows else "", changed) if x)
                print(f"::warning title={f.kind} moved: {f.label}::{what}")
    if args.output is not None:
        with args.output.open("a") as out:
            out.write(f"moved={moved}\n")


if __name__ == "__main__":
    main()
