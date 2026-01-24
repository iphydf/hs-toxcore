#!/usr/bin/env python3
"""Validate an architecture spec against source code and draw diagrams.

  architecture.py --manifest M --spec S --check   # fail on mismatch

  architecture.py --manifest M --spec S --write   # redraw diagrams

Diagrams sit next to the TOML spec. The manifest from tools/architecture.bzl
lists Haskell libraries and sources. Paths are relative to the current directory
(runfiles in tests or workspace root).
"""
import argparse
import html
import json
import math
import os
import re
import sys
import tomllib
from typing import Callable, NotRequired, TypedDict, cast

# With a monospace font for module names, we know how wide they are.
CHAR = 6.6
PILL_H = 20
PILL_GAP = 6
BOX_PAD = 12
BOX_GAP = 22
TIER_GAP = 64
LABEL_W = 170
AREA_W = 1180
# Minimum horizontal margin between a box and the band right edge.
INSET = 16
PANEL_W = 340
MIN_BOX = 200
# Number of distinct colours for noted modules in a library.
NOTE_COLOURS = 3
MARGIN = 28


class Library(TypedDict):
    srcs: list[str]


class Manifest(TypedDict):
    libraries: dict[str, Library]


class Tier(TypedDict):
    name: str
    kind: str  # wiring, layer or base
    note: str
    libraries: list[str]


class Outside(TypedDict):
    library: str
    note: str


class Role(TypedDict):
    role: str


class Note(TypedDict):
    note: str


class Step(TypedDict):
    at: str
    does: NotRequired[str]
    via: NotRequired[str]


class Flow(TypedDict):
    id: str
    name: str
    steps: list[Step]


class Spec(TypedDict):
    tier: list[Tier]
    outside: NotRequired[list[Outside]]
    library: dict[str, Role]
    module: NotRequired[dict[str, Note]]
    flow: NotRequired[list[Flow]]


# Library name to (class, methods) for each class the wiring implements.
Needs = dict[str, list[tuple[str, list[str]]]]
# A rectangle: x, y, width and height.
Rect = tuple[float, float, float, float]
Add = Callable[[str], None]


def read_code(path: str) -> str:
    """Return file source with literate prose lines blanked out."""
    text = open(path, encoding='utf-8').read()
    if not path.endswith('.lhs'):
        return text
    lines, code = [], False
    for line in text.split('\n'):
        marker = line.startswith(('\\begin{code}', '\\end{code}'))
        if marker:
            code = line.startswith('\\begin')
        lines.append(line if code and not marker else '')
    return '\n'.join(lines)


def module_name(src: str) -> str:
    """A.B.C from src/A/B/C.hs: the first directory is a source root."""
    return src.split('/', 1)[1].rsplit('.', 1)[0].replace('/', '.')


class Code:
    def __init__(self, manifest: Manifest, package: str) -> None:
        self.libraries: dict[str, list[str]] = {}  # Library name to its modules.
        self.module_lib: dict[str, str] = {}
        self.path: dict[str, str] = {}
        self.text: dict[str, str] = {}
        for lib, info in sorted(manifest['libraries'].items()):
            mods = []
            for src in info['srcs']:
                mod = module_name(src)
                path = os.path.join(package, src)
                mods.append(mod)
                self.module_lib[mod] = lib
                self.path[mod] = path
                self.text[mod] = read_code(path)
            self.libraries[lib] = sorted(mods)
        self.imports = {
            mod: sorted(set(re.findall(r'^import\s+(?:qualified\s+)?([\w.]+)', text, re.M)))
            for mod, text in self.text.items()
        }

    def doc(self, mod: str) -> str:
        """Get the first sentence of a module description. Empty if there is none.

        Literate modules describe themselves in the first paragraph of prose.
        Other modules use the comment just above the module line.
        """
        text = open(self.path[mod], encoding='utf-8').read()
        if self.path[mod].endswith('.lhs'):
            # End paragraphs at headings, code blocks and LaTeX environments.
            prose = re.sub(r'\\begin\{(\w+)\}.*?\\end\{\1\}', '\n\n', text, flags=re.S)
            prose = re.sub(r'^\\(?:chapter|section|subsection|subsubsection|paragraph|label|input)\b.*$', '\n',
                           prose, flags=re.M)
            prose = next((p for p in re.split(r'\n\s*\n', prose) if p.strip()), '')
            prose = re.sub(r'\\href\{[^}]*\}\{([^}]*)\}', r'\1', prose)
            prose = re.sub(r'\\\w+\{([^}]*)\}', r'\1', prose)
            prose = re.sub(r"\\verb(.)(.*?)\1", r'\2', prose).replace('\\_', '_')
        else:
            m = re.search(r'^-- \|(.*\n(?:--.*\n)*)module\b', text, re.M)
            prose = re.sub(r'\n--', ' ', m.group(1)) if m else ''
        prose = ' '.join(prose.split())
        sentence = re.match(r'.+?[.!?](?=\s|$)', prose)
        return sentence.group(0) if sentence else prose

    def tooltip(self, mod: str) -> str:
        """Get the module name and description, or just the name if there is no description."""
        doc = self.doc(mod)
        return f'{mod}: {doc}' if doc else mod

    def definition(self, mod: str, name: str) -> str | None:
        """Return definition lines for a symbol (None if missing)."""
        lines = self.text[mod].split('\n')
        start = re.compile(r'^(\s*)' + re.escape(name) + r"(?![\w'])(?!\s*::)")
        # A top-level definition, or else a method in an instance: other lines
        # starting with the name are calls.
        def enclosing(i: int) -> str:
            return next((lines[j] for j in range(i - 1, -1, -1) if lines[j] and not lines[j][0].isspace()), '')
        found = [i for i, line in enumerate(lines) if start.match(line)]
        top = [i for i in found if not lines[i][0].isspace()]
        methods = [i for i in found if lines[i][0].isspace() and enclosing(i).startswith('instance')]
        for i in top or methods:
            line = lines[i]
            indent = len(line) - len(line.lstrip())
            body = [line]
            for later in lines[i + 1:]:
                if later.strip() and len(later) - len(later.lstrip()) <= indent \
                        and not later.lstrip().startswith((name + ' ', name + '\n')) \
                        and not later.strip().startswith(('|', ')', ']', '}', ',', 'where', '--')):
                    break
                body.append(later)
            return '\n'.join(body)
        return None

    def wiring_needs(self, wiring_libs: set[str]) -> Needs:
        """For each library, (class, methods) of the classes that the wiring
        implements, without the get/put pairs that only reach the state."""
        instances: set[str] = set()
        for mod, lib in self.module_lib.items():
            if lib in wiring_libs:
                instances.update(re.findall(r'^instance\s+(?:.*=>\s*)?(?:[\w]+\.)*([A-Z]\w*)\s', self.text[mod], re.M))
        needs: Needs = {}
        for mod, lib in sorted(self.module_lib.items()):
            if lib in wiring_libs:
                continue
            for name, methods in classes(self.text[mod]):
                if name not in instances:
                    continue
                kept = [m for m in methods
                        if not (re.match(r'(get|put)[A-Z]', m) and
                                ('put' + m[3:] if m.startswith('get') else 'get' + m[3:]) in methods)]
                if kept:
                    needs.setdefault(lib, []).append((name, kept))
        return needs


def classes(text: str) -> list[tuple[str, list[str]]]:
    """(class name, method names) of each class declared in the code."""
    lines = text.split('\n')
    found = []
    i = 0
    while i < len(lines):
        if not re.match(r'^class\b', lines[i]):
            i += 1
            continue
        header = lines[i]
        while not re.search(r'\bwhere\s*$', header) and i + 1 < len(lines) and lines[i + 1].startswith(' '):
            i += 1
            header += ' ' + lines[i].strip()
        m = re.search(r'(\w+)\s+\w+\s+where\s*$', header)
        methods = []
        i += 1
        while i < len(lines) and (not lines[i].strip() or lines[i].startswith(' ')):
            mm = re.match(r'^\s+([a-z]\w*)\s*::', lines[i])
            if mm:
                methods.append(mm.group(1))
            i += 1
        if m:
            found.append((m.group(1), methods))
    return found


def check(spec: Spec, code: Code) -> list[str]:
    problems: list[str] = []
    tiers = spec['tier']
    outside = {o['library'] for o in spec.get('outside', [])}
    tier_of: dict[str, int] = {}
    position: dict[str, int] = {}
    for t, tier in enumerate(tiers):
        for p, lib in enumerate(tier['libraries']):
            if lib in tier_of or lib in outside:
                problems.append(f'{lib} is placed twice')
            tier_of[lib] = t
            position[lib] = p
    for lib in sorted(set(tier_of) | outside):
        if lib not in code.libraries:
            problems.append(f'{lib} is in the spec but not a library in Bazel')
    for lib in sorted(code.libraries):
        if lib not in tier_of and lib not in outside:
            problems.append(f'{lib} is a library in Bazel but in no tier')
        role = spec['library'].get(lib)
        if lib in tier_of and (role is None or not role.get('role')):
            problems.append(f'{lib} has no role')

    kinds = [tier['kind'] for tier in tiers]
    for mod, lib in sorted(code.module_lib.items()):
        if lib not in tier_of:
            continue
        for imp in code.imports[mod]:
            there = code.module_lib.get(imp)
            if there is None or there == lib or there in outside:
                continue
            a, b = tier_of[lib], tier_of.get(there)
            if b is None:
                continue
            if a == b:
                fine = kinds[a] != 'layer' and position[there] > position[lib]
            elif kinds[a] == 'layer':
                fine = b == a + 1 or kinds[b] == 'base'
            else:
                fine = b > a
            if not fine:
                problems.append(f'{mod} ({lib}, {tiers[a]["name"]}) imports {imp} '
                             f'({there}, {tiers[b]["name"]}): a layer imports only from the tier '
                             'just below its own, and from the base')

    noted: dict[str, int] = {}
    for mod, info in spec.get('module', {}).items():
        if mod not in code.module_lib:
            problems.append(f'the noted module {mod} doesn\'t exist')
            continue
        if not info['note'].startswith(mod.split('.')[-1] + ' '):
            problems.append(f'the note on {mod} must start with "{mod.split(".")[-1]}"')
        noted[code.module_lib[mod]] = noted.get(code.module_lib[mod], 0) + 1
    for lib, count in sorted(noted.items()):
        if count > NOTE_COLOURS:
            problems.append(f'{lib} has {count} notes, but only {NOTE_COLOURS} colours for them')

    ids = [flow.get('id', '') for flow in spec.get('flow', [])]
    for i in ids:
        if not re.fullmatch(r'[a-z]+(-[a-z]+)*', i) or ids.count(i) > 1:
            problems.append(f'flow id "{i}" must be lowercase words joined by hyphens, and unique')
    for flow in spec.get('flow', []):
        previous = None
        for n, step in enumerate(flow['steps'], 1):
            where = f'flow "{flow["name"]}" step {n}'
            mod, _, fn = step['at'].rpartition('.')
            if mod not in code.module_lib:
                problems.append(f'{where}: no module {mod}')
                previous = None
                continue
            if code.definition(mod, fn) is None:
                problems.append(f'{where}: {mod} doesn\'t define {fn}')
                previous = None
                continue
            caller = step.get('via', previous)
            if caller:
                cmod, _, cfn = caller.rpartition('.')
                body = code.definition(cmod, cfn) if cmod in code.module_lib else None
                if body is None:
                    problems.append(f'{where}: no {caller} to call it')
                elif not re.search(r"(?<![\w'])(?:[A-Z]\w*\.)*" + re.escape(fn) + r"(?![\w'])", body):
                    problems.append(f'{where}: {caller} doesn\'t call {fn}')
            previous = step['at']
    return problems


# Drawing.

# Light grey on dark grey, with amber.
STYLE = """
.paper { fill: #414141; }
.band { fill: #4a4a4a; }
.band.base { fill: #3a3a3a; }
.tier-name { font: 400 17px "Fira Sans", "Helvetica Neue", Helvetica, Arial, sans-serif; fill: #f5ad1a; }
.tier-note { font: 400 11.5px "Fira Sans", "Helvetica Neue", Helvetica, Arial, sans-serif; fill: #b9bdbf; }
.box { fill: #525252; stroke: #606060; stroke-width: 1; }
.base .box { fill: #464646; stroke: #575757; }
.lib { font: 500 13px "Fira Sans", "Helvetica Neue", Helvetica, Arial, sans-serif; fill: #ecf0f1; }
.role { font: 400 11px "Fira Sans", "Helvetica Neue", Helvetica, Arial, sans-serif; fill: #c4c8ca; }
.needs { font: 10.5px "DejaVu Sans Mono", Menlo, Consolas, monospace; fill: #69d1b2; }
.needs-class { fill: #ecf0f1; }
.needs-label { font: 500 9.5px "Fira Sans", "Helvetica Neue", Helvetica, Arial, sans-serif; fill: #5dba9e; letter-spacing: .06em; }
.pill { fill: #5f5f5f; stroke: none; }
.pill.marked-0 { fill: #5ec8f2; }
.pill.marked-1 { fill: #b5a1e6; }
.pill.marked-2 { fill: #f29bbf; }
.note-name-0 { fill: #5ec8f2; font-weight: 500; }
.note-name-1 { fill: #b5a1e6; font-weight: 500; }
.note-name-2 { fill: #f29bbf; font-weight: 500; }
.mod { font: 11px "DejaVu Sans Mono", Menlo, Consolas, monospace; fill: #ecf0f1; }
.mod.marked { fill: #414141; }
.note { font: 400 11px "Fira Sans", "Helvetica Neue", Helvetica, Arial, sans-serif; fill: #dcdcdc; }
.edge { fill: none; stroke: #a3a8ab; stroke-width: 1.2; }
.head { fill: #a3a8ab; }
.panel-title { font: 400 17px "Fira Sans", "Helvetica Neue", Helvetica, Arial, sans-serif; fill: #f5ad1a; }
.panel { font: 400 12px "Fira Sans", "Helvetica Neue", Helvetica, Arial, sans-serif; fill: #dcdcdc; }
.panel-mono { font: 11px "DejaVu Sans Mono", Menlo, Consolas, monospace; fill: #ecf0f1; }
.dim { opacity: .3; }
.flow { fill: none; stroke: #ffc44c; stroke-width: 2.8; }
.flow-head { fill: #ffc44c; }
.step { fill: #f5ad1a; }
.step-n { font: 700 10.5px "Fira Sans", "Helvetica Neue", Helvetica, Arial, sans-serif; fill: #414141; }
.pill.on { fill: #6e5a2c; stroke: #ffc44c; stroke-width: 1.6; }
"""


def esc(text: str) -> str:
    return html.escape(text, quote=True)


def listing(name: str, items: list[str], width: float) -> list[tuple[str | None, str]]:
    """`name: a, b, c` in lines of at most `width` pixels, as (name or None,
    rest of the line) pairs: lines after the first are indented."""
    per_line = max(10, int(width / 6.4))
    lines: list[list[str]] = []
    line: list[str] = []
    used = len(name) + 2
    for i, item in enumerate(items):
        text = item + (',' if i + 1 < len(items) else '')
        if line and used + 1 + len(text) > per_line:
            lines.append(line)
            line, used = [], 2
        line.append(text)
        used += 1 + len(text)
    lines.append(line)
    return [(name if i == 0 else None, ' '.join(words)) for i, words in enumerate(lines)]


def wrap(text: str, width: float) -> list[str]:
    """Wrap role text into lines fitting within `width` pixels."""
    per_line = max(10, int(width / 5.9))
    lines: list[str] = []
    line = ''
    for word in text.split():
        if line and len(line) + 1 + len(word) > per_line:
            lines.append(line)
            line = word
        else:
            line = (line + ' ' + word).strip()
    if line:
        lines.append(line)
    return lines


def short_names(mods: list[str]) -> dict[str, str]:
    """Strip the common prefix from module names. Retain the final segment if a
    module matches the full prefix.
    """
    parts = [m.split('.') for m in mods]
    common = 0
    while all(len(p) > common for p in parts) and len({p[common] for p in parts}) == 1:
        common += 1
    return {m: '.'.join(m.split('.')[common:]) or m.split('.')[-1] for m in mods}


class Box:
    def __init__(self, lib: str, mods: list[str], short: dict[str, str], role: str,
                 needs: list[tuple[str, list[str]]], notes: list[tuple[str, str]], base: bool) -> None:
        self.lib, self.mods, self.short = lib, mods, short
        self.role, self.needs, self.notes, self.base = role, needs, notes, base
        self.pill_w = max(len(short[m]) for m in mods) * CHAR + 16
        self.cols = 1
        # The fewest columns: enough for the modules the tier above imports.
        self.min_cols = 1
        self.x = self.y = 0.0
        # Bottom edge of the lowest tier box where arrows bend.
        self.floor = 0.0

    @property
    def rows(self) -> int:
        return math.ceil(len(self.mods) / self.cols)

    @property
    def width(self) -> float:
        if self.base:
            return AREA_W - INSET
        inner = self.cols * self.pill_w + (self.cols - 1) * PILL_GAP
        return max(inner, len(self.lib) * 7.6, MIN_BOX - 2 * BOX_PAD) + 2 * BOX_PAD

    def grid_top(self) -> float:
        """The offset of the first row of modules from the top of the box."""
        return BOX_PAD + 16 + 14 * len(self.text_lines()[0]) + 8

    def text_lines(self) -> tuple[list[str], list[tuple[str | None, str]], list[list[str]]]:
        inner = self.width - 2 * BOX_PAD
        role = wrap(self.role, inner)
        needs = [line for name, methods in self.needs for line in listing(name, methods, inner)]
        notes = []
        for mod, note in self.notes:
            notes.append(wrap(note, inner))
        return role, needs, notes

    @property
    def height(self) -> float:
        _, needs, notes = self.text_lines()
        h = self.grid_top() + self.rows * PILL_H + (self.rows - 1) * PILL_GAP
        if needs:
            h += 12 + 13 + 13 * len(needs)
        for lines in notes:
            h += 6 + 14 * len(lines)
        return h + BOX_PAD

    def pill(self, mod: str) -> Rect:
        """The pill's x, y, width and height."""
        top = self.y + self.grid_top()
        r, c = divmod(self.mods.index(mod), self.cols)
        return (self.x + BOX_PAD + c * (self.pill_w + PILL_GAP), top + r * (PILL_H + PILL_GAP),
                self.pill_w, PILL_H)


def lay_out(spec: Spec, code: Code, needs: Needs,
            links: list[tuple[str, str]]) -> tuple[dict[str, Box], list[tuple[Tier, float, float]], float]:
    """Place boxes into tiers and compute tier bounds."""
    notes = spec.get('module', {})
    # Put imported modules on the top row, which the arrows point at.
    entries = {mod for _, mod in links}
    boxes: dict[str, Box] = {}
    bands: list[tuple[Tier, float, float]] = []
    y: float = MARGIN
    for tier in spec['tier']:
        base = tier['kind'] == 'base'
        row = []
        for lib in tier['libraries']:
            short = short_names(code.libraries[lib])
            mods = sorted(code.libraries[lib], key=lambda m: (m not in entries, short[m]))
            box = Box(lib, mods, short, spec['library'][lib]['role'], needs.get(lib, []),
                      [(m, note['note']) for m, note in notes.items() if m in mods], base)
            box.min_cols = box.cols = max(1, sum(m in entries for m in mods))
            boxes[lib] = box
            row.append(box)
        if base:
            for box in row:
                box.cols = max(1, int((AREA_W - INSET - 2 * BOX_PAD + PILL_GAP) // (box.pill_w + PILL_GAP)))
        else:
            # Balance the heights of the boxes in a tier.
            while True:
                tallest = max(row, key=lambda b: (b.rows, -b.cols))
                if tallest.rows == 1:
                    break
                tallest.cols += 1
                if sum(b.width for b in row) + BOX_GAP * (len(row) - 1) > AREA_W - INSET:
                    tallest.cols -= 1
                    break
        for box in row:
            inner = box.width - 2 * BOX_PAD
            while box.cols < len(box.mods) and (box.cols + 1) * box.pill_w + box.cols * PILL_GAP <= inner \
                    and math.ceil(len(box.mods) / (box.cols + 1)) < box.rows:
                box.cols += 1
            # Choose the minimum column count that preserves the row count.
            box.cols = max(math.ceil(len(box.mods) / box.rows), box.min_cols)
            if base:
                box.pill_w = (inner - (box.cols - 1) * PILL_GAP) / box.cols
        top = y
        if base:
            for box in row:
                box.x = MARGIN + LABEL_W
                box.y = y + 14
                y += box.height + 12
            y += 16
        else:
            total = sum(b.width for b in row) + BOX_GAP * (len(row) - 1)
            x = MARGIN + LABEL_W + (AREA_W - INSET - total) / 2
            height = max(b.height for b in row)
            for box in row:
                box.x, box.y = x, y + 14
                box.floor = y + 14 + height
                x += box.width + BOX_GAP
            y += height + 28
        bands.append((tier, top, y))
        y += TIER_GAP if not base else 0
    return boxes, bands, y + MARGIN


def edges(spec: Spec, code: Code) -> list[tuple[str, str]]:
    """(from library, to module) for each import between drawn layers."""
    kinds = {lib: tier['kind'] for tier in spec['tier'] for lib in tier['libraries']}
    found = set()
    for mod, lib in code.module_lib.items():
        if kinds.get(lib) != 'layer':
            continue
        for imp in code.imports[mod]:
            there = code.module_lib.get(imp)
            if there and there != lib and kinds.get(there) == 'layer':
                found.add((lib, imp))
    return sorted(found)


def curve(x1: float, y0: float, y1: float, x2: float, y2: float) -> str:
    """Route straight down from y0 to y1 below tier boxes before curving."""
    dy = max(30, (y2 - y1) * 0.5)
    return (f'M{x1:.1f},{y0:.1f} L{x1:.1f},{y1:.1f} '
            f'C{x1:.1f},{y1 + dy:.1f} {x2:.1f},{y2 - dy:.1f} {x2:.1f},{y2:.1f}')


def draw(spec: Spec, code: Code, needs: Needs, title: str, flow: Flow | None = None) -> str:
    links = edges(spec, code)
    boxes, bands, height = lay_out(spec, code, needs, links)
    width = MARGIN + LABEL_W + AREA_W + MARGIN + (36 + PANEL_W if flow else 0)
    out: list[str] = []
    add = out.append
    title = flow['name'] if flow else title
    add(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width:.0f} {height:.0f}" '
        f'width="{width:.0f}" height="{height:.0f}" role="img" aria-label="{esc(title)}">')
    add(f'<title>{esc(title)}</title>')
    add(f'<style>{STYLE}</style>')
    add('<defs><marker id="head" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" '
        'orient="auto-start-reverse"><path d="M0,0 L8,4 L0,8 z" class="head"/></marker>'
        '<marker id="flow-head" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" '
        'orient="auto-start-reverse"><path d="M0,0 L8,4 L0,8 z" class="flow-head"/></marker></defs>')
    add(f'<rect class="paper" x="0" y="0" width="{width:.0f}" height="{height:.0f}"/>')

    for tier, top, bottom in bands:
        base = ' base' if tier['kind'] == 'base' else ''
        add(f'<rect class="band{base}" x="{MARGIN}" y="{top:.1f}" width="{LABEL_W + AREA_W:.0f}" '
            f'height="{bottom - top:.1f}" rx="10"/>')
        add(f'<text class="tier-name" x="{MARGIN + 16}" y="{top + 30:.1f}">{esc(tier["name"])}</text>')
        for i, line in enumerate(wrap(tier['note'], LABEL_W - 30)):
            add(f'<text class="tier-note" x="{MARGIN + 16}" y="{top + 50 + 15 * i:.1f}">{esc(line)}</text>')

    dim = ' class="dim"' if flow else ''
    add(f'<g{dim}>')
    # Exit arrows from the library bottom edge ordered by target.
    by_source: dict[str, list[str]] = {}
    by_target: dict[str, list[str]] = {}
    for lib, mod in links:
        by_source.setdefault(lib, []).append(mod)
        by_target.setdefault(mod, []).append(lib)
    for lib, mods in sorted(by_source.items()):
        src = boxes[lib]
        targets = sorted(mods, key=lambda m: boxes[code.module_lib[m]].pill(m)[0])
        for k, mod in enumerate(targets):
            sx = src.x + src.width * (k + 1) / (len(targets) + 1)
            px, py, pw, _ = boxes[code.module_lib[mod]].pill(mod)
            sources = sorted(by_target[mod], key=lambda l: boxes[l].x)
            tx = px + pw * (sources.index(lib) + 1) / (len(sources) + 1)
            top = boxes[code.module_lib[mod]].y
            add(f'<path class="edge" d="{curve(sx, src.y + src.height, src.floor + 6, tx, top - 1)}" '
                'marker-end="url(#head)"/>')

    for box in boxes.values():
        draw_box(add, box, code)
    add('</g>')

    if flow:
        draw_flow(add, flow, code, boxes, MARGIN + LABEL_W + AREA_W + 36)
    add('</svg>')
    return '\n'.join(out) + '\n'


def draw_box(add: Add, box: Box, code: Code) -> None:
    """Render a library box and all contained modules."""
    add(f'<g class="{"base" if box.base else "layer"}">')
    add(f'<rect class="box" x="{box.x:.1f}" y="{box.y:.1f}" width="{box.width:.1f}" '
        f'height="{box.height:.1f}" rx="8"/>')
    add(f'<text class="lib" x="{box.x + BOX_PAD:.1f}" y="{box.y + BOX_PAD + 11:.1f}">{esc(box.lib)}</text>')
    role, needs_lines, notes = box.text_lines()
    for i, line in enumerate(role):
        add(f'<text class="role" x="{box.x + BOX_PAD:.1f}" y="{box.y + BOX_PAD + 29 + 14 * i:.1f}">'
            f'{esc(line)}</text>')
    marked = {m: k for k, (m, _) in enumerate(box.notes)}
    for mod in box.mods:
        px, py, pw, ph = box.pill(mod)
        cls = 'pill' + (f' marked-{marked[mod]}' if mod in marked else '')
        add(f'<g><title>{esc(code.tooltip(mod))}</title>'
            f'<rect class="{cls}" x="{px:.1f}" y="{py:.1f}" width="{pw:.1f}" height="{ph}" rx="5"/>'
            f'<text class="mod{" marked" if mod in marked else ""}" '
            f'x="{px + 8:.1f}" y="{py + 14:.1f}">{esc(box.short[mod])}</text></g>')
    y = box.pill(box.mods[-1])[1] + PILL_H
    if needs_lines:
        y += 12
        add(f'<text class="needs-label" x="{box.x + BOX_PAD:.1f}" y="{y + 9:.1f}">NEEDS FROM THE WIRING</text>')
        y += 13
        for name, line in needs_lines:
            head = f'<tspan class="needs-class">{esc(name)}:</tspan> ' if name else '  '
            add(f'<text class="needs" x="{box.x + BOX_PAD:.1f}" y="{y + 10:.1f}" xml:space="preserve">'
                f'{head}{esc(line)}</text>')
            y += 13
    # Highlight noted module names inside note text.
    names = {mod.split('.')[-1]: k for mod, k in marked.items()}
    pattern = re.compile(r'\b(' + '|'.join(map(re.escape, names)) + r')\b')
    for lines in notes:
        y += 6
        for line in lines:
            parts = pattern.split(line)
            text = ''.join(f'<tspan class="note-name-{names[part]}">{esc(part)}</tspan>' if i % 2 else esc(part)
                           for i, part in enumerate(parts))
            add(f'<text class="note" x="{box.x + BOX_PAD:.1f}" y="{y + 11:.1f}">{text}</text>')
            y += 14
    add('</g>')


def ranges(numbers: list[int]) -> str:
    """2-5 · 8 · 10 for [2, 3, 4, 5, 8, 10]."""
    out, start = [], None
    for i, n in enumerate(numbers):
        if start is None:
            start = n
        if i + 1 == len(numbers) or numbers[i + 1] != n + 1:
            out.append(str(start) if start == n else f'{start}–{n}')
            start = None
    return ' · '.join(out)


def draw_flow(add: Add, flow: Flow, code: Code, boxes: dict[str, Box], px: float) -> None:
    mods = [step['at'].rpartition('.')[0] for step in flow['steps']]
    for mod in dict.fromkeys(mods):
        box = boxes[code.module_lib[mod]]
        x, y, w, h = box.pill(mod)
        add(f'<g><title>{esc(code.tooltip(mod))}</title>'
            f'<rect class="pill on" x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h}" rx="5"/>'
            f'<text class="mod" x="{x + 8:.1f}" y="{y + 14:.1f}">{esc(box.short[mod])}</text></g>')
    points: list[Rect] = []
    for step in flow['steps']:
        mod = step['at'].rpartition('.')[0]
        x, y, w, h = boxes[code.module_lib[mod]].pill(mod)
        points.append((x, y, w, h))
    # Steps in the same module stay in place; moves between modules are drawn.
    for (x1, y1, w1, h1), (x2, y2, w2, h2) in zip(points, points[1:]):
        if (x1, y1) == (x2, y2):
            continue
        a = (x1 + w1 / 2, y1 + h1 / 2)
        b = (x2 + w2 / 2, y2 + h2 / 2)
        mx, my = (a[0] + b[0]) / 2, (a[1] + b[1]) / 2
        bend = 0.18 * (b[1] - a[1]) if abs(b[1] - a[1]) > 1 else 40
        add(f'<path class="flow" d="M{a[0]:.1f},{a[1]:.1f} Q{mx + bend:.1f},{my - bend * 0.3:.1f} '
            f'{b[0]:.1f},{b[1]:.1f}" marker-end="url(#flow-head)"/>')
    steps: dict[Rect, list[int]] = {}
    for n, point in enumerate(points, 1):
        steps.setdefault(point, []).append(n)
    for (x, y, w, h), numbers in steps.items():
        label = ranges(numbers)
        bw = max(17, len(label) * 6.2 + 10)
        bx, by = x + w - bw + 6, y - 13
        add(f'<rect class="step" x="{bx:.1f}" y="{by:.1f}" width="{bw:.1f}" height="17" rx="8.5"/>'
            f'<text class="step-n" x="{bx + bw / 2:.1f}" y="{by + 12.3:.1f}" text-anchor="middle">{label}</text>')
    y = MARGIN + 30
    add(f'<text class="panel-title" x="{px}" y="{y}">{esc(flow["name"])}</text>')
    y += 30
    for n, step in enumerate(flow['steps'], 1):
        mod, _, fn = step['at'].rpartition('.')
        add(f'<circle class="step" cx="{px + 9}" cy="{y - 4}" r="8.5"/>'
            f'<text class="step-n" x="{px + 9}" y="{y - 0.2:.1f}" text-anchor="middle">{n}</text>')
        add(f'<text class="panel-mono" x="{px + 26}" y="{y}">{esc(mod.rsplit(".", 1)[-1])}.{esc(fn)}</text>')
        y += 16
        for line in wrap(step.get('does', ''), PANEL_W - 30):
            add(f'<text class="panel" x="{px + 26}" y="{y}">{esc(line)}</text>')
            y += 15
        y += 12


def drawings(spec: Spec, code: Code, title: str) -> dict[str, str]:
    wiring = {lib for tier in spec['tier'] if tier['kind'] == 'wiring' for lib in tier['libraries']}
    needs = code.wiring_needs(wiring)
    out = {'architecture.svg': draw(spec, code, needs, title)}
    for flow in spec.get('flow', []):
        out[f'architecture-{flow["id"]}.svg'] = draw(spec, code, needs, title, flow)
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument('--manifest', required=True)
    parser.add_argument('--spec', required=True)
    parser.add_argument('--package', required=True)
    parser.add_argument('--update', required=True, help='the target that redraws the diagrams')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check', action='store_true')
    mode.add_argument('--write', action='store_true')
    args = parser.parse_args()

    manifest = cast(Manifest, json.load(open(args.manifest)))
    if args.write and 'BUILD_WORKSPACE_DIRECTORY' in os.environ:
        os.chdir(os.environ['BUILD_WORKSPACE_DIRECTORY'])
    spec = cast(Spec, tomllib.load(open(args.spec, 'rb')))
    code = Code(manifest, args.package)
    problems = check(spec, code)
    if problems:
        print(f'{args.spec} disagrees with the code:', file=sys.stderr)
        for p in problems:
            print('  ' + p, file=sys.stderr)
        sys.exit(1)

    doc = os.path.dirname(args.spec)
    outputs = drawings(spec, code, os.path.basename(args.package) + ' architecture')
    if args.write:
        for name in sorted(os.listdir(doc)):
            if name.startswith('architecture') and name.endswith('.svg') and name not in outputs:
                os.remove(os.path.join(doc, name))
        for name, svg in outputs.items():
            open(os.path.join(doc, name), 'w').write(svg)
        print(f'Wrote {len(outputs)} diagrams to {doc}')
        return
    stale = [name for name, svg in outputs.items()
             if not os.path.exists(os.path.join(doc, name)) or open(os.path.join(doc, name)).read() != svg]
    if stale:
        print(f'These diagrams are out of date: run bazel run {args.update}', file=sys.stderr)
        for name in stale:
            print('  ' + os.path.join(doc, name), file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
