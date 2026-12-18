#!/usr/bin/env python3
"""Wyciąga polskie teksty interfejsu z acs_panel.py (HTML, JS strony, komunikaty serwera)
i porównuje je z translations.json.

    python3 tools/i18n_extract.py            # podsumowanie: ile tekstów, ilu tłumaczeń brakuje
    python3 tools/i18n_extract.py --missing  # JSON z brakującymi tekstami (per język)
    python3 tools/i18n_extract.py --all      # JSON z wszystkimi tekstami źródłowymi

Tłumaczenia są kluczowane polskim tekstem (bez zbędnych spacji). Fragment zmienny (wstawka `${...}`
w JS, sklejenie `'a '+x+' b'`, pole f-stringa w Pythonie) zapisujemy jako {0}, {1}… - interfejs
dopasowuje taki klucz jako wzorzec. Tekst przełożony na język docelowy musi mieć te same {n}.
"""
import ast
import html.parser
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "acs_panel.py")
TRANS = os.path.join(ROOT, "translations.json")
LANGS = ("en", "ro", "bg", "hu")

PL_CHARS = set("ąćęłńóśźżĄĆĘŁŃÓŚŹŻ")
PL_END = re.compile(r"(ość|anie|enie|nia|cia|ia|ie|ej|aj|owy|owa|owe|ego|ych|ymi|ami|ów|ać|ić|yć|uj|cyfr[ay]?|ny|na|ni|ki|ka|ko)$")
PL_WORDS = re.compile(r"\b(nr|zapisane|wchodzi|sprzed|online|offline|otwarto|pusty|aktywne|nigdy|wygasa|trwa|np|os|szt|bez|po|za|pod|nad|przed|jak|gdy|już|też|albo|tylko|tak|nic|jeszcze|same|min|szybko|nie|jest|się|brak|lub|oraz|dla|przy|przez|kart[aąęy]?|drzwi|kontroler\w*|zapisz\w*|"
                      r"usuń|dodaj\w*|zmie[nń]\w*|wybierz|godzin\w*|dni|dział\w*|osob\w*|konto|konta|hasło|"
                      r"użytkownik\w*|panel\w*|połącz\w*|błąd|wejści\w*|wyjści\w*|data|czas|od|do|na|w|z|i|a)\b", re.I)
PY_INTERNAL = re.compile(r"(WATCH|CONNECT|UDP|ONLINE|OFFLINE|NOTIFY|MAINT|AUDIT|AUTOCONNECT|PIN synchronizacja|EXISTS|CASE|WHEN|ELSE|AND|OR)\b|[A-Z][a-z]+(-[A-Z][a-z]+)+$|~/")
# angielskie etykiety strony WWW kontrolera (panel po nich czyta stronę), nazwy własne, nazwy języków
PY_SKIP = {"Remote Open", "Denied", "Allowed", "Door", "Disabled", "Enabled", "Chinese", "Open", "Closed", "Device NO",
           "Driver Version", "Users Total", "Door Status", "Subnet mask", "Gateway", "First", "Prev", "Next", "Last",
           "Refresh", "via", "Subject", "From", "To", "Configure", "Users", "Auto Add by Swiping", "Exit", "Auto add",
           "Confirm Auto AddCard By Swiping", "Edit", "Reboot", "Adjust Time", "Save", "Search", "Swipe", "Success",
           "Delete", "Add", "ACBPanel", "Web Controller", "Polski", "English", "Română", "Magyar", "Български",
           "Telegram", "Super Card", "DENY", "Origin", "Cookie", "Host", "Operator", "Administrator"}
PY_TECH = re.compile(r"%[YmdHMS]|\\|\(\?|Path=/|^[A-Z][\w]*(-[A-Z][\w]*)+$|^/|^name=|^\{0\}=|\bERR\b|\bIN \(|^; Secure$")
# wyłapane przez heurystykę, a niewidoczne dla użytkownika (nagłówki HTTP, klasa CSS, końcówki id, wpis dziennika)
IGNORE = {"Polski", "Content-Type", "('in', 'out', 'toggle')", "Content-Disposition", "Card", "From", "To", "Enter", "deny", "os.{0}{1}", "{0} {1} {2}B {3}s",
          "status LIKE 'Super Password%'",
          # import z pliku: synonimy nagłówków (porównywane bez polskich liter), wzorce, XML arkusza
          "nr karty", "numer karty", "nr karty rfid", "numer breloka", "nr identyfikatora", "card no", "imie i nazwisko",
          "nazwisko i imie", "osoba", "nazwa uzytkownika", "full name", "user name", "imie", "imiona", "first name",
          "given name", "nazwisko", "last name", "family name", "wazna od", "wazne od", "waznosc od", "data od", "od dnia",
          "data rozpoczecia", "valid from", "start date", "wazna do", "wazne do", "waznosc do", "data do", "do dnia",
          "data waznosci", "termin waznosci", "valid to", "valid until", "expiry date", "end date", "bezterminowa",
          "no expiry", "no department", "wazn|valid|wygas|expir", "kart|card|rfid|brelok|identyfikator",
          "dzial|depart|wydzial", 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"', "Relationship",
          "Target", "Id", "Arkusz{0}"}
SQL = re.compile(r"^\s*(SELECT|INSERT|DELETE|UPDATE|CREATE|PRAGMA|ALTER|DROP|WITH|REPLACE)\b|\bFROM\s+\w+\s+(WHERE|ORDER|LEFT|JOIN)|\bCOALESCE\(|\bIF NOT EXISTS\b")


CODE_WORDS = set("nav main header footer section article div span td tr th table tbody thead button input select option label small b i a p li ul code "
                 "px em rem vh vw auto none block flex grid inline hidden true false null undefined px solid "
                 "text number checkbox radio submit get post put delete application json utf charset".split())


def norm(s):
    return re.sub(r"\s+", " ", s).strip()


def is_text(s):
    """Czy fragment wygląda na tekst dla człowieka (a nie selektor, klasę CSS, nazwę pola)."""
    t = re.sub(r"\{\d+\}", "", s).strip()
    if len(re.sub(r"[^A-Za-ząćęłńóśźżĄĆĘŁŃÓŚŹŻ]", "", t)) < 2:
        return False
    if re.search(r"^(https?:|/api/|/print/|#[\w-]+|\.[\w-]+$)|\[[\w-]+[\]=]|^[\w.+-]+@[\w.-]+$", t):
        return False
    if re.search(r"[{};]\s*$", t) and ":" in t and not (set(t) & PL_CHARS):   # CSS
        return False
    words = re.findall(r"[A-Za-ząćęłńóśźżĄĆĘŁŃÓŚŹŻ]+", t)
    if re.match(r"[.#][\w-]", t) or re.search(r"var\(--|max-width|charset=|filename=|class=|frame-ancestors|path=/|[<>=]=? \?|LIKE \?|^not found$", t):
        return False
    t2 = t.strip(" .:;,")
    if re.fullmatch(r"[a-z0-9][\w./-]*", t2, re.A) and (re.search(r"[./-]", t2)
                                                        or not (PL_WORDS.fullmatch(t2) or PL_END.search(t2))):
        return False                                  # identyfikator, klasa, nazwa pliku, typ
    if re.search(r"[a-z][A-Z]|_", t) and not (set(t) & PL_CHARS) and not re.search(r"\s", t):
        return False                                  # camelCase, snake_case
    if set(t) & PL_CHARS:
        return True
    if any(PL_WORDS.fullmatch(w) or PL_END.search(w.lower()) for w in words):
        return True
    low = [w for w in words if w.islower()]
    if len(words) >= 2 and low and not all(w in CODE_WORDS for w in low):
        return True                                   # kilka słów, nie sama lista klas CSS / znaczników
    core = re.sub(r"^[^A-Za-ząćęłńóśźżĄĆĘŁŃÓŚŹŻ]+", "", t)
    return bool(re.match(r"[A-ZĄĆĘŁŃÓŚŹŻ]", core) and re.search(r"[a-ząćęłńóśźż]", t))


class _Html(html.parser.HTMLParser):
    """Tekst i atrybuty widoczne dla użytkownika z fragmentu HTML (placeholdery {n} przechodzą bez zmian)."""
    ATTRS = ("placeholder", "title", "aria-label", "alt", "data-hint", "label")

    def __init__(self, out, js_out=None):
        super().__init__(convert_charrefs=True)
        self.out, self.js_out, self.skip = out, js_out, 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.skip += 1
        for k, v in attrs:
            if v is None:
                continue
            if k in self.ATTRS or (k == "value" and dict(attrs).get("type") in ("button", "submit")):
                self.out.append(v)
            elif k.startswith("on") and self.js_out is not None:
                self.js_out.append(v)

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self.skip:
            self.skip -= 1

    def handle_data(self, d):
        if not self.skip:
            self.out.append(d)


def html_texts(fragment, js_out=None):
    out = []
    p = _Html(out, js_out)
    try:
        p.feed(fragment)
        p.close()
    except Exception:
        out.append(re.sub(r"<[^>]*>", " ", fragment))
    return out


# ---------------------------------------------------------------- statyczny HTML: całe akapity
# Element, którego wszystkie potomne znaczniki są „w linii” (i nie mają id), tłumaczymy w całości:
# klucz = tekst z gołymi znacznikami, np. „Kliknij <b>Zapisz</b>, aby…”. Interfejs (i18nKey w JS)
# buduje klucz tak samo i przy przekładzie przenosi atrybuty k-tego <a>/<span> na k-ty znacznik tej samej nazwy.
INLINE = {"b", "strong", "i", "em", "code", "a", "span", "small", "kbd", "u", "sup", "sub", "br", "mark"}
VOID = {"br", "img", "input", "hr", "meta", "link", "wbr", "source", "col", "area"}
SKIPTAG = {"script", "style", "textarea", "select"}


class _Node:
    def __init__(self, tag, attrs):
        self.tag, self.attrs, self.kids = tag, dict(attrs), []


class _Tree(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = _Node("#root", [])
        self.stack = [self.root]

    def handle_starttag(self, tag, attrs):
        n = _Node(tag, attrs)
        self.stack[-1].kids.append(n)
        if tag not in VOID:
            self.stack.append(n)

    def handle_startendtag(self, tag, attrs):
        self.stack[-1].kids.append(_Node(tag, attrs))

    def handle_endtag(self, tag):
        for k in range(len(self.stack) - 1, 0, -1):
            if self.stack[k].tag == tag:
                del self.stack[k:]
                break

    def handle_data(self, d):
        self.stack[-1].kids.append(d)


def _rich_ok(n):
    for k in n.kids:
        if isinstance(k, _Node):
            if k.tag not in INLINE or "id" in k.attrs or not _rich_ok(k):
                return False
    return True


def _key(n):
    out = ""
    for k in n.kids:
        if isinstance(k, str):
            out += k
        elif k.tag in VOID:
            out += "<%s>" % k.tag
        else:
            out += "<%s>%s</%s>" % (k.tag, _key(k), k.tag)
    return out


def markup_units(markup, js_out):
    t = _Tree()
    t.feed(markup)
    t.close()
    units = []

    def attrs(n):
        a = n.attrs
        for k, v in a.items():
            if v is None:
                continue
            if k in _Html.ATTRS or (k == "value" and a.get("type") in ("button", "submit")):
                units.append(v)
            elif k.startswith("on"):
                js_out.append(v)

    def walk(n):
        for k in n.kids:
            if isinstance(k, str):
                units.append(k)
                continue
            attrs(k)
            if k.tag in ("script", "style"):
                continue
            for d in _descendants(k):
                attrs(d)
            has_el = any(isinstance(x, _Node) for x in k.kids)
            if k.tag not in SKIPTAG and has_el and _rich_ok(k):
                key = norm(_key(k))
                if is_text(re.sub(r"<[^>]+>", " ", key)):
                    units.append(("rich", key))
                    continue
            walk_kids_only(k)

    def walk_kids_only(n):
        for k in n.kids:
            if isinstance(k, str):
                units.append(k)
            else:
                walk(_Wrap(k))

    walk(t.root)
    return units


class _Wrap:
    """Opakowanie, żeby walk() przeszedł po jednym węźle jak po dzieciach."""
    def __init__(self, n):
        self.kids = [n]


def _descendants(n):
    for k in n.kids:
        if isinstance(k, _Node):
            yield k
            yield from _descendants(k)


# ---------------------------------------------------------------- JS
_REGEX_PREV = set("(,=:[!&|?{};+-*%<>~^")


def js_strings(src):
    """Literały napisowe JS; sklejenia 'a'+x+'b' i wstawki `${x}` zamienione na {n}."""
    toks = []      # (kind, value) kind: 's' napis, 'o' inny znak/wyrażenie
    i, n = 0, len(src)

    def read_template(i):
        parts, buf, k = [], "", 0
        i += 1
        while i < n:
            c = src[i]
            if c == "\\":
                buf += src[i:i + 2]; i += 2; continue
            if c == "`":
                return buf, i + 1, parts
            if c == "$" and i + 1 < n and src[i + 1] == "{":
                depth, j = 1, i + 2
                start = j
                while j < n and depth:
                    cj = src[j]
                    if cj in "'\"":
                        j = skip_str(j)
                        continue
                    if cj == "`":
                        s2, j, p2 = read_template(j)
                        parts.append(s2); parts.extend(p2)
                        continue
                    if cj == "{":
                        depth += 1
                    elif cj == "}":
                        depth -= 1
                    j += 1
                inner = src[start:j - 1]
                for s in js_strings(inner):
                    parts.append(s)
                buf += "{%d}" % k; k += 1
                i = j
                continue
            buf += c; i += 1
        return buf, i, parts

    def skip_str(i):
        q = src[i]; i += 1
        while i < n and src[i] != q:
            i += 2 if src[i] == "\\" else 1
        return i + 1

    prev = "("
    while i < n:
        c = src[i]
        if c in " \t\r\n":
            i += 1; continue
        if src.startswith("//", i):
            i = src.find("\n", i); i = n if i < 0 else i; continue
        if src.startswith("/*", i):
            i = src.find("*/", i + 2); i = n if i < 0 else i + 2; continue
        if c in "'\"":
            j = skip_str(i)
            try:
                val = ast.literal_eval(src[i:j].replace("\n", "\\n"))
            except Exception:
                val = src[i + 1:j - 1]
            toks.append(("s", val)); prev = "s"; i = j; continue
        if c == "`":
            val, j, parts = read_template(i)
            toks.append(("s", val.replace("\\`", "`")))
            for p in parts:
                toks.append(("x", p))
            prev = "s"; i = j; continue
        if c == "/" and prev in _REGEX_PREV:
            j, cls = i + 1, False
            while j < n and src[j] != "\n":
                if src[j] == "\\":
                    j += 2; continue
                if src[j] == "[":
                    cls = True
                elif src[j] == "]":
                    cls = False
                elif src[j] == "/" and not cls:
                    break
                j += 1
            i = j + 1
            while i < n and src[i].isalpha():
                i += 1
            prev = "r"; continue
        toks.append(("o", c))
        prev = c if not (c.isalnum() or c in "_$") else "a"
        i += 1

    # sklejanie: napis + wyrażenie + napis (wyrażenie bez przecinka/średnika na głębokości 0);
    # wyrażenie przed pierwszym napisem („n+' os.'”) też staje się {0}
    out, used = [], set()
    for k, (kind, val) in enumerate(toks):
        if kind == "x":
            out.append(val); continue
        if kind != "s" or k in used:
            continue
        acc, j = val, k + 1
        if k >= 2 and toks[k - 1] == ("o", "+") and toks[k - 2][0] == "o" and \
                (toks[k - 2][1].isalnum() or toks[k - 2][1] in ")]_$"):
            acc = "{0}" + renumber_from(acc, 1)
        ph = len(re.findall(r"\{\d+\}", acc))
        while j < len(toks) and toks[j] == ("o", "+"):
            if j + 1 < len(toks) and toks[j + 1][0] == "s":
                acc += renumber_from(toks[j + 1][1], ph); ph = len(re.findall(r"\{\d+\}", acc))
                used.add(j + 1); j += 2; continue
            depth, m = 0, j + 1
            while m < len(toks):
                t = toks[m]
                if t[0] == "o":
                    if t[1] in "([{":
                        depth += 1
                    elif t[1] in ")]}":
                        if depth == 0:
                            break
                        depth -= 1
                    elif t[1] in ",;?:+" and depth == 0:
                        break
                m += 1
            acc += "{%d}" % ph; ph += 1
            if m < len(toks) and toks[m] == ("o", "+") and m + 1 < len(toks) and toks[m + 1][0] == "s":
                acc += renumber_from(toks[m + 1][1], ph); ph = len(re.findall(r"\{\d+\}", acc))
                used.add(m + 1); j = m + 2; continue
            break
        out.append(acc)
    return out


def renumber_from(s, start):
    """Wstawki {0}, {1}… doklejanego napisu przesunięte o `start`."""
    return re.sub(r"\{(\d+)\}", lambda m: "{%d}" % (int(m.group(1)) + start), s)


def renumber(s):
    """{3} xx {5} → {0} xx {1} (po cięciu HTML-em)."""
    seen = {}
    return re.sub(r"\{\d+\}", lambda m: "{%d}" % seen.setdefault(m.group(), len(seen)), s)


def split_texts(s):
    """Napis (może z HTML-em) → teksty do tłumaczenia."""
    res = []
    parts = html_texts(s) if "<" in s and ">" in s else [s]
    for p in parts:
        for line in p.split("\n"):
            t = norm(line)
            t = t.strip(" ·•|")
            if t and is_text(t):
                res.append(renumber(t))
                if "<" in s:
                    bare = re.sub(r"([\s:·–—-]*\{\d+\})+$", "", re.sub(r"^(\{\d+\}[\s:·–—-]*)+", "", t)).strip(" ·•|")
                    if bare and bare != t and is_text(bare):
                        res.append(renumber(bare))
    return res


# ---------------------------------------------------------------- Python
def py_strings(tree):
    doc_ids = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Module)):
            b = node.body
            if b and isinstance(b[0], ast.Expr) and isinstance(getattr(b[0], "value", None), ast.Constant):
                doc_ids.add(id(b[0].value))
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            doc_ids.update(id(v) for v in node.values)
            for v in node.values:
                if isinstance(v, ast.FormattedValue) and isinstance(v.format_spec, ast.JoinedStr):
                    doc_ids.update(id(x) for x in ast.walk(v.format_spec))
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "print":
            doc_ids.update(id(x) for a in node.args for x in ast.walk(a))
    out = []
    # „napis " + wyrażenie + " napis” → jeden tekst z {n}
    for node in ast.walk(tree):
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) and id(node) not in doc_ids:
            parts, stack = [], [node]
            while stack:
                n = stack.pop()
                if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
                    stack += [n.right, n.left]
                else:
                    parts.append(n)
            if not any(isinstance(x, (ast.Constant, ast.JoinedStr)) and not isinstance(getattr(x, "value", ""), (int, float))
                       for x in parts):
                continue
            txt, k = "", 0
            for x in parts:
                if isinstance(x, ast.Constant) and isinstance(x.value, str):
                    txt += x.value
                elif isinstance(x, ast.JoinedStr):
                    for v in x.values:
                        if isinstance(v, ast.Constant):
                            txt += v.value
                        else:
                            txt += "{%d}" % k; k += 1
                else:
                    txt += "{%d}" % k; k += 1
            if re.search(r"[^{}\d\s]", re.sub(r"\{\d+\}", "", txt)):
                out.append(txt)
            for n in ast.walk(node):
                if isinstance(n, ast.BinOp):
                    doc_ids.add(id(n))
    for node in ast.walk(tree):
        if id(node) in doc_ids:
            continue
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if ("<!doctype html>" in node.value[:40] and "<script>" in node.value) or node.value.startswith("(function(){"):
                continue
            out.append(node.value)
        elif isinstance(node, ast.JoinedStr):
            s, k = "", 0
            for v in node.values:
                if isinstance(v, ast.Constant):
                    s += v.value
                else:
                    s += "{%d}" % k; k += 1
            out.append(s)
    return out


def extract():
    src = open(SRC, encoding="utf-8").read()
    tree = ast.parse(src)
    page = next(n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                and n.value.startswith("<!doctype html><html") and "<script>" in n.value)
    # słowa „kodu”: klasy z class="…" i selektorów CSS, nazwy atrybutów data-*, id
    for m in re.finditer(r'class="([^"$]*)"|class=\'([^\'$]*)\'', page):
        CODE_WORDS.update((m.group(1) or m.group(2) or "").split())
    CODE_WORDS.update(re.findall(r"\.([a-z][\w-]*)", "".join(re.findall(r"<style>(.*?)</style>", page, flags=re.S))))
    CODE_WORDS.update(w for x in re.findall(r"data-([a-z-]+)", page) for w in x.split("-"))
    CODE_WORDS.update(re.findall(r'id="([a-zA-Z][\w-]*)"', page))
    # CSS i skrypt osobno
    page_no_style = re.sub(r"<style>.*?</style>", "", page, flags=re.S)
    scripts = re.findall(r"<script>(.*?)</script>", page_no_style, flags=re.S)
    markup = re.sub(r"<script>.*?</script>", "", page_no_style, flags=re.S)
    found = {}

    def add(t, where):
        if t not in IGNORE:
            found.setdefault(t, where)

    inline_js = []
    markup = re.sub(r"\{\{\w+\}\}", "{0}", markup)
    for piece in markup_units(markup, inline_js):
        if isinstance(piece, tuple):
            add(renumber(piece[1]), "rich")
            continue
        for t in split_texts(piece):
            add(t, "html")
    for js in scripts + inline_js:
        for s in js_strings(js):
            for t in split_texts(s):
                add(t, "js")
    for s in py_strings(tree):
        if SQL.search(s):
            continue
        for t in split_texts(s):
            if PY_INTERNAL.match(t) or t in PY_SKIP or PY_TECH.search(t):
                continue      # wpis dziennika urządzenia, SQL, nagłówek HTTP, etykieta ze strony kontrolera
            add(t, "py")
    return found


def main():
    found = extract()
    try:
        tr = json.load(open(TRANS, encoding="utf-8"))
    except FileNotFoundError:
        tr = {}
    if "--all" in sys.argv:
        json.dump(found, sys.stdout, ensure_ascii=False, indent=1)
        return
    missing = {lg: [t for t in found if t not in tr.get(lg, {})] for lg in LANGS}
    if "--missing" in sys.argv:
        json.dump(missing, sys.stdout, ensure_ascii=False, indent=1)
        return
    print(f"tekstów źródłowych: {len(found)}")
    for lg in LANGS:
        print(f"  {lg}: brak {len(missing[lg])}")


if __name__ == "__main__":
    main()
