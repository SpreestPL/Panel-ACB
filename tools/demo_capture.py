#!/usr/bin/env python3
"""Zbiera dane do demo interfejsu (GitHub Pages) z prawdziwego panelu na zmyślonych danych.

Uruchamia acs_panel.py w osobnym katalogu danych, z udawanym kontrolerem ACB-002 (bez sieci, bez UDP)
i bazą wypełnioną fikcyjnymi pracownikami i przejściami, a potem odpytuje wszystkie trasy GET, których
używa interfejs. Wynik: demo/fixtures.json + demo/index.html (strona panelu z podmienionym fetch).

    python3 tools/demo_capture.py            # buduje katalog demo/

Żadne dane z produkcji nie trafiają do demo - katalog danych jest tymczasowy, a numery kart losowe.
"""
import datetime
import json
import os
import random
import re
import shutil
import struct
import sys
import tempfile
import threading
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "demo")
TMP = tempfile.mkdtemp(prefix="acb-demo-")
os.environ.update({
    "ACS_DATA": TMP, "ACS_SAVED": os.path.join(TMP, "controllers.json"), "ACS_DB": os.path.join(TMP, "demo.db"),
    "ACS_DEVICE_LOG": os.path.join(TMP, "device.log"), "ACS_PORT": os.environ.get("DEMO_PORT", "18931"), "ACS_UDP_PORT": "18932",
    "ACS_BIND": "127.0.0.1", "ACS_AUTH": "0", "ACS_NO_BROWSER": "1", "ACS_LANG": "pl",
    "ACS_AUTOCONNECT_DELAY": "999999",
})
sys.path.insert(0, ROOT)
import acs_panel as P  # noqa: E402

rnd = random.Random(2026)
TODAY = datetime.date.today()
NOW = datetime.datetime.now().replace(microsecond=0)

HISTORY_DAYS = 45
DEPTS = ["Biuro", "Magazyn", "Produkcja", "Serwis"]
PEOPLE = [  # imię i nazwisko, dział (indeks w DEPTS albo None), godzina przyjścia
    ("Anna Kowalska", 0, 8), ("Piotr Nowak", 0, 8), ("Katarzyna Wiśniewska", 0, 8),
    ("Tomasz Wójcik", 1, 6), ("Marek Kamiński", 1, 6), ("Agnieszka Lewandowska", 1, 6),
    ("Paweł Zieliński", 2, 6), ("Michał Szymański", 2, 6), ("Joanna Woźniak", 2, 6),
    ("Krzysztof Dąbrowski", 2, 6), ("Magdalena Kozłowska", 3, 8), ("Jakub Jankowski", 3, 8),
    ("Ewa Mazur", None, 10), ("Gość - recepcja", None, None),
]
CARDS = [str(rnd.randint(1_000_000, 16_000_000)) for _ in PEOPLE]
DEVICE_NO = "223000001"
DOORS = [{"n": 1, "name": "Wejście główne", "delay": "3"}, {"n": 2, "name": "Magazyn", "delay": "5"}]
# karty z ograniczeniami - żeby lista pokazała ważność, termin i blokadę
EXPIRING = {CARDS[12]: TODAY + datetime.timedelta(days=5)}
EXPIRED = {CARDS[13]: TODAY - datetime.timedelta(days=12)}
BLOCKED = CARDS[9]


def priv(card, i):
    to = EXPIRING.get(card) or EXPIRED.get(card) or P.VALID_DEFAULT_TO
    doors = [1, 1, 0, 0] if i in (0, 1, 2, 10, 11, 12, 13) else [1, 1, 0, 0]
    if PEOPLE[i][1] == 0:
        doors = [1, 0, 0, 0]
    return (struct.pack("<I", int(card)) + P._bcd_date(datetime.date(2025, 3, 1)) + P._bcd_date(to)
            + bytes(doors) + (0).to_bytes(3, "little"))


class FakeUdp:
    def privileges(self):
        return [priv(c, i) for i, c in enumerate(CARDS)]

    def privilege(self, card):
        for i, c in enumerate(CARDS):
            if c == str(card):
                return P.priv_parse(priv(c, i))
        return None

    def card_doors(self, card):
        p = self.privilege(card)
        return p["doors"] if p else [0, 0, 0, 0]

    def clock(self, quiet=False):
        return datetime.datetime.now()


class FakeController(P.AcbController):
    def __init__(self):
        super().__init__("192.168.1.120", "admin", "Demo-haslo")
        self.doors, self.model, self.verified = 2, "ACB-002", True
        self.info = self.status()

    def status(self):
        st = {"device_no": DEVICE_NO, "driver": "V6.62.51215", "clock": NOW.strftime("%Y-%m-%d %H:%M:%S"),
              "server_time": NOW.strftime("%Y-%m-%d %H:%M:%S"), "door_name": DOORS[0]["name"],
              "open_delay": DOORS[0]["delay"], "users_total": str(len(CARDS)), "door_status": "Close, Close",
              "events": "Enable", "super_card": 1, "ip": self.host, "mask": "255.255.255.0",
              "gateway": "192.168.1.1", "manager": "admin", "language": "English", "ui_chinese": False,
              "doors_list": DOORS}
        st.update(self._extra())
        st["default_creds"], st["default_login"] = False, None
        self.info = st
        return st

    def users(self, keyword="", all_pages=False, cards=None):
        rows = [{"user_id": str(i + 1), "card": c, "name": PEOPLE[i][0], "erow": i, "drow": i}
                for i, c in enumerate(CARDS) if not keyword or keyword.lower() in (PEOPLE[i][0] + c).lower()]
        return {"total": len(rows), "users": rows, "complete": True}

    def user_detail(self, user_id, card=""):
        i = int(user_id) - 1
        return {"user_id": user_id, "card": CARDS[i], "name": PEOPLE[i][0],
                "access": [True, PEOPLE[i][1] != 0]}

    def read_codes(self):
        return {"super_cards": [True, False], "door_passwords": [[True, False, False, False], [False] * 4],
                "passwords_readable": True}

    def udp(self):
        return FakeUdp()


def seed(c):
    key = P.ctrl_key(c)
    with P.db() as con:
        for d in DEPTS:
            con.execute("INSERT INTO departments(name) VALUES (?)", (d,))
        ids = {r["name"]: r["id"] for r in con.execute("SELECT id, name FROM departments")}
        for (name, dept, _), card in zip(PEOPLE, CARDS):
            con.execute("INSERT INTO people(card, name, dept_id) VALUES (?, ?, ?)",
                        (card, name, ids[DEPTS[dept]] if dept is not None else None))
        con.execute("INSERT INTO door_tracking(ctrl, door) VALUES (?, 1)", (key,))
        con.execute("INSERT INTO door_open_watch(ctrl, door, minutes) VALUES (?, 2, 5)", (key,))
        con.execute("INSERT INTO card_blocks(ctrl, card, doors, time, login, reason) VALUES (?, ?, ?, ?, ?, ?)",
                    (key, BLOCKED, "[1, 1, 0, 0]", f"{TODAY - datetime.timedelta(days=3)} 10:12:00", "admin",
                     "zgubiona karta"))
        con.execute("INSERT INTO sync_state(ctrl, full_done) VALUES (?, 1)", (key,))
        hours = json.dumps({"doors": {"1": False, "2": True}, "groups": {
            str(ids["Magazyn"]): {"mode": "hours", "start": "06:00", "end": "18:00", "days": "1111110"},
            str(ids["Produkcja"]): {"mode": "hours", "start": "05:30", "end": "23:00", "days": "1111100"},
            str(ids["Serwis"]): {"mode": "hours", "start": "07:00", "end": "19:00", "days": "1111100"},
            str(ids["Biuro"]): {"mode": "always"}, "nodept": {"mode": "always"}}, "holidays": []})
        con.execute("INSERT INTO entry_hours(ctrl, config, applied, applied_at) VALUES (?, ?, ?, ?)",
                    (key, hours, hours, f"{TODAY - datetime.timedelta(days=9)} 11:20:00"))
        rows, rec = [], 0

        def add(t, i, door, reader, granted=True, status=None):
            nonlocal rec
            rec += 1
            word = "Allowed" if granted else "Denied"
            rows.append((key, rec, t.strftime("%Y-%m-%d %H:%M:%S"), CARDS[i] if i is not None else "",
                         PEOPLE[i][0] if i is not None else "", door, reader, int(granted),
                         status or f"{word} {reader.upper()}[#{door} Door]"))

        for back in range(HISTORY_DAYS, -1, -1):
            day = TODAY - datetime.timedelta(days=back)
            if day.weekday() >= 5:
                continue
            for i, (name, dept, start) in enumerate(PEOPLE):
                if start is None or rnd.random() < 0.06 or CARDS[i] in EXPIRED or (CARDS[i] == BLOCKED and back < 3):
                    continue
                t_in = datetime.datetime.combine(day, datetime.time(start)) + datetime.timedelta(
                    minutes=rnd.randint(-25, 3) if rnd.random() < 0.9 else rnd.randint(6, 40))
                hours = 8 + rnd.choice([0, 0, 0, 0.25, 0.5, 1, 1.5, -0.5])
                t_out = t_in + datetime.timedelta(hours=hours, minutes=rnd.randint(0, 15))
                if t_in > NOW:
                    continue
                add(t_in, i, 1, "in")
                if dept == 1 and t_in + datetime.timedelta(hours=1) < NOW:
                    add(t_in + datetime.timedelta(hours=1, minutes=rnd.randint(0, 40)), i, 2, "in")
                if t_out < NOW and not (back == 0 and rnd.random() < 0.15):
                    add(t_out, i, 1, "out")
            if rnd.random() < 0.5:
                t = datetime.datetime.combine(day, datetime.time(rnd.randint(7, 16), rnd.randint(0, 59)))
                if t < NOW:
                    add(t, 12 if rnd.random() < 0.5 else 0, 2, "in", granted=False)
            t = datetime.datetime.combine(day, datetime.time(rnd.randint(9, 15), rnd.randint(0, 59)))
            if t < NOW:
                add(t, None, 1, "", status="Remote Open[#1 Door]")
        # 2.13.0: wyjścia służbowe z szyfratora (kod 31 wpisany jak numer karty) - osobny generator losowy,
        # żeby reszta danych demo się nie zmieniała
        crnd = random.Random(31)
        fmt = "%Y-%m-%d %H:%M:%S"
        for back in range(HISTORY_DAYS, 0, -1):
            day = (TODAY - datetime.timedelta(days=back)).isoformat()
            for i in (10, 11, 0):
                mine = sorted(r[2] for r in rows if r[3] == CARDS[i] and r[2][:10] == day and r[5] == 1)
                if len(mine) < 2 or crnd.random() > 0.3:
                    continue
                t_in, t_out = (datetime.datetime.strptime(x, fmt) for x in (mine[0], mine[-1]))
                mid = t_in + datetime.timedelta(hours=3, minutes=crnd.randint(0, 90))
                back_at = mid + datetime.timedelta(minutes=crnd.randint(40, 150))
                if back_at + datetime.timedelta(minutes=30) > t_out:
                    continue
                code = "31" if crnd.random() < 0.8 else "32"
                for t, card, reader, ok in ((mid, code, "out", 0), (mid + datetime.timedelta(seconds=crnd.randint(3, 9)), CARDS[i], "out", 1),
                                            (back_at, CARDS[i], "in", 1)):
                    rec += 1
                    rows.append((key, rec, t.strftime(fmt), card, PEOPLE[i][0] if ok else "", 1, reader, ok,
                                 f"{'Allowed' if ok else 'Denied'} {reader.upper()}[#1 Door]"))
        con.executemany("INSERT INTO swipes(ctrl, record, time, card, name, door, reader, granted, status) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
        con.execute("INSERT INTO work_corrections(ctrl, card, time, reader, note, login, created) "
                    "VALUES (?, ?, ?, 'out', 'zapomniane odbicie', 'admin', ?)",
                    (key, CARDS[4], f"{TODAY - datetime.timedelta(days=7)} 14:05:00", P._now_str()))
        actions = [("Logowanie", ""), ("Dodanie karty", f"{CARDS[11]} Jakub Jankowski"),
                   ("Blokada karty", f"{BLOCKED} zgubiona karta"), ("Zdalne otwarcie", "drzwi #1"),
                   ("Godziny wejścia", "zapis"), ("Korekta czasu pracy", CARDS[4]), ("Zdalne otwarcie", "drzwi #2")]
        for n in range(40):
            a, det = actions[n % len(actions)]
            t = NOW - datetime.timedelta(hours=n * 9 + rnd.randint(0, 5), minutes=rnd.randint(0, 59))
            con.execute("INSERT INTO audit(time, login, ip, action, ctrl, details) VALUES (?, ?, ?, ?, ?, ?)",
                        (t.strftime("%Y-%m-%d %H:%M:%S"), "admin" if n % 3 else "kierownik", "192.168.1.25", a,
                         key if a != "Logowanie" else "", det))
        for login, name, role in (("admin", "Administrator", "admin"), ("kierownik", "Kierownik zmiany", "operator"),
                                  ("kadry", "Dział kadr", "viewer")):
            con.execute("INSERT INTO panel_users(login, name, role, pwd, created, last_login) VALUES (?, ?, ?, ?, ?, ?)",
                        (login, name, role, "x", "2026-01-12 09:00:00", P._now_str()))
    P.work_settings_save(json.dumps({"norm_min": 480, "late_tolerance": 5, "holidays_pl": True, "depts": {
        str(ids["Biuro"]): {"start": "08:00"}, str(ids["Magazyn"]): {"start": "06:00"},
        str(ids["Produkcja"]): {"start": "06:00"}, str(ids["Serwis"]): {"start": "08:00", "norm_min": 420}}}))
    P.exit_codes_save(json.dumps({"window": 20, "codes": [{"code": "31", "name": "Wyjście służbowe", "paid": True},
                                                          {"code": "32", "name": "Lekarz", "paid": False}]}))
    with open(P.SAVED_FILE, "w", encoding="utf-8") as f:
        json.dump([{"id": "a1b2c3d4e5f6", "name": "Biuro - wejście główne", "host": c.host, "user": "admin",
                    "pwd": "", "model": "ACB-002", "device_no": DEVICE_NO, "autoconnect": True},
                   {"id": "f6e5d4c3b2a1", "name": "Hala produkcyjna", "host": "192.168.1.121", "user": "admin",
                    "pwd": "", "model": "ACB-004", "device_no": "423000007"}], f)


def live_feed(c):
    """Kilka ostatnich zdarzeń w podglądzie na żywo (jak z kanału UDP)."""
    key = P.ctrl_key(c)
    with P.db() as con:
        names = P._people_map(con)
    st = P._live_state(key)
    picks = [(0, 1, True, 1), (4, 2, True, 1), (12, 2, False, 1), (6, 1, True, 2), (1, 1, True, 1)]
    for n, (i, door, ok, dr) in enumerate(picks):
        ev = {"record": 900 + n, "time": NOW - datetime.timedelta(minutes=(len(picks) - n) * 7), "type": 1,
              "granted": ok, "door": door, "dir": dr, "card": CARDS[i], "reason": 1 if ok else 6}
        st["events"].append(P._live_public(c, ev, names, set(), {}))
    st.update(state="on", error="")


def main():
    c = FakeController()
    with P.CONNS_LOCK:
        P.CONNS[P.ctrl_key(c)] = c
    seed(c)
    live_feed(c)
    P.swipe_sync_start = lambda c=None: P._sync_public(P.ctrl_key(c or P.require_active()))
    server = P.PanelServer(("127.0.0.1", int(os.environ["ACS_PORT"])), P.Handler)
    server.tls = None
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{os.environ['ACS_PORT']}"

    def get(path, post=False):
        req = urllib.request.Request(base + path, data=b"" if post else None, headers={"X-ACB": "1"})
        with urllib.request.urlopen(req) as r:
            return r.read()

    month = TODAY.strftime("%Y-%m")
    first = TODAY.replace(day=1).isoformat()
    week = (TODAY - datetime.timedelta(days=6)).isoformat()
    paths = [p for p in P.ROUTES_GET if p not in ("/api/swipe", "/api/user", "/api/subnet", "/api/cards/last-denied")]
    paths += ["/api/version", "/api/auth", "/api/subnet", "/api/live?after=0", "/api/audit?page=1",
              "/api/audit?page=2", "/api/log?page=1", "/api/log?page=2", "/api/log?page=3",
              f"/api/worktime?from={first}&to={TODAY}", f"/api/worktime?from={week}&to={TODAY}",
              f"/api/holidays/pl?year={TODAY.year}"]
    paths += [f"/api/user?user_id={i + 1}" for i in range(len(CARDS))]
    paths += [f"/api/cards/candidates?name={urllib.parse.quote(n)}" for n, _, _ in PEOPLE[:2]]
    fixtures, errors = {}, []
    for p in paths:
        try:
            fixtures[p] = json.loads(get(p))
        except urllib.error.HTTPError as e:
            errors.append((p, e.code, e.read()[:200]))
    # cały log i szeroki zakres czasu pracy - demo filtruje i stronicuje je samo
    log, n = [], 1
    while True:
        d = json.loads(get(f"/api/log?page={n}"))
        log += d["rows"]
        if n >= d["pages"]:
            break
        n += 1
    fixtures["/api/log*"] = dict(d, rows=log, total=len(log), page=1, pages=1)
    fixtures["/api/worktime*"] = json.loads(get(f"/api/worktime?from={TODAY - datetime.timedelta(days=HISTORY_DAYS)}&to={TODAY}"))
    # zapytania POST, które strona wysyła sama (odświeżanie stanu), a nie po kliknięciu
    for p in ("/api/autoadd/state", "/api/swipe/sync", "/api/saved/check"):
        fixtures["POST " + p] = json.loads(get(p, post=True))
    fixtures["/api/subnet"] = {"subnet": "192.168.1.0/24"}
    fixtures["/api/maintenance"]["backup_dir"] = "C:\\ProgramData\\ACB-Panel\\kopie"
    fixtures["/api/auth"].update({"auth": True, "user": {"login": "demo", "name": "Konto demonstracyjne",
                                                         "role": "admin", "role_name": "Administrator"}})
    page = get("/").decode("utf-8")
    i18n = get("/i18n.js?lang=pl").decode("utf-8")
    assets = {name: get(name) for name in ("/logo.png", "/favicon.png", "/icon-180.png")}
    server.shutdown()

    os.makedirs(OUT, exist_ok=True)
    meta = {"captured": TODAY.isoformat(), "version": P.APP_VERSION}
    with open(os.path.join(OUT, "fixtures.js"), "w", encoding="utf-8") as f:
        f.write("window.DEMO_META=" + json.dumps(meta) + ";\nwindow.DEMO_FIXTURES="
                + json.dumps(fixtures, ensure_ascii=False, default=str) + ";\n")
    with open(os.path.join(OUT, "i18n.js"), "w", encoding="utf-8") as f:
        f.write(i18n)
    shutil.copy(os.path.join(ROOT, "tools", "demo.js"), os.path.join(OUT, "demo.js"))
    for name, data in assets.items():
        with open(os.path.join(OUT, name.lstrip("/")), "wb") as f:
            f.write(data)
    page = page.replace('src="/i18n.js?lang=pl&amp;v=' + P.APP_VERSION + '"', 'src="i18n.js"')
    page = re.sub(r'(src|href)="/(logo|favicon|icon-180)\.png"', r'\1="\2.png"', page)
    page = page.replace("<script>\nconst $=", '<script src="fixtures.js"></script>\n<script src="demo.js"></script>\n'
                        "<script>\nconst $=", 1)
    with open(os.path.join(OUT, "index.html"), "w", encoding="utf-8") as f:
        f.write(page)
    print(f"demo/: {len(fixtures)} odpowiedzi, wersja {P.APP_VERSION}")
    for e in errors:
        print("BŁĄD", *e)


if __name__ == "__main__":
    import urllib.parse
    main()
