"""UPI Forensic Artifact Analyzer - scalable engine (v2).

Parsed records are streamed into an indexed SQLite *case database*; correlation,
timeline building and anomaly rules run as indexed SQL, so memory stays flat and
runtime scales ~O(n log n) instead of O(n*m). Evidence is opened read-only and
SHA-256 hashed before/after, with a chain-of-custody log.
"""
import os, re, csv, json, html, sqlite3, hashlib, argparse, time
from contextlib import closing
from datetime import datetime, timezone, timedelta

IST = timezone(timedelta(hours=5, minutes=30))
PKG_PHONEPE = "com.phonepe.app"
PKG_GPAY = "com.google.android.apps.nbu.paisa.user"
PKG_SMS = "com.android.providers.telephony"
KNOWN_UPI_APPS = {PKG_PHONEPE: "PhonePe", PKG_GPAY: "Google Pay", "net.one97.paytm": "Paytm",
                  "in.org.npci.upiapp": "BHIM", "com.dreamplug.androidapp": "CRED"}
BATCH = 50_000          # rows per bulk insert
HTML_ROW_CAP = 2000     # max rows listed in the HTML report (full data is in CSV/JSONL/case DB)

# ---------------------------------------------------------------- integrity
def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""): h.update(chunk)
    return h.hexdigest()

class Custody:
    def __init__(self, analyst="unknown"): self.analyst, self.entries = analyst, []
    def log(self, action, file="", sha="", note=""):
        self.entries.append((datetime.now(timezone.utc).isoformat(timespec="seconds"), self.analyst, action, file, sha, note))

def hash_tree(root):
    out = {}
    for d, _, files in os.walk(root):
        for fn in sorted(files):
            p = os.path.join(d, fn); out[os.path.relpath(p, root)] = sha256(p)
    return out

def ro(path): return closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True))

# ---------------------------------------------------- normalized record + parsers
def rec(app, ref, amount, epoch_ms, direction, name, vpa, status):
    return {"app": app, "ref": str(ref or ""), "amount_paise": int(round(float(amount) * 100)),
            "epoch": int(epoch_ms), "direction": direction, "name": name or "",
            "vpa": (vpa or "").lower(), "status": status}

def dbpath(root, pkg, name): return os.path.join(root, "data", "data", pkg, "databases", name)

# NOTE: table/column names match the SYNTHETIC dataset; verify against real app versions.
def iter_phonepe(root):
    db = dbpath(root, PKG_PHONEPE, "phonepe.db")
    if not os.path.exists(db): return
    with ro(db) as c:
        for utr, paise, ts, typ, vpa, name, st in c.execute(
                "SELECT utr, amount_paise, ts_ms, type, payee_vpa, payee_name, status FROM transactions"):
            yield rec("PhonePe", utr, paise / 100, ts, "DEBIT" if typ == "PAY" else "CREDIT", name, vpa,
                      "SUCCESS" if st == "SUCCESS" else "FAILED")

def iter_gpay(root):
    db = dbpath(root, PKG_GPAY, "gpay.db")
    if not os.path.exists(db): return
    with ro(db) as c:
        for tid, amt, ts, d, vpa, name, st in c.execute(
                "SELECT txn_id, amount, created_s, direction, cp_vpa, cp_name, state FROM payments"):
            yield rec("Google Pay", tid, amt, ts * 1000, "DEBIT" if d == "SENT" else "CREDIT", name, vpa,
                      "SUCCESS" if st == "COMPLETE" else "FAILED")

RE_AMT = re.compile(r"(?:Rs\.?|INR)\s?([\d,]+(?:\.\d+)?)", re.I)
RE_VPA = re.compile(r"[\w.\-]{2,}@[a-z]{2,}", re.I)
RE_REF = re.compile(r"(?:UPI\s*Ref(?:\s*No\.?)?|RRN)[:\s]*(\d{9,14})", re.I)

def iter_sms(root):
    db = dbpath(root, PKG_SMS, "mmssms.db")
    if not os.path.exists(db): return
    with ro(db) as c:
        for sid, addr, body, date in c.execute("SELECT _id, address, body, date FROM sms"):
            m_amt, m_ref, low = RE_AMT.search(body), RE_REF.search(body), body.lower()
            if not m_amt or not ("debited" in low or "credited" in low) or not (m_ref or "upi" in low): continue
            vpa = RE_VPA.search(body)
            yield rec("SMS", m_ref.group(1) if m_ref else "", m_amt.group(1).replace(",", ""), date,
                      "DEBIT" if "debited" in low else "CREDIT", "", vpa.group(0) if vpa else "", "SUCCESS")

APP_PARSERS = {PKG_PHONEPE: iter_phonepe, PKG_GPAY: iter_gpay}

# ---------------------------------------------------------------- case database
SCHEMA = """
CREATE TABLE app_txn(id INTEGER PRIMARY KEY, app TEXT, ref TEXT, amount_paise INTEGER, epoch INTEGER,
  direction TEXT, name TEXT, vpa TEXT, status TEXT);
CREATE TABLE sms(id INTEGER PRIMARY KEY, ref TEXT, amount_paise INTEGER, epoch INTEGER, direction TEXT, vpa TEXT);
CREATE TABLE match(aid INTEGER PRIMARY KEY, sid INTEGER UNIQUE, how TEXT, delta INTEGER);
CREATE TABLE timeline(id INTEGER PRIMARY KEY, epoch INTEGER, time TEXT, app TEXT, direction TEXT, amount REAL,
  name TEXT, vpa TEXT, ref TEXT, status TEXT, correlation TEXT, sms_delta_s INTEGER, flags TEXT DEFAULT '', risk INTEGER DEFAULT 0, risk_level TEXT DEFAULT 'NONE');
CREATE TABLE evidence(file TEXT, sha256 TEXT);
CREATE TABLE custody(utc TEXT, analyst TEXT, action TEXT, file TEXT, sha256 TEXT, note TEXT);
CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT);
"""
APP_COLS = ["app", "ref", "amount_paise", "epoch", "direction", "name", "vpa", "status"]
SMS_COLS = ["ref", "amount_paise", "epoch", "direction", "vpa"]

def bulk_insert(con, table, cols, gen):
    sql = f"INSERT INTO {table}({','.join(cols)}) VALUES({','.join('?' * len(cols))})"
    buf, n = [], 0
    for r in gen:
        buf.append(tuple(r[c] for c in cols))
        if len(buf) >= BATCH: con.executemany(sql, buf); n += len(buf); buf = []
    if buf: con.executemany(sql, buf); n += len(buf)
    return n

def _greedy(cur):
    """Stream candidate (aid, sid, a_epoch, s_epoch) pairs, keep one-to-one matches."""
    done_a, used_s, out = set(), set(), []
    for aid, sid, ae, se in cur:
        if aid in done_a or sid in used_s: continue
        done_a.add(aid); used_s.add(sid); out.append((aid, sid, (se - ae) // 1000))
    return out

def correlate_db(con, window_s):
    ms = window_s * 1000
    pairs = _greedy(con.execute("SELECT a.id, s.id, a.epoch, s.epoch FROM app_txn a JOIN sms s ON s.ref = a.ref "
                                "WHERE a.ref != '' ORDER BY a.id, s.id"))
    con.executemany("INSERT INTO match VALUES(?,?,'ref no.',?)", pairs)
    pairs = _greedy(con.execute(
        "SELECT a.id, s.id, a.epoch, s.epoch FROM app_txn a JOIN sms s ON s.amount_paise = a.amount_paise "
        "AND s.direction = a.direction AND s.epoch BETWEEN a.epoch - ? AND a.epoch + ? "
        "WHERE a.id NOT IN (SELECT aid FROM match) AND s.id NOT IN (SELECT sid FROM match) "
        "ORDER BY a.id, ABS(s.epoch - a.epoch)", (ms, ms)))
    con.executemany("INSERT INTO match VALUES(?,?,'amount+time',?)", pairs)

def build_timeline(con):
    con.execute("""INSERT INTO timeline(epoch,app,direction,amount,name,vpa,ref,status,correlation,sms_delta_s)
      SELECT a.epoch, a.app, a.direction, a.amount_paise/100.0, a.name, a.vpa, a.ref, a.status,
        CASE WHEN m.aid IS NOT NULL THEN CASE m.how WHEN 'ref no.' THEN 'MATCHED (ref no.)' ELSE 'MATCHED (amount+time)' END
             WHEN a.status='FAILED' THEN 'APP_ONLY (failed txn - expected)'
             ELSE 'APP_ONLY - SMS missing (possible deletion)' END, m.delta
      FROM app_txn a LEFT JOIN match m ON m.aid = a.id""")
    con.execute("""INSERT INTO timeline(epoch,app,direction,amount,name,vpa,ref,status,correlation,sms_delta_s)
      SELECT s.epoch, '(none)', s.direction, s.amount_paise/100.0, '', s.vpa, s.ref, 'SUCCESS',
        'SMS_ONLY - no app record (possible deletion / cleared data)', NULL
      FROM sms s WHERE s.id NOT IN (SELECT sid FROM match)""")
    con.execute("UPDATE timeline SET time = strftime('%Y-%m-%d %H:%M:%S', epoch/1000 + 19800, 'unixepoch')")
    con.execute("CREATE INDEX t_epoch ON timeline(epoch)")
    con.execute("CREATE INDEX t_vpa ON timeline(vpa)")
    con.execute("CREATE INDEX t_corr ON timeline(correlation)")

# --------------------------------------------------------------- anomalies
FLAG_SQL = "UPDATE timeline SET flags = CASE WHEN flags = '' THEN ? ELSE flags || '; ' || ? END"
def add_flag(con, label, where, params=()):
    con.execute(f"{FLAG_SQL} WHERE {where}", (label, label, *params))

def flag_anomalies_db(con, large=10000, burst_n=3, burst_s=600, freq_n=12, burst_scope="payee"):
    deb = "direction='DEBIT' AND status='SUCCESS'"
    add_flag(con, "ODD_HOUR (00:00-05:00 IST)",
             "CAST(strftime('%H', epoch/1000 + 19800, 'unixepoch') AS INTEGER) < 5")
    per_payee = burst_scope == "payee"                          # burst: linear two-pointer scan
    ids, keys, eps = [], [], []
    q = f"SELECT id, vpa, epoch FROM timeline WHERE {deb}" + (" AND vpa != ''" if per_payee else "")
    for i, v, e in con.execute(q + (" ORDER BY vpa, epoch" if per_payee else " ORDER BY epoch")):
        ids.append(i); keys.append(v if per_payee else None); eps.append(e)
    hit, j, hi, w = [], 0, -1, burst_s * 1000
    for i in range(len(ids)):
        j = max(j, i)
        while j + 1 < len(ids) and keys[j + 1] == keys[i] and eps[j + 1] - eps[i] <= w: j += 1
        if j - i + 1 >= burst_n:
            hit += [ids[k] for k in range(max(i, hi + 1), j + 1)]; hi = max(hi, j)
    lbl = f"BURST{'_SAME_PAYEE' if per_payee else ''} (>={burst_n} payments/{burst_s // 60} min)"
    con.executemany(f"{FLAG_SQL} WHERE id = ?", [(lbl, lbl, i) for i in hit])
    con.execute("CREATE TEMP TABLE vfirst(vpa TEXT PRIMARY KEY, fe INTEGER)")
    con.execute(f"INSERT INTO vfirst SELECT vpa, MIN(epoch) FROM timeline WHERE {deb} AND vpa != '' GROUP BY vpa")
    add_flag(con, f"NEW_PAYEE_LARGE (>= Rs.{large}, payee <24h old)",
             f"{deb} AND vpa != '' AND amount >= ? AND epoch - (SELECT fe FROM vfirst WHERE vfirst.vpa = timeline.vpa) <= 86400000", (large,))
    con.execute("CREATE TEMP TABLE vfreq(vpa TEXT PRIMARY KEY, n INTEGER)")
    con.execute(f"INSERT INTO vfreq SELECT vpa, COUNT(*) FROM timeline WHERE {deb} AND vpa != '' GROUP BY vpa HAVING COUNT(*) >= ?", (freq_n,))
    con.execute(f"""UPDATE timeline SET flags = CASE WHEN flags = '' THEN '' ELSE flags || '; ' END ||
        'FREQUENT_VPA (' || (SELECT n FROM vfreq WHERE vfreq.vpa = timeline.vpa) || 'x)'
        WHERE {deb} AND vpa IN (SELECT vpa FROM vfreq)""")


# ---------------------------------------------------------------- risk score
# Additive, transparent weights (0-100, capped). Edit to tune. Levels: HIGH>=50, MEDIUM>=25, LOW>0.
FLAG_WEIGHTS = {"NEW_PAYEE_LARGE": 35, "BURST": 30, "ODD_HOUR": 15, "FREQUENT_VPA": 10}
CORR_WEIGHTS = {"SMS_ONLY%": 25, "APP_ONLY - SMS missing%": 25}     # correlation gaps (LIKE patterns)
LARGE_BONUS = 10                                                      # only added if row already scored >0
LEVELS = (("HIGH", 50), ("MEDIUM", 25), ("LOW", 1))

def score_risk(con, large=10000):
    terms = [f"CASE WHEN flags LIKE '%{k}%' THEN {w} ELSE 0 END" for k, w in FLAG_WEIGHTS.items()]
    terms += [f"CASE WHEN correlation LIKE '{k}' THEN {w} ELSE 0 END" for k, w in CORR_WEIGHTS.items()]
    con.execute(f"UPDATE timeline SET risk = MIN(100, {' + '.join(terms)})")
    con.execute("UPDATE timeline SET risk = MIN(100, risk + ?) WHERE risk > 0 AND amount >= ?", (LARGE_BONUS, large))
    con.execute("UPDATE timeline SET risk_level = CASE " + " ".join(f"WHEN risk >= {t} THEN '{n}'" for n, t in LEVELS) + " ELSE 'NONE' END")
    con.execute("CREATE INDEX t_risk ON timeline(risk DESC, epoch)")

# -------------------------------------------------------------------- pipeline
def run_analysis(dump, analyst="unknown", window_s=300, db_path="output/case.db", large=10000, burst_n=3, progress=print):
    if not os.path.isdir(dump): raise FileNotFoundError(dump)
    t0 = time.time(); step = lambda m: progress(f"[{time.time() - t0:6.1f}s] {m}")
    cu = Custody(analyst); cu.log("ANALYSIS_START", note=f"input={os.path.abspath(dump)} (read-only)")
    before = hash_tree(dump); step(f"hashed {len(before)} evidence file(s)")
    for f, h in before.items(): cu.log("HASH_BEFORE", f, h)
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    if os.path.exists(db_path): os.remove(db_path)
    con = sqlite3.connect(db_path); con.executescript(SCHEMA)
    con.execute("PRAGMA journal_mode=OFF"); con.execute("PRAGMA synchronous=OFF")   # case DB is rebuildable
    n_app = 0
    for p, fn in APP_PARSERS.items():
        n = bulk_insert(con, "app_txn", APP_COLS, fn(dump)); n_app += n; cu.log("PARSE", p, note=f"{n} records")
    n_sms = bulk_insert(con, "sms", SMS_COLS, iter_sms(dump)); cu.log("PARSE", PKG_SMS, note=f"{n_sms} UPI bank SMS")
    step(f"loaded {n_app} app records + {n_sms} SMS")
    con.execute("CREATE INDEX a_ref ON app_txn(ref)"); con.execute("CREATE INDEX s_ref ON sms(ref)")
    con.execute("CREATE INDEX a_key ON app_txn(amount_paise, direction, epoch)")
    con.execute("CREATE INDEX s_key ON sms(amount_paise, direction, epoch)"); con.commit()
    correlate_db(con, window_s); con.commit(); step("correlated app <-> SMS")
    build_timeline(con); con.commit(); step("built unified timeline")
    flag_anomalies_db(con, large=large, burst_n=burst_n); con.commit(); step("applied anomaly rules")
    score_risk(con, large); con.commit(); step("scored risk")
    ok = before == hash_tree(dump)
    cu.log("HASH_VERIFY", note="input unchanged" if ok else "INPUT MODIFIED!"); step("re-verified evidence hashes")
    apps = [{"package": p, "name": n, "present": os.path.isdir(os.path.join(dump, "data", "data", p))} for p, n in KNOWN_UPI_APPS.items()]
    q = lambda s: con.execute(s).fetchone()[0]
    summary = {"transactions": q("SELECT COUNT(*) FROM timeline"), "app_records": n_app, "sms_records": n_sms,
               "matched": q("SELECT COUNT(*) FROM timeline WHERE correlation LIKE 'MATCHED%'"),
               "app_only_missing_sms": q("SELECT COUNT(*) FROM timeline WHERE correlation LIKE '%SMS missing%'"),
               "sms_only": q("SELECT COUNT(*) FROM timeline WHERE correlation LIKE 'SMS_ONLY%'"),
               "flagged": q("SELECT COUNT(*) FROM timeline WHERE flags != ''"),
               "high_risk": q("SELECT COUNT(*) FROM timeline WHERE risk_level='HIGH'"),
               "medium_risk": q("SELECT COUNT(*) FROM timeline WHERE risk_level='MEDIUM'")}
    con.executemany("INSERT INTO evidence VALUES(?,?)", before.items())
    con.executemany("INSERT INTO custody VALUES(?,?,?,?,?,?)", cu.entries)
    con.execute("INSERT INTO meta VALUES('info', ?)", (json.dumps({"summary": summary, "apps": apps, "integrity_ok": ok,
                "analyst": analyst, "dump": os.path.abspath(dump), "window_s": window_s, "elapsed_s": round(time.time() - t0, 1)}),))
    con.commit(); con.close()
    return load_case(db_path)

def load_case(db_path):
    with closing(sqlite3.connect(db_path)) as c:
        info = json.loads(c.execute("SELECT v FROM meta WHERE k='info'").fetchone()[0])
        info["hashes"] = dict(c.execute("SELECT file, sha256 FROM evidence"))
        info["custody"] = [dict(zip(("utc", "analyst", "action", "file", "sha256", "note"), r)) for r in c.execute("SELECT * FROM custody")]
    info["db"] = db_path
    return info

# ------------------------------------------------------------ querying / export
COLS = ["time", "app", "direction", "amount", "name", "vpa", "ref", "status", "correlation", "sms_delta_s", "flags", "risk", "risk_level"]

def _where(corr=None, only_flag=False, text="", vpa=None, levels=None):
    w, p = ["1=1"], []
    if corr: w.append(f"correlation IN ({','.join('?' * len(corr))})"); p += list(corr)
    if only_flag: w.append("(flags != '' OR correlation NOT LIKE 'MATCHED%')")
    if text: w.append("(vpa LIKE ? OR name LIKE ? OR ref LIKE ?)"); p += [f"%{text}%"] * 3
    if vpa: w.append("vpa = ?"); p.append(vpa)
    if levels: w.append(f"risk_level IN ({','.join('?' * len(levels))})"); p += list(levels)
    return " AND ".join(w), p

def query_timeline(db, corr=None, only_flag=False, text="", limit=200, offset=0, levels=None, by_risk=False):
    w, p = _where(corr, only_flag, text, None, levels)
    order = "risk DESC, epoch" if by_risk else "epoch"
    with closing(sqlite3.connect(db)) as c:
        total = c.execute(f"SELECT COUNT(*) FROM timeline WHERE {w}", p).fetchone()[0]
        rows = [dict(zip(["id"] + COLS, r)) for r in c.execute(
            f"SELECT id, {','.join(COLS)} FROM timeline WHERE {w} ORDER BY {order} LIMIT ? OFFSET ?", p + [limit, offset])]
    return rows, total

def sql(db, query, params=()):
    with closing(sqlite3.connect(db)) as c: return c.execute(query, params).fetchall()

def export(res, out):
    os.makedirs(out, exist_ok=True)
    with closing(sqlite3.connect(res["db"])) as c, open(os.path.join(out, "timeline.csv"), "w", newline="", encoding="utf-8") as f, \
         open(os.path.join(out, "timeline.jsonl"), "w", encoding="utf-8") as j:
        w = csv.writer(f); w.writerow(COLS)
        for r in c.execute(f"SELECT {','.join(COLS)} FROM timeline ORDER BY epoch"):   # streamed, flat memory
            w.writerow(r); j.write(json.dumps(dict(zip(COLS, r))) + "\n")
    with open(os.path.join(out, "custody_log.json"), "w", encoding="utf-8") as f: json.dump(res["custody"], f, indent=2)
    with open(os.path.join(out, "report.html"), "w", encoding="utf-8") as f: f.write(html_report(res))

def html_report(res):
    e, s = html.escape, res["summary"]
    small = s["transactions"] <= HTML_ROW_CAP
    where = "1=1" if small else "(flags != '' OR correlation NOT LIKE 'MATCHED%')"
    with closing(sqlite3.connect(res["db"])) as c:
        rows = c.execute(f"SELECT {','.join(COLS)} FROM timeline WHERE {where} ORDER BY {'epoch' if small else 'risk DESC, epoch'} LIMIT ?", (HTML_ROW_CAP,)).fetchall()
        top = c.execute(f"SELECT {','.join(COLS)} FROM timeline WHERE risk > 0 ORDER BY risk DESC, epoch LIMIT 10").fetchall()
    note = "" if where == "1=1" else f"<p><i>Large case: listing up to {HTML_ROW_CAP} exceptions (gaps/flags). Full timeline: timeline.csv / case.db.</i></p>"
    cls = lambda r: "bad" if r[12] == "HIGH" else ("warn" if r[12] == "MEDIUM" else "")
    row = lambda r: (f"<tr class='{cls(r)}'><td>{r[11]}</td><td>{r[12]}</td><td>{e(r[0])}</td><td>{e(r[1])}</td><td>{r[2]}</td><td>{r[3]:.2f}</td>"
                     f"<td>{e(r[4])}</td><td>{e(r[5])}</td><td>{e(r[6])}</td><td>{e(r[8])}</td><td>{e(r[10])}</td></tr>")
    head = "<tr><th>Risk</th><th>Level</th><th>Time</th><th>App</th><th>Dir</th><th>Amount</th><th>Name</th><th>VPA</th><th>UPI ref</th><th>Correlation</th><th>Flags</th></tr>"
    trs = "".join(row(r) for r in rows); toptr = "".join(row(r) for r in top)
    apps = "".join(f"<li>{e(a['name'])} (<code>{e(a['package'])}</code>): {'<b>found</b>' if a['present'] else 'not present'}</li>" for a in res["apps"])
    hl = list(res["hashes"].items()); hs = "".join(f"<tr><td>{e(k)}</td><td><code>{v}</code></td></tr>" for k, v in hl[:200])
    hnote = f"<p><i>Showing 200 of {len(hl)} hashes; all are in custody_log.json / case.db.</i></p>" if len(hl) > 200 else ""
    return f"""<!doctype html><meta charset=utf-8><title>UPI Forensic Report</title>
<style>body{{font:14px system-ui;margin:24px}}table{{border-collapse:collapse;width:100%;margin:8px 0 24px}}
td,th{{border:1px solid #ccc;padding:4px 8px;text-align:left}}th{{background:#eee}}.bad{{background:#fdd}}.warn{{background:#ffe9b3}}code{{font-size:12px}}</style>
<h1>UPI Forensic Artifact Report</h1><p>Generated {datetime.now(IST):%Y-%m-%d %H:%M:%S} IST &middot; Input integrity: <b>{'VERIFIED (hashes unchanged)' if res['integrity_ok'] else 'FAILED'}</b></p>
<h2>Summary</h2><ul><li>Unified transactions: {s['transactions']:,} (app records {s['app_records']:,}, bank SMS {s['sms_records']:,})</li>
<li>Matched app&harr;SMS: {s['matched']:,}</li><li>App-only, SMS missing: {s['app_only_missing_sms']:,}</li><li>SMS-only, no app record: {s['sms_only']:,}</li><li>Flagged by anomaly rules: {s['flagged']:,}</li><li>Risk: {s['high_risk']:,} HIGH, {s['medium_risk']:,} MEDIUM</li></ul>
<h2>Highest-risk transactions (top 10)</h2><table>{head}{toptr}</table>
<h2>UPI apps detected</h2><ul>{apps}</ul><h2>Unified timeline (IST)</h2><p>Red = HIGH risk, amber = MEDIUM. Score 0-100 is additive (see README); it ranks leads, it is not a verdict.</p>{note}
<table>{head}{trs}</table>
<h2>Evidence file hashes (SHA-256)</h2>{hnote}<table><tr><th>File</th><th>SHA-256</th></tr>{hs}</table>
<p><i>Findings indicate possible deletion/tampering and require analyst validation; they are not conclusions.</i></p>"""

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="UPI forensic artifact analyzer (scalable)")
    ap.add_argument("--dump", required=True); ap.add_argument("--out", default="output")
    ap.add_argument("--analyst", default="unknown"); ap.add_argument("--window", type=int, default=300)
    a = ap.parse_args()
    res = run_analysis(a.dump, a.analyst, a.window, os.path.join(a.out, "case.db")); export(res, a.out)
    print(json.dumps(res["summary"], indent=2)); print("integrity:", "OK" if res["integrity_ok"] else "FAILED"); print("outputs ->", a.out)
