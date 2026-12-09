"""Human-in-the-loop complaint preparation for suspected UPI fraud (India: helpline 1930 / cybercrime.gov.in).

DESIGN RULES
* The tool never files anything on its own. It prepares a *draft pack* that a person (the victim or an
  authorised investigator) reviews and submits through the official channel.
* Flags are investigative leads, not proof - every pack says so.
* No network access in this module. `MockReporter` only simulates a submission for demos/testing.
* Every step (pack generated, mock run, acknowledgement recorded) is written to the case custody log.
"""
import os, csv, json, hashlib, sqlite3
from contextlib import closing
from datetime import datetime, timezone, timedelta
from xml.sax.saxutils import escape

IST = timezone(timedelta(hours=5, minutes=30))
MAX_TXNS = 50
PORTAL_URL = "https://cybercrime.gov.in"
HELPLINE = "1930"
ROLES = ["Victim", "Authorised investigator / police officer", "Representative of the victim"]

TABLE = """CREATE TABLE IF NOT EXISTS complaint(id INTEGER PRIMARY KEY, created_utc TEXT, analyst TEXT, role TEXT,
  case_ref TEXT, txn_ids TEXT, n_txns INTEGER, total_inr REAL, pack_sha256 TEXT, pack_dir TEXT,
  status TEXT, ack_no TEXT, note TEXT)"""
COLS = ["id", "time", "app", "direction", "amount", "name", "vpa", "ref", "status", "correlation",
        "sms_delta_s", "flags", "risk", "risk_level"]

def _utc(): return datetime.now(timezone.utc).isoformat(timespec="seconds")

def _custody(con, analyst, action, file="", sha="", note=""):
    con.execute("INSERT INTO custody VALUES(?,?,?,?,?,?)", (_utc(), analyst, action, file, sha, note))

def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""): h.update(c)
    return h.hexdigest()

# ------------------------------------------------------------------ reporters
class Reporter:
    """Interface for a submission channel. Only the mock is provided."""
    name = "base"
    def submit(self, pack): raise NotImplementedError

class MockReporter(Reporter):
    """Simulates a submission. Sends NOTHING anywhere - for demos, tests and your project viva."""
    name = "mock"
    def submit(self, pack):
        return {"ack_no": "MOCK-" + pack["pack_sha256"][:10].upper(), "status": "SIMULATED",
                "note": "Simulation only - no data left this machine and no complaint exists."}

class NCRPReporter(Reporter):
    """Placeholder. The CFCFRMS API is provided to onboarded institutions (banks, financial intermediaries,
    police) by I4C / MHA. It is not a public API; this class intentionally does nothing."""
    name = "ncrp"
    def submit(self, pack):
        raise NotImplementedError("Direct submission needs I4C/MHA onboarding. File via 1930 or cybercrime.gov.in.")

REPORTERS = {"mock": MockReporter}

# ------------------------------------------------------------------ data access
def fetch_txns(db, ids):
    ids = list(dict.fromkeys(int(i) for i in ids))
    if not ids: raise ValueError("Select at least one transaction.")
    if len(ids) > MAX_TXNS: raise ValueError(f"Select at most {MAX_TXNS} transactions per pack.")
    with closing(sqlite3.connect(db)) as c:
        rows = c.execute(f"SELECT {','.join(COLS)} FROM timeline WHERE id IN ({','.join('?' * len(ids))}) ORDER BY epoch", ids).fetchall()
    return [dict(zip(COLS, r)) for r in rows]

def list_complaints(db):
    with closing(sqlite3.connect(db)) as c:
        c.execute(TABLE); c.commit()
        cur = c.execute("SELECT id, created_utc, analyst, role, case_ref, n_txns, total_inr, status, ack_no, pack_dir FROM complaint ORDER BY id DESC")
        names = [d[0] for d in cur.description]
        return [dict(zip(names, r)) for r in cur]

# ------------------------------------------------------------------ pack rendering
DISCLAIMER = ("DRAFT prepared by an analysis tool for human review. It is NOT an official complaint. Risk flags are investigative "
              "leads and can be false positives; verify every item before reporting. Do not report a transaction you cannot "
              "reasonably believe to be fraudulent - a wrong report can place an innocent person's funds on hold.")

def _lines(meta, txns):
    L = ["UPI SUSPECTED-FRAUD COMPLAINT PACK (DRAFT)", "=" * 60, DISCLAIMER, "",
         f"Prepared (IST): {meta['created_ist']}", f"Prepared by: {meta['analyst']}  |  Role: {meta['role']}",
         f"Case / FIR reference: {meta['case_ref'] or 'n/a'}", f"Evidence integrity at analysis: {meta['integrity']}",
         f"Transactions: {len(txns)}  |  Total debited in this pack: Rs. {meta['total_inr']:,.2f}", "",
         "WHAT TO DO NEXT", "-" * 60,
         f"1. If money was lost, act immediately: call {HELPLINE} (national cybercrime helpline) and/or file at {PORTAL_URL}.",
         "2. Inform your bank / UPI app support at the same time and keep the acknowledgement number you receive.",
         "3. Copy the details below into the form, then attach the supporting screenshots / SMS yourself.",
         "4. Record the acknowledgement number in the app so it is added to the case custody log.", "",
         "TRANSACTIONS", "-" * 60]
    for i, t in enumerate(txns, 1):
        L += [f"[{i}] {t['time']} IST  |  {t['direction']}  |  Rs. {t['amount']:,.2f}  |  status: {t['status']}",
              f"    App: {t['app']}   Payee/Payer name: {t['name'] or 'unknown'}",
              f"    VPA: {t['vpa'] or 'unknown'}   UPI ref / UTR: {t['ref'] or 'unknown'}",
              f"    Bank SMS cross-check: {t['correlation']}" + (f" (SMS {t['sms_delta_s']} s after app record)" if t['sms_delta_s'] is not None else ""),
              f"    Tool risk: {t['risk']}/100 {t['risk_level']}   Flags: {t['flags'] or 'none'}", ""]
    L += ["EVIDENCE FILE HASHES (SHA-256)", "-" * 60] + [f"{f}  {h}" for f, h in meta["hashes"][:30]]
    if len(meta["hashes"]) > 30: L.append(f"... {len(meta['hashes']) - 30} more in case.db / custody_log.json")
    return L

def _pdf(path, meta, txns):
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    ss = getSampleStyleSheet(); small = ss["BodyText"].clone("small", fontSize=7.5, leading=9)
    P = lambda s, st=small: Paragraph(escape(str(s)), st)
    doc = SimpleDocTemplate(path, pagesize=landscape(A4), leftMargin=28, rightMargin=28, topMargin=28, bottomMargin=28,
                            title="UPI suspected-fraud complaint pack (draft)")
    el = [Paragraph("UPI Suspected-Fraud Complaint Pack (DRAFT)", ss["Title"]), P(DISCLAIMER, ss["BodyText"]), Spacer(1, 8),
          P(f"Prepared (IST): {meta['created_ist']}  |  By: {meta['analyst']} ({meta['role']})  |  Case/FIR ref: {meta['case_ref'] or 'n/a'}", ss["BodyText"]),
          P(f"Evidence integrity: {meta['integrity']}  |  Transactions: {len(txns)}  |  Total debited: Rs. {meta['total_inr']:,.2f}", ss["BodyText"]), Spacer(1, 6),
          P(f"Next steps: if money was lost, call {HELPLINE} and/or file at {PORTAL_URL} immediately, inform your bank/UPI app, keep the acknowledgement number, "
            "and attach supporting screenshots/SMS yourself.", ss["BodyText"]), Spacer(1, 8)]
    data = [[P(h) for h in ["#", "Time (IST)", "Dir", "Amount (Rs.)", "App", "Payee name", "VPA", "UPI ref / UTR", "Bank SMS check", "Risk", "Flags"]]]
    for i, t in enumerate(txns, 1):
        data.append([P(i), P(t["time"]), P(t["direction"]), P(f"{t['amount']:,.2f}"), P(t["app"]), P(t["name"] or "unknown"), P(t["vpa"]),
                     P(t["ref"]), P(t["correlation"]), P(f"{t['risk']} {t['risk_level']}"), P(t["flags"] or "none")])
    tb = Table(data, repeatRows=1, colWidths=[16, 62, 44, 52, 52, 66, 90, 74, 98, 40, 150])
    tb.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.grey), ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
                            ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    el += [tb, Spacer(1, 10), Paragraph("Evidence file hashes (SHA-256)", ss["Heading3"])]
    el += [P(f"{f}  {h}") for f, h in meta["hashes"][:20]]
    doc.build(el)

# ------------------------------------------------------------------ public API
def build_pack(db, ids, analyst, role, case_ref="", out_root=None, confirmed=False):
    """Create the review pack (.txt, .csv, .pdf) for the selected transaction ids and log it."""
    if not confirmed: raise PermissionError("Confirm that you are the victim or an authorised person before generating a pack.")
    if not analyst.strip(): raise ValueError("Enter the name of the person preparing this pack.")
    if role not in ROLES: raise ValueError("Choose a valid role.")
    txns = fetch_txns(db, ids)
    total = sum(t["amount"] for t in txns if t["direction"] == "DEBIT")
    with closing(sqlite3.connect(db)) as c:
        info = json.loads(c.execute("SELECT v FROM meta WHERE k='info'").fetchone()[0])
        hashes = c.execute("SELECT file, sha256 FROM evidence").fetchall()
    now = datetime.now(IST)
    meta = {"created_ist": now.strftime("%Y-%m-%d %H:%M:%S"), "analyst": analyst.strip(), "role": role, "case_ref": case_ref.strip(),
            "integrity": "VERIFIED (hashes unchanged)" if info.get("integrity_ok") else "NOT VERIFIED", "total_inr": total, "hashes": hashes}
    out_dir = os.path.join(out_root or os.path.join(os.path.dirname(os.path.abspath(db)), "complaints"), now.strftime("pack_%Y%m%d_%H%M%S"))
    os.makedirs(out_dir, exist_ok=True)
    txt, csvp, pdfp = (os.path.join(out_dir, n) for n in ("complaint_pack.txt", "transactions.csv", "complaint_pack.pdf"))
    with open(txt, "w", encoding="utf-8") as f: f.write("\n".join(_lines(meta, txns)))
    with open(csvp, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(COLS[1:])
        for t in txns: w.writerow([t[c] for c in COLS[1:]])
    try: _pdf(pdfp, meta, txns)
    except Exception as ex: pdfp = None; print("PDF skipped:", ex)
    sha = _sha(txt)
    with closing(sqlite3.connect(db)) as c:
        c.execute(TABLE)
        cur = c.execute("INSERT INTO complaint(created_utc,analyst,role,case_ref,txn_ids,n_txns,total_inr,pack_sha256,pack_dir,status) VALUES(?,?,?,?,?,?,?,?,?,'DRAFT_GENERATED')",
                        (_utc(), meta["analyst"], role, meta["case_ref"], json.dumps([t["id"] for t in txns]), len(txns), total, sha, out_dir))
        _custody(c, meta["analyst"], "COMPLAINT_PACK_GENERATED", out_dir, sha, f"{len(txns)} txns, Rs.{total:,.2f}; for human review; not submitted")
        c.commit(); cid = cur.lastrowid
    return {"complaint_id": cid, "dir": out_dir, "txt": txt, "csv": csvp, "pdf": pdfp, "pack_sha256": sha, "n": len(txns), "total_inr": total}

def simulate_submit(db, complaint_id, analyst, reporter="mock"):
    """Run a (mock) reporter against a stored pack. Real submission is intentionally unavailable."""
    if reporter not in REPORTERS: raise NotImplementedError("Only the mock reporter exists; file via 1930 or cybercrime.gov.in.")
    with closing(sqlite3.connect(db)) as c:
        row = c.execute("SELECT pack_sha256 FROM complaint WHERE id=?", (complaint_id,)).fetchone()
        if not row: raise KeyError(complaint_id)
        res = REPORTERS[reporter]().submit({"pack_sha256": row[0]})
        c.execute("UPDATE complaint SET status=?, ack_no=?, note=? WHERE id=?", ("MOCK_SIMULATED", res["ack_no"], res["note"], complaint_id))
        _custody(c, analyst, "COMPLAINT_MOCK_SUBMIT", note=f"complaint #{complaint_id}: {res['note']}"); c.commit()
    return res

def record_ack(db, complaint_id, ack_no, analyst):
    """After a PERSON files via 1930 / the portal, store the acknowledgement number they received."""
    ack_no = ack_no.strip()
    if not ack_no: raise ValueError("Enter the acknowledgement number.")
    with closing(sqlite3.connect(db)) as c:
        if not c.execute("SELECT 1 FROM complaint WHERE id=?", (complaint_id,)).fetchone(): raise KeyError(complaint_id)
        c.execute("UPDATE complaint SET status='FILED_MANUALLY', ack_no=?, note='Filed by a person via official channel' WHERE id=?", (ack_no, complaint_id))
        _custody(c, analyst, "COMPLAINT_ACK_RECORDED", note=f"complaint #{complaint_id} ack={ack_no} (filed manually by a person)"); c.commit()
