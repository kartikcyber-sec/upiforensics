"""Creates a SYNTHETIC Android dump (fake data) with planted forensic scenarios."""
import os, random, sqlite3, shutil, argparse
from datetime import datetime, timedelta, timezone
IST = timezone(timedelta(hours=5, minutes=30))
P = [("Ravi Kumar","ravi@ybl"),("Sharma Kirana","sharmakirana@okicici"),("Swiggy","swiggy@icici"),
     ("Anita Singh","anita@paytm"),("Metro Recharge","metro@upi"),("Neha","neha@oksbi")]

def bulk(pp, gp, sm, n, batch=50000):
    """Fast bulk generator for large-scale tests: n extra txns over a year, ~0.3% missing SMS."""
    payees = [(f"Payee {i}", f"payee{i}@ybl") for i in range(5000)]
    amts = [40, 120, 250, 480, 999, 1500, 2500, 7200]
    t0 = int(datetime(2026, 1, 1, tzinfo=IST).timestamp())
    P, G, S = [], [], []
    def flush():
        pp.executemany("INSERT INTO transactions(utr,amount_paise,ts_ms,type,payee_vpa,payee_name,status) VALUES(?,?,?,?,?,?,?)", P)
        gp.executemany("INSERT INTO payments VALUES(?,?,?,?,?,?,?)", G)
        sm.executemany("INSERT INTO sms(address,body,date,type) VALUES(?,?,?,1)", S); P.clear(); G.clear(); S.clear()
    for i in range(n):
        ts = t0 + random.randrange(365 * 86400); name, vpa = random.choice(payees); amt = random.choice(amts)
        ref = str(700000000000 + i); credit = random.random() < 0.1; ms = ts * 1000
        if random.random() < 0.5: P.append((ref, amt * 100, ms, "RECEIVE" if credit else "PAY", vpa, name, "SUCCESS"))
        else: G.append((ref, amt, ts, "RECEIVED" if credit else "SENT", vpa, name, "COMPLETE"))
        if random.random() > 0.003:
            st = datetime.fromtimestamp(ts + random.randint(5, 40), IST)
            body = (f"Rs.{amt:.2f} credited to A/c XX4821 on {st:%d-%m-%y} from VPA {vpa} (UPI Ref No {ref}). -DEMOBANK" if credit
                    else f"Rs.{amt:.2f} debited from A/c XX4821 on {st:%d-%m-%y} to VPA {vpa} (UPI Ref No {ref}). -DEMOBANK")
            S.append(("VM-DEMOBK", body, int(st.timestamp() * 1000)))
        if len(P) + len(G) >= batch: flush()
    flush()

def main(out, n_bulk=0):
    random.seed(7); shutil.rmtree(out, ignore_errors=True)
    base = os.path.join(out, "data", "data")
    for pkg in ("com.phonepe.app", "com.google.android.apps.nbu.paisa.user", "com.android.providers.telephony"):
        os.makedirs(os.path.join(base, pkg, "databases"))
    pp = sqlite3.connect(os.path.join(base, "com.phonepe.app/databases/phonepe.db"))
    pp.execute("CREATE TABLE transactions(id INTEGER PRIMARY KEY,utr TEXT,amount_paise INTEGER,ts_ms INTEGER,type TEXT,payee_vpa TEXT,payee_name TEXT,status TEXT)")
    gp = sqlite3.connect(os.path.join(base, "com.google.android.apps.nbu.paisa.user/databases/gpay.db"))
    gp.execute("CREATE TABLE payments(txn_id TEXT,amount REAL,created_s INTEGER,direction TEXT,cp_vpa TEXT,cp_name TEXT,state TEXT)")
    sm = sqlite3.connect(os.path.join(base, "com.android.providers.telephony/databases/mmssms.db"))
    sm.execute("CREATE TABLE sms(_id INTEGER PRIMARY KEY,address TEXT,body TEXT,date INTEGER,type INTEGER)")

    def add(app, t, amt, direction, name, vpa, ref=None, status="SUCCESS", app_rec=True, sms_rec=True):
        ref = ref or "".join(random.choice("0123456789") for _ in range(12)); ms = int(t.timestamp() * 1000)
        if app_rec:
            if app == "pp": pp.execute("INSERT INTO transactions(utr,amount_paise,ts_ms,type,payee_vpa,payee_name,status) VALUES(?,?,?,?,?,?,?)",
                                       (ref, int(amt*100), ms, "PAY" if direction=="D" else "RECEIVE", vpa, name, status))
            else: gp.execute("INSERT INTO payments VALUES(?,?,?,?,?,?,?)", (ref, amt, ms//1000, "SENT" if direction=="D" else "RECEIVED", vpa, name, "COMPLETE" if status=="SUCCESS" else "FAILED"))
        if sms_rec and status == "SUCCESS":
            st = t + timedelta(seconds=random.randint(5, 40))
            body = (f"Rs.{amt:.2f} debited from A/c XX4821 on {st:%d-%m-%y} to VPA {vpa} (UPI Ref No {ref}). -DEMOBANK" if direction == "D"
                    else f"Rs.{amt:.2f} credited to A/c XX4821 on {st:%d-%m-%y} from VPA {vpa} (UPI Ref No {ref}). -DEMOBANK")
            sm.execute("INSERT INTO sms(address,body,date,type) VALUES(?,?,?,1)", ("VM-DEMOBK", body, int(st.timestamp()*1000)))
    d0 = datetime(2026, 10, 1, tzinfo=IST)
    for day in range(18):                                   # routine activity
        for _ in range(random.randint(1, 2)):
            n, v = random.choice(P); t = d0 + timedelta(days=day, hours=random.randint(8, 21), minutes=random.randint(0, 59))
            add(random.choice(["pp", "gp"]), t, random.choice([40, 120, 250, 480, 999, 1500]), "D", n, v)
    add("pp", d0 + timedelta(days=3, hours=12), 3000, "C", "Anita Singh", "anita@paytm")
    add("gp", d0 + timedelta(days=5, hours=15), 2200, "D", "Metro Recharge", "metro@upi", status="FAILED")          # failed txn
    add("pp", d0 + timedelta(days=8, hours=11), 700, "D", "Ravi Kumar", "ravi@ybl", sms_rec=False)                  # SMS deleted
    add("gp", d0 + timedelta(days=11, hours=19), 1800, "D", "Sharma Kirana", "sharmakirana@okicici", sms_rec=False)  # SMS deleted
    add("pp", d0 + timedelta(days=9, hours=16), 5600, "D", "Unknown Merchant", "shop99@ybl", app_rec=False)          # app record deleted
    add("gp", d0 + timedelta(days=13, hours=14), 900, "D", "Neha", "neha@oksbi", app_rec=False)                      # app record deleted
    t = d0 + timedelta(days=15, hours=2, minutes=10)                                                                 # night burst, new payee, large
    for i, amt in enumerate([4000, 9500, 12000, 15000]):
        add("pp", t + timedelta(minutes=i*2), amt, "D", "QuickCash Ltd", "quickcash77@okaxis")
    if n_bulk: bulk(pp, gp, sm, n_bulk)
    for db in (pp, gp, sm): db.commit(); db.close()
    print("Synthetic dump written to", out)

if __name__ == "__main__":
    a = argparse.ArgumentParser(); a.add_argument("--out", default="sample_dump"); a.add_argument("--txns", type=int, default=0, help="extra bulk transactions")
    x = a.parse_args(); main(x.out, x.txns)
