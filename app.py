"""Streamlit dashboard (scalable):  streamlit run app.py
Reads the SQLite case database with paginated, indexed SQL - never loads the full timeline into memory."""
import os, pandas as pd, plotly.express as px, streamlit as st
import complaint as C
from analyzer import run_analysis, load_case, query_timeline, sql, html_report, export

st.set_page_config(page_title="UPI Forensic Analyzer", layout="wide")
st.title("Android UPI Forensic Artifact Analyzer")
with st.sidebar:
    st.subheader("New analysis")
    dump = st.text_input("Extracted dump folder", "sample_dump")
    analyst = st.text_input("Analyst name", "analyst")
    window = st.slider("Fuzzy match window (s)", 30, 900, 300, 30)
    out = st.text_input("Case output folder", "output")
    if st.button("Run analysis", type="primary"):
        try:
            with st.spinner("Parsing, correlating, flagging..."):
                res = run_analysis(dump, analyst, window, os.path.join(out, "case.db"), progress=lambda m: None)
                export(res, out); st.session_state.res = res
        except Exception as ex: st.error(f"Failed: {ex}")
    st.subheader("Open existing case")
    case = st.text_input("Case database (.db)", "output/case.db")
    if st.button("Load case"):
        try: st.session_state.res = load_case(case)
        except Exception as ex: st.error(f"Failed: {ex}")
res = st.session_state.get("res")
if not res: st.info("Run `python generate_synthetic.py`, then run an analysis, or load an existing case database."); st.stop()
db, s = res["db"], res["summary"]
st.caption(f"Case: {db} · analyst {res['analyst']} · built in {res['elapsed_s']}s")
for col, (k, v) in zip(st.columns(8), [("Transactions", f"{s['transactions']:,}"), ("Matched", f"{s['matched']:,}"),
        ("App-only (SMS missing)", f"{s['app_only_missing_sms']:,}"), ("SMS-only", f"{s['sms_only']:,}"),
        ("Flagged", f"{s['flagged']:,}"), ("High risk", f"{s['high_risk']:,}"), ("Medium risk", f"{s['medium_risk']:,}"), ("Integrity", "OK" if res["integrity_ok"] else "FAILED")]): col.metric(k, v)

t1, t2, t3, t4, t5 = st.tabs(["Timeline", "Charts", "Apps & evidence", "Custody log", "Report to 1930 (review)"])
with t1:
    labels = [r[0] for r in sql(db, "SELECT DISTINCT correlation FROM timeline ORDER BY 1")]
    f1, f2, f3 = st.columns([3, 2, 2])
    corr = f1.multiselect("Correlation", labels, default=labels)
    levels = f2.multiselect("Risk level", ["HIGH", "MEDIUM", "LOW", "NONE"], default=["HIGH", "MEDIUM", "LOW", "NONE"])
    q = f3.text_input("Search VPA / name / ref")
    g1, g2, g3 = st.columns([1, 1, 1])
    only_flag = g1.checkbox("Flags / gaps only"); by_risk = g2.checkbox("Sort by risk (highest first)", value=True)
    size = g3.selectbox("Rows/page", [100, 200, 500, 1000], 1)
    _, total = query_timeline(db, corr, only_flag, q, limit=1, levels=levels)
    pages = max(1, -(-total // size)); page = st.number_input(f"Page (of {pages:,})", 1, pages, 1)
    rows, _ = query_timeline(db, corr, only_flag, q, limit=size, offset=(page - 1) * size, levels=levels, by_risk=by_risk)
    st.write(f"{total:,} matching rows")
    df = pd.DataFrame(rows)
    if not df.empty: df = df[["risk", "risk_level"] + [c for c in df.columns if c not in ("risk", "risk_level")]]
    st.dataframe(df, width="stretch", hide_index=True)
with t2:
    daily = pd.DataFrame(sql(db, "SELECT substr(time,1,10) d, correlation, COUNT(*), SUM(amount) FROM timeline GROUP BY d, correlation"),
                         columns=["day", "correlation", "count", "amount"])
    st.plotly_chart(px.bar(daily, x="day", y="count", color="correlation", title="Transactions per day (aggregated in SQL)"), width="stretch")
    top = pd.DataFrame(sql(db, "SELECT vpa, COUNT(*), SUM(amount) FROM timeline WHERE direction='DEBIT' AND vpa!='' GROUP BY vpa ORDER BY 3 DESC LIMIT 15"),
                       columns=["vpa", "count", "total_debit"])
    st.plotly_chart(px.bar(top, x="vpa", y="total_debit", title="Top payees by total debit"), width="stretch")
    lv = pd.DataFrame(sql(db, "SELECT risk_level, COUNT(*) FROM timeline GROUP BY 1"), columns=["risk_level", "count"])
    st.plotly_chart(px.bar(lv, x="risk_level", y="count", title="Transactions by risk level",
                           category_orders={"risk_level": ["HIGH", "MEDIUM", "LOW", "NONE"]}), width="stretch")
    pts = pd.DataFrame(sql(db, "SELECT time, amount, risk, risk_level, vpa, flags FROM timeline WHERE risk > 0 ORDER BY risk DESC, amount DESC LIMIT 2000"),
                       columns=["time", "amount", "risk", "risk_level", "vpa", "flags"])
    st.plotly_chart(px.scatter(pts, x="time", y="amount", color="risk_level", size="risk", hover_data=["vpa", "flags"],
                               title="Scored transactions (top 2,000 by risk)"), width="stretch")
with t3:
    st.dataframe(pd.DataFrame(res["apps"]), hide_index=True)
    st.dataframe(pd.DataFrame(res["hashes"].items(), columns=["file", "sha256"]), hide_index=True, width="stretch")
with t4: st.dataframe(pd.DataFrame(res["custody"]), hide_index=True, width="stretch")
with t5:
    st.warning("This tool never files a complaint by itself. It prepares a DRAFT pack for a person (the victim or an authorised "
               "investigator) to review and submit via the official channel. Flags are leads, not proof - a wrong report can put an "
               "innocent person's funds on hold.")
    lv = st.multiselect("Candidate risk levels", ["HIGH", "MEDIUM"], default=["HIGH"])
    cand, n_cand = query_timeline(db, levels=lv, by_risk=True, limit=200) if lv else ([], 0)
    if not cand: st.info("No transactions at the chosen risk levels.")
    else:
        df = pd.DataFrame(cand); df.insert(0, "report", False)
        view = df[["report", "id", "risk", "risk_level", "time", "direction", "amount", "vpa", "name", "ref", "correlation", "flags"]]
        edited = st.data_editor(view, hide_index=True, width="stretch", key="cand_editor",
                                disabled=[c for c in view.columns if c != "report"])
        ids = edited.loc[edited["report"], "id"].tolist()
        st.caption(f"{len(ids)} selected (max {C.MAX_TXNS} per pack) · showing top {len(cand)} of {n_cand:,} by risk")
        a1, a2, a3 = st.columns(3)
        who = a1.text_input("Prepared by", res["analyst"], key="rep_who")
        role = a2.selectbox("Your role", C.ROLES)
        case_ref = a3.text_input("Case / FIR reference (optional)")
        ok = st.checkbox("I am the victim or an authorised person, and I have verified these transactions.")
        if st.button("Generate complaint pack (draft)", disabled=not ids):
            try: st.session_state.pack = C.build_pack(db, ids, who, role, case_ref, confirmed=ok)
            except Exception as ex: st.error(str(ex))
    pk = st.session_state.get("pack")
    if pk:
        st.success(f"Pack #{pk['complaint_id']} created: {pk['n']} transaction(s), Rs. {pk['total_inr']:,.2f} debited. Saved in {pk['dir']}")
        d1, d2, d3 = st.columns(3)
        for col, key, mime, label in [(d1, "txt", "text/plain", "Download text"), (d2, "csv", "text/csv", "Download CSV"), (d3, "pdf", "application/pdf", "Download PDF")]:
            if pk.get(key): col.download_button(label, open(pk[key], "rb").read(), os.path.basename(pk[key]), mime)
        st.markdown(f"**Next:** if money was lost, act now - call **{C.HELPLINE}** and/or file at the official portal, tell your bank, and keep the acknowledgement number.")
        st.link_button("Open cybercrime.gov.in", C.PORTAL_URL)
        m1, m2 = st.columns(2)
        with m1:
            if st.button("Simulate submission (demo only - sends nothing)"):
                st.info(C.simulate_submit(db, pk["complaint_id"], who)["note"])
        with m2:
            ack = st.text_input("Acknowledgement number received after filing manually")
            if st.button("Record acknowledgement number"):
                try: C.record_ack(db, pk["complaint_id"], ack, who); st.success("Recorded in the custody log.")
                except Exception as ex: st.error(str(ex))
    st.subheader("Complaint packs for this case")
    st.dataframe(pd.DataFrame(C.list_complaints(db)), hide_index=True, width="stretch")
st.download_button("Download HTML report", html_report(res), "report.html", "text/html")
st.caption("Full timeline export (CSV/JSONL) is written to the case folder on every run.")
