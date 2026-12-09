# Android UPI Forensic Artifact Analyzer (15-day MVP)

Parses UPI app databases + bank SMS from an extracted Android dump, correlates them,
flags anomalies, and exports a forensic report. Input is opened read-only and SHA-256
hashed before/after processing, with a chain-of-custody log.

## Run
    pip install -r requirements.txt
    python generate_synthetic.py            # fake dump with planted scenarios
    python analyzer.py --dump sample_dump --out output --analyst "Your Name"
    streamlit run app.py                    # dashboard

Outputs (in `output/`): `case.db` (SQLite case database), `report.html`, `timeline.csv`, `timeline.jsonl`, `custody_log.json`.

## Dump layout expected
`<dump>/data/data/<package>/databases/*.db` (same as an Android filesystem extraction).

## Parser plugins
`parse_phonepe` / `parse_gpay` in `analyzer.py` use SYNTHETIC schemas. For real apps,
inspect your own test device's DBs (DB Browser for SQLite), adapt the SQL, and register
the function in `APP_PARSERS`. Each plugin returns normalized records via `rec(...)`.

## Detection logic
- **Correlation:** UPI ref no. first, else amount + direction within a time window.
- **APP_ONLY - SMS missing:** possible SMS deletion. **SMS_ONLY:** possible app data clearing/record deletion.
- **Rules:** ODD_HOUR, BURST_SAME_PAYEE (>=3 payments to the *same* payee within 10 min; `burst_scope="any"` restores the old any-payee rule),
  NEW_PAYEE_LARGE, FREQUENT_VPA.
- **Risk score (0-100):** additive and transparent. Weights: NEW_PAYEE_LARGE 35, BURST 30, ODD_HOUR 15, FREQUENT_VPA 10,
  correlation gap (SMS_ONLY / APP_ONLY-SMS missing) 25, +10 if amount >= threshold and already scored. Capped at 100.
  Levels: HIGH >= 50, MEDIUM >= 25, LOW > 0. Edit `FLAG_WEIGHTS` / `CORR_WEIGHTS` in `analyzer.py`. The score ranks leads
  for an analyst; it is not a verdict.

## Limitations / future work
WAL & freelist deleted-record recovery, notification history, more apps (Paytm, BHIM),
ALEAPP plugin format, per-Android-version comparison. Findings need analyst validation.
Use only on devices you own or are authorized to examine.

## Scalability (v2)
Records are streamed into an indexed SQLite case database (`case.db`); correlation, timeline and
anomaly rules run as indexed SQL; exports stream row-by-row; the dashboard pages through SQL.

    python generate_synthetic.py --out big_dump --txns 1000000     # ~190 MB, 1M extra transactions
    python analyzer.py --dump big_dump --out output_big

Benchmark on the synthetic 1M-transaction dump (single laptop-class core): parse+load ~9 s, correlate ~4 s,
timeline ~2 s, anomaly rules ~12 s, **~27 s total**; page query 0.01 s, filtered page 0.1 s, text search ~1.4 s.
The v1 in-memory design needed ~16 s for just 20,000 records (O(n*m) matching).

Notes: bulk data is uniformly random, so rules such as ODD_HOUR/BURST flag a very large share of rows;
thresholds (`large`, `burst_n`, `burst_s`, `freq_n`) are parameters of `run_analysis` / `flag_anomalies_db`.
Reopen a finished case in the dashboard via "Load case" without re-analysing.

## Complaint preparation for 1930 / cybercrime.gov.in (human-in-the-loop)
Dashboard tab **Report to 1930 (review)** (module `complaint.py`). The tool NEVER files a complaint by itself.
1. Pick candidate transactions (HIGH/MEDIUM risk) with the checkboxes (max 50 per pack).
2. Enter who is preparing the pack, their role, an optional FIR/case reference, and confirm you are the victim or an authorised person.
3. A draft pack is created: `complaint_pack.pdf`, `complaint_pack.txt`, `transactions.csv` (date/time, amount, VPA, UPI ref, SMS cross-check, risk reasons, evidence hashes).
4. A person reviews it and files via helpline **1930** or https://cybercrime.gov.in, then records the acknowledgement number in the app.
5. Every step is written to the case custody log (`COMPLAINT_PACK_GENERATED`, `COMPLAINT_ACK_RECORDED`).

Why not automatic? Flags are leads and can be false positives, a wrong report can put an innocent person's funds on hold,
the CFCFRMS API is provided only to onboarded institutions (banks, financial intermediaries, police) by I4C/MHA, and the
complaint should come from the victim or an authorised investigator. `MockReporter` only simulates a submission for demos;
`NCRPReporter` is an intentionally empty placeholder.
