"""Self-contained HTML report. Every value is escaped because addresses come from uploaded files."""
from html import escape


def render_html(title: str, p: dict) -> str:
    s, ev = p["summary"], p["summary"].get("evaluation")
    row = lambda *c: "<tr>" + "".join(f"<td>{escape(str(x))}</td>" for x in c) + "</tr>"
    table = lambda head, rows: "<table><tr>" + "".join(f"<th>{escape(h)}</th>" for h in head) + "</tr>" + "".join(rows) + "</table>"
    ev_html = table(["Metric", "Value"], [row(k.replace("_", " "), "n/a" if ev[k] is None else f"{ev[k]:.4f}") for k in
                    ("precision", "recall", "macro_f1", "pr_auc", "fpr", "fnr")]) if ev else "<p>The file has no labels, so detection quality could not be measured.</p>"
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><title>{escape(title)}</title><style>
body{{font:15px/1.55 system-ui,sans-serif;max-width:860px;margin:40px auto;padding:0 20px;color:#16202b}}h1{{font-size:26px}}h2{{font-size:18px;margin-top:32px}}
table{{border-collapse:collapse;width:100%;font-size:13px}}th,td{{text-align:left;padding:6px 8px;border-bottom:1px solid #d5dbe1}}small{{color:#5a6875}}</style>
<h1>{escape(title)}</h1><p><small>GraphGuard AI. Run {p['run_id']}, {escape(p['created_at'])}</small></p>
<h2>Summary</h2><p>{s['malicious']:,} of {s['flows']:,} flows were classified as malicious. {s['anomalies']:,} were anomalous, which does not by itself mean they are attacks.</p>
<h2>Provenance</h2>{table(["Item", "Value"], [row(k.replace("_", " "), v) for k, v in p['provenance'].items()])}
<h2>Predicted classes</h2>{table(["Class", "Flows"], [row(k, f"{v:,}") for k, v in s['classes'].items()])}
<h2>Measured quality on this file</h2>{ev_html}
<h2>Highest-scoring flows</h2>{table(["Time", "Source", "Destination", "Port", "Class", "Probability", "Assessment"],
 [row(d['timestamp'], d['source_ip'], d['destination_ip'], d['destination_port'], d['predicted_class'], f"{d['probability']:.3f}", d['triage'].replace("_", " ")) for d in p['detections']])}
<h2>Limitations</h2><p>The models were trained on laboratory traffic (CIC-IDS2017). Confirm findings with independent evidence before acting. Probabilities were calibrated on validation data from the same testbed and may be wrong on other networks.</p></html>"""
