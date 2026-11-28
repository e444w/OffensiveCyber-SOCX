import dash
from dash import dcc, html, Input, Output, dash_table, State, callback_context
import plotly.express as px
import plotly.graph_objects as go
import pandas as pd
import numpy as np
import hashlib
import random

# ====================== DATA ======================
np.random.seed(42)
random.seed(42)
n = 520

techniques = ["T1059.001", "T1003.001", "T1021.001", "T1486", "T1566.001", "T1055", "T1078", "T1047", "T1218.011", "T1036.005", "T1547.001", "T1053.005", "T1082", "T1016", "T1041"]
titles = ["PowerShell Execution", "LSASS Memory Access", "RDP Lateral Movement", "Ransomware Encryption Behavior", "Spearphishing Attachment", "Process Injection", "Valid Accounts Abuse", "WMI Remote Execution", "Rundll32 Proxy Execution", "Masquerading", "Registry Run Key Persistence", "Scheduled Task Creation", "System Information Discovery", "Network Share Discovery", "Exfiltration Over C2"]
tactics = ["Execution", "Credential Access", "Lateral Movement", "Impact", "Initial Access", "Defense Evasion", "Persistence", "Execution", "Defense Evasion", "Defense Evasion", "Persistence", "Execution", "Discovery", "Discovery", "Exfiltration"]

groups = {
    "Scattered Spider": "Identity-centric group known for social engineering, help-desk vishing, and MFA bypass techniques.",
    "LockBit Affiliate": "Ransomware affiliate ecosystem using living-off-the-land binaries and rapid encryption routines.",
    "APT29 (Cozy Bear)": "Highly sophisticated state-aligned actor with strong operational security and long-dwell techniques.",
    "FIN7": "Financially motivated group historically focused on payment card data and credential harvesting.",
    "Unknown / Unattributed": "Activity that has not been confidently linked to a known adversary cluster."
}

users = [f"corp\\user{i:02d}" for i in range(1, 24)] + ["corp\\admin", "corp\\svc_backup", "corp\\helpdesk", "local\\administrator"]
vulns = ["CVE-2024-21412 (Critical SmartScreen Bypass)", "CVE-2023-36884 (Office RCE)", "CVE-2024-38063 (Windows TCP/IP RCE)", "CVE-2023-23397 (Outlook Privilege Escalation)", "None", "None", "None", "None"]

def safe_hash():
    return hashlib.sha256(str(random.randint(10**12, 10**18)).encode()).hexdigest()

df = pd.DataFrame({
    "Timestamp": pd.date_range(end=pd.Timestamp.now(), periods=n, freq="12min"),
    "AlertTitle": np.random.choice(titles, n),
    "MitreTechnique": np.random.choice(techniques, n),
    "MitreTactic": np.random.choice(tactics, n),
    "Severity": np.random.choice(["Critical", "High", "Medium", "Low"], n, p=[0.07, 0.21, 0.43, 0.29]),
    "Host": np.random.choice([f"WKSTN-{i:03d}" for i in range(1, 36)], n),
    "User": np.random.choice(users, n),
    "Status": np.random.choice(["Open", "Investigating", "Resolved", "False Positive"], n, p=[0.16, 0.27, 0.41, 0.16]),
    "Process": np.random.choice(["powershell.exe", "cmd.exe", "rundll32.exe", "svchost.exe", "explorer.exe", "wscript.exe", "mshta.exe", "regsvr32.exe"], n),
    "ParentProcess": np.random.choice(["explorer.exe", "services.exe", "winlogon.exe", "svchost.exe", "cmd.exe", "powershell.exe"], n),
    "SrcIP": [f"10.{random.randint(1,40)}.{random.randint(0,255)}.{random.randint(1,254)}" for _ in range(n)],
    "DstIP": [f"172.16.{random.randint(1,30)}.{random.randint(1,254)}" for _ in range(n)],
    "Hash": [safe_hash() if random.random() > 0.38 else "N/A" for _ in range(n)],
    "IOC": np.random.choice(["Malicious SHA256", "Suspicious Domain", "Known C2 IP", "Phishing URL", "None"], n, p=[0.2, 0.18, 0.14, 0.13, 0.35]),
    "IOA": np.random.choice(["Abnormal PowerShell", "Credential Dumping Pattern", "Lateral Movement Sequence", "Ransomware Behavior", "Process Injection", "None"], n),
    "AdversaryGroup": np.random.choice(list(groups.keys()), n, p=[0.11, 0.17, 0.07, 0.13, 0.52]),
    "Vulnerability": np.random.choice(vulns, n),
    "FilePath": [f"C:\\Users\\{random.choice(users).split('\\\\')[-1]}\\AppData\\Local\\Temp\\payload{random.randint(100,999)}.exe" if random.random() > 0.55 else "N/A" for _ in range(n)],
})
df["GroupInfo"] = df["AdversaryGroup"].map(groups)

NEON = "#00d4ff"
RED = "#ff4d6d"
GOLD = "#ffb703"
DARK = "#0d1117"
CARD = "#161b22"
TEXT = "#e6edf3"
SIDEBAR = "#010409"
BORDER = "#30363d"

app = dash.Dash(__name__, suppress_callback_exceptions=True)
app.title = "AegisRaptor · XDR Console"

nav_items = [
    ("Triage Queue", "/"),
    ("Playbook", "/playbook"),
    ("Hosts", "/hosts"),
    ("Users", "/users"),
    ("Processes", "/processes"),
    ("Adversaries", "/adversaries"),
    ("Vulnerabilities", "/vulns"),
    ("Detections", "/detections"),
    ("MITRE Explorer", "/mitre"),
    ("Threat Intel", "/intel"),
    ("Process Tree", "/proctree"),
]

sidebar = html.Div([
    html.Div("AEGISRAPTOR", style={"color": NEON, "letterSpacing": "3px", "fontWeight": "700", "textAlign": "center", "fontSize": "16px", "marginBottom": "4px"}),
    html.Div("XDR CONSOLE", style={"color": "#8b949e", "textAlign": "center", "fontSize": "10px", "marginBottom": "28px", "letterSpacing": "1.5px"}),
    *[dcc.Link(name, href=path, style={"display": "block", "padding": "9px 14px", "color": TEXT, "textDecoration": "none", "fontSize": "13px"}) for name, path in nav_items]
], style={"position": "fixed", "top": 0, "left": 0, "bottom": 0, "width": "190px", "background": SIDEBAR, "padding": "18px 0", "borderRight": f"1px solid {BORDER}"})

def styled_table(data, columns, page_size=8, id=None):
    kwargs = dict(
        data=data.to_dict("records") if isinstance(data, pd.DataFrame) else data,
        columns=[{"name": c, "id": c} for c in columns],
        page_size=page_size,
        style_cell={"backgroundColor": CARD, "color": TEXT, "border": f"1px solid {BORDER}", "padding": "7px", "fontSize": "12px", "textAlign": "left"},
        style_header={"backgroundColor": "#0d1117", "color": NEON, "fontWeight": "600", "border": f"1px solid {BORDER}"},
        style_data_conditional=[{"if": {"filter_query": "{Severity} = Critical"}, "color": RED, "fontWeight": "600"}],
        filter_action="native",
        sort_action="native",
        style_table={"overflowX": "auto"},
    )
    if id is not None:
        kwargs["id"] = id
    return dash_table.DataTable(**kwargs)

def get_filtered(drill, severity=None, status=None):
    filtered = df.copy()
    if severity and severity != "All":
        filtered = filtered[filtered["Severity"] == severity]
    if status and status != "All":
        filtered = filtered[filtered["Status"] == status]
    if drill and isinstance(drill, dict) and drill.get("field") and drill.get("value"):
        filtered = filtered[filtered[drill["field"]] == drill["value"]]
    return filtered

# ====================== PAGES ======================
def triage_page():
    return html.Div([
        html.H1("DETECTION TRIAGE", style={"color": TEXT, "fontWeight": "500", "fontSize": "22px", "marginBottom": "4px"}),
        html.P("Click any Host, User, Hash, Process, Technique, SrcIP, or Adversary Group. State persists across pages.", style={"color": "#8b949e", "fontSize": "13px", "marginBottom": "16px"}),
        html.Div(id="kpi-row", style={"marginBottom": "16px"}),
        html.Div([
            html.Div([
                dcc.Dropdown(id="severity-filter", options=[{"label": s, "value": s} for s in ["All"] + sorted(df["Severity"].unique())], value="All", style={"marginBottom": "8px"}),
                dcc.Dropdown(id="status-filter", options=[{"label": s, "value": s} for s in ["All"] + sorted(df["Status"].unique())], value="All", style={"marginBottom": "8px"}),
                html.Button("CLEAR FILTERS", id="clear-all-btn", n_clicks=0, style={"background": CARD, "color": NEON, "border": f"1px solid {NEON}", "padding": "7px", "width": "100%", "cursor": "pointer", "fontSize": "12px"}),
                html.Div(id="filter-status", style={"marginTop": "10px", "color": NEON, "fontSize": "12px"})
            ], style={"width": "20%", "display": "inline-block", "verticalAlign": "top", "paddingRight": "12px"}),
            dcc.Graph(id="severity-pie", style={"width": "40%", "display": "inline-block"}),
            dcc.Graph(id="group-bar", style={"width": "40%", "display": "inline-block"}),
        ], style={"marginBottom": "8px"}),
        html.Div([
            dcc.Graph(id="volume-line", style={"width": "50%", "display": "inline-block"}),
            dcc.Graph(id="tactic-line", style={"width": "50%", "display": "inline-block"}),
        ]),
        html.H4("DETECTION QUEUE", style={"color": TEXT, "marginTop": "12px", "fontWeight": "500"}),
        dash_table.DataTable(
            id="alerts-table",
            columns=[{"name": c, "id": c} for c in ["Timestamp", "AlertTitle", "Severity", "MitreTechnique", "Host", "User", "Hash", "Process", "SrcIP", "AdversaryGroup", "Status"]],
            page_size=6,
            style_cell={"backgroundColor": CARD, "color": TEXT, "border": f"1px solid {BORDER}", "padding": "7px", "fontSize": "12px"},
            style_header={"backgroundColor": "#0d1117", "color": NEON, "fontWeight": "600"},
        ),
        html.Div(id="detail-panels", style={"marginTop": "20px"}),
    ])

def playbook_page():
    return html.Div([
        html.H1("DETECTION TRIAGE PLAYBOOK", style={"color": TEXT, "fontWeight": "500", "marginBottom": "8px"}),
        html.P("Operational reference for demonstrating Falcon-style endpoint detection and response workflows, investigation methodology, and high-quality documentation suitable for knowledge transfer and AI training annotation.", style={"color": "#8b949e", "marginBottom": "20px"}),
        html.Div([
            html.H3("1. Initial Detection Triage", style={"color": NEON}),
            html.P("Review the detection title, severity, associated MITRE ATT&CK technique and tactic, affected host, user context, and precise timestamp. Prioritize Critical and High severity items. Confirm the detection has not already been dispositioned. Note any linked hash, IP address, domain, or other indicator of compromise."),
            html.H3("2. Process and Execution Context", style={"color": NEON}),
            html.P("Examine the process name, parent process, command line (when available), and file path. Determine the origin of the activity (user-initiated, scheduled task, service, remote execution). Assess whether the observed behavior is expected for the host’s role and the user’s normal activity patterns. Review the process tree for unexpected parent-child relationships."),
            html.H3("3. User and Host Scoping", style={"color": NEON}),
            html.P("Identify other hosts where the same user account has authenticated or where the same hash or technique has been observed. Look for signs of lateral movement, credential reuse, or coordinated activity across multiple systems. Document the scope of affected assets early."),
            html.H3("4. Threat Intelligence Enrichment", style={"color": NEON}),
            html.P("Review any adversary group attribution. Cross-reference the technique, hash, or network indicators against known campaigns. Use group context to anticipate likely follow-on behaviors and to prioritize scoping efforts. Record the intelligence sources and confidence level."),
            html.H3("5. Classification", style={"color": NEON}),
            html.P("Classify the detection as True Positive, False Positive, or Benign. Base the decision on process context, user behavior, environmental baselines, and available intelligence. Document the specific evidence that supports the classification."),
            html.H3("6. Status Management", style={"color": NEON}),
            html.P("Update the detection status in a clear sequence: Open → Investigating → Resolved or False Positive. Ensure status changes are accompanied by a concise note explaining the rationale and any actions taken."),
            html.H3("7. Remediation and Mitigation", style={"color": NEON}),
            html.Ul([
                html.Li("Isolate the host when activity is confirmed malicious or presents high risk of further damage."),
                html.Li("Terminate the associated process and review the full process tree for additional malicious activity."),
                html.Li("Add related hashes, domains, and IP addresses to prevention policy block lists."),
                html.Li("Reset credentials or disable the user account if account compromise is suspected."),
                html.Li("Prioritize patching of any associated vulnerabilities on the impacted systems."),
                html.Li("Validate that containment actions were effective before closing the investigation."),
            ]),
            html.H3("8. Documentation Best Practices", style={"color": NEON}),
            html.P("Produce clear, precise notes that can stand alone for peer review, incident reporting, or AI training annotation. Include:"),
            html.Ul([
                html.Li("What was observed (process, hash, user, host, technique, time)."),
                html.Li("Why the activity is or is not considered malicious."),
                html.Li("Supporting evidence and any intelligence context."),
                html.Li("Actions taken and their outcome."),
                html.Li("Recommended next steps or residual risk."),
            ]),
            html.H3("9. Escalation Criteria", style={"color": NEON}),
            html.P("Escalate when activity appears coordinated across multiple hosts, involves high-value or sensitive systems, demonstrates persistence or lateral movement, or when analyst confidence is low but potential impact is high. Provide a concise summary of findings and the specific question or decision needed from the next tier."),
            html.H3("10. Continuous Improvement", style={"color": NEON}),
            html.P("After closure, note any detection logic improvements, exclusion recommendations, or environmental baselines that should be updated. High-quality annotations of both true positives and false positives improve future detection accuracy and support AI model training."),
        ], style={"background": CARD, "padding": "24px", "border": f"1px solid {BORDER}", "borderRadius": "6px", "lineHeight": "1.6"})
    ])

def hosts_page():
    summary = df.groupby("Host").agg(Alerts=("AlertTitle", "count"), Critical=("Severity", lambda x: (x == "Critical").sum()), Users=("User", "nunique")).reset_index().sort_values("Alerts", ascending=False)
    return html.Div([
        html.H1("HOSTS", style={"color": TEXT, "fontWeight": "500"}),
        html.P("Click a host to view its detections.", style={"color": "#8b949e"}),
        dash_table.DataTable(id="hosts-table", data=summary.to_dict("records"), columns=[{"name": c, "id": c} for c in summary.columns], page_size=12,
                             style_cell={"backgroundColor": CARD, "color": TEXT, "border": f"1px solid {BORDER}"}, style_header={"backgroundColor": "#0d1117", "color": NEON}),
        html.Div(id="hosts-detail", style={"marginTop": "16px"})
    ])

def users_page():
    summary = df.groupby("User").agg(Alerts=("AlertTitle", "count"), Hosts=("Host", "nunique")).reset_index().sort_values("Alerts", ascending=False)
    return html.Div([
        html.H1("USERS", style={"color": TEXT, "fontWeight": "500"}),
        dash_table.DataTable(id="users-table", data=summary.to_dict("records"), columns=[{"name": c, "id": c} for c in summary.columns], page_size=12,
                             style_cell={"backgroundColor": CARD, "color": TEXT, "border": f"1px solid {BORDER}"}, style_header={"backgroundColor": "#0d1117", "color": NEON}),
        html.Div(id="users-detail", style={"marginTop": "16px"})
    ])

def adversaries_page():
    summary = df.groupby("AdversaryGroup").agg(Alerts=("AlertTitle", "count"), Hosts=("Host", "nunique"), Techniques=("MitreTechnique", "nunique")).reset_index().sort_values("Alerts", ascending=False)
    cards = []
    for _, row in summary.iterrows():
        cards.append(html.Div([
            html.H4(row["AdversaryGroup"], style={"color": NEON, "margin": "0 0 6px 0"}),
            html.P(groups.get(row["AdversaryGroup"], ""), style={"fontSize": "13px", "color": "#8b949e", "margin": "0 0 8px 0"}),
            html.Div(f"{row['Alerts']} detections · {row['Hosts']} hosts · {row['Techniques']} techniques", style={"fontSize": "12px"})
        ], style={"background": CARD, "border": f"1px solid {BORDER}", "borderRadius": "6px", "padding": "14px", "marginBottom": "10px", "width": "48%", "display": "inline-block", "marginRight": "2%", "verticalAlign": "top"}))
    return html.Div([
        html.H1("ADVERSARIES", style={"color": TEXT, "fontWeight": "500"}),
        html.Div(cards),
        html.Div(id="adv-detail", style={"marginTop": "16px"}),
        dash_table.DataTable(id="adv-table", data=summary.to_dict("records"), columns=[{"name": c, "id": c} for c in summary.columns], page_size=8,
                             style_cell={"backgroundColor": CARD, "color": TEXT, "border": f"1px solid {BORDER}"}, style_header={"backgroundColor": "#0d1117", "color": NEON}),
    ])

def vulns_page():
    vdf = df[df["Vulnerability"] != "None"]
    summary = vdf.groupby("Vulnerability").agg(Count=("AlertTitle", "count"), Hosts=("Host", "nunique")).reset_index().sort_values("Count", ascending=False)
    return html.Div([
        html.H1("VULNERABILITIES", style={"color": TEXT, "fontWeight": "500"}),
        html.P("Click a vulnerability to see related detections and hosts.", style={"color": "#8b949e"}),
        dash_table.DataTable(id="vulns-table", data=summary.to_dict("records"), columns=[{"name": c, "id": c} for c in summary.columns], page_size=10,
                             style_cell={"backgroundColor": CARD, "color": TEXT, "border": f"1px solid {BORDER}"}, style_header={"backgroundColor": "#0d1117", "color": NEON}),
        html.Div(id="vulns-detail", style={"marginTop": "16px"})
    ])

def processes_page():
    return html.Div([html.H1("PROCESSES", style={"color": TEXT, "fontWeight": "500"}), styled_table(df, ["Timestamp", "Host", "User", "Process", "ParentProcess", "FilePath", "AlertTitle", "Severity"])])

def detections_page():
    return html.Div([html.H1("DETECTIONS", style={"color": TEXT, "fontWeight": "500"}), styled_table(df, ["Timestamp", "AlertTitle", "Severity", "MitreTechnique", "Host", "User", "Hash", "AdversaryGroup", "Status"], page_size=12)])

def mitre_page():
    summary = df.groupby(["MitreTechnique", "MitreTactic", "AlertTitle"]).size().reset_index(name="Count").sort_values("Count", ascending=False)
    return html.Div([
        html.H1("MITRE ATT&CK", style={"color": TEXT, "fontWeight": "500"}),
        html.P("Click a technique to see related detections and hosts.", style={"color": "#8b949e"}),
        dash_table.DataTable(id="mitre-table", data=summary.to_dict("records"), columns=[{"name": c, "id": c} for c in summary.columns], page_size=12,
                             style_cell={"backgroundColor": CARD, "color": TEXT, "border": f"1px solid {BORDER}"}, style_header={"backgroundColor": "#0d1117", "color": NEON}),
        html.Div(id="mitre-detail", style={"marginTop": "16px"})
    ])

def intel_page():
    ioc_summary = df["IOC"].value_counts().reset_index()
    ioc_summary.columns = ["IOC", "Count"]
    ioa_summary = df["IOA"].value_counts().reset_index()
    ioa_summary.columns = ["IOA", "Count"]
    return html.Div([
        html.H1("THREAT INTEL", style={"color": TEXT, "fontWeight": "500"}),
        html.H3("Indicators of Compromise (IOCs)", style={"color": NEON}),
        html.P("Click an IOC to see related detections.", style={"color": "#8b949e"}),
        dash_table.DataTable(id="ioc-table", data=ioc_summary.to_dict("records"), columns=[{"name": c, "id": c} for c in ioc_summary.columns], page_size=8,
                             style_cell={"backgroundColor": CARD, "color": TEXT, "border": f"1px solid {BORDER}"}, style_header={"backgroundColor": "#0d1117", "color": NEON}),
        html.Div(id="ioc-detail", style={"marginTop": "12px", "marginBottom": "20px"}),
        html.H3("Indicators of Attack (IOAs)", style={"color": NEON}),
        dash_table.DataTable(id="ioa-table", data=ioa_summary.to_dict("records"), columns=[{"name": c, "id": c} for c in ioa_summary.columns], page_size=8,
                             style_cell={"backgroundColor": CARD, "color": TEXT, "border": f"1px solid {BORDER}"}, style_header={"backgroundColor": "#0d1117", "color": NEON}),
        html.Div(id="ioa-detail", style={"marginTop": "12px"})
    ])

def proctree_page():
    return html.Div([
        html.H1("PROCESS TREE", style={"color": TEXT, "fontWeight": "500"}),
        html.P("Parent → child spawning context for the last drilled item.", style={"color": "#8b949e"}),
        html.Div(id="proctree-content")
    ])

# ====================== LAYOUT ======================
app.layout = html.Div([
    dcc.Location(id="url"),
    dcc.Store(id="drill-store", data={}),
    sidebar,
    html.Div(id="page-content", children=triage_page(), style={"marginLeft": "210px", "padding": "16px 24px"})
], style={"background": DARK, "color": TEXT, "minHeight": "100vh", "fontFamily": "-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"})

# ====================== CALLBACKS ======================
@app.callback(Output("page-content", "children"), Input("url", "pathname"))
def route(pathname):
    return {
        "/playbook": playbook_page(),
        "/hosts": hosts_page(),
        "/users": users_page(),
        "/adversaries": adversaries_page(),
        "/vulns": vulns_page(),
        "/processes": processes_page(),
        "/detections": detections_page(),
        "/mitre": mitre_page(),
        "/intel": intel_page(),
        "/proctree": proctree_page(),
    }.get(pathname, triage_page())

@app.callback(
    Output("drill-store", "data"),
    [Input("alerts-table", "active_cell"), Input("clear-all-btn", "n_clicks")],
    [State("alerts-table", "data"), State("drill-store", "data")],
    prevent_initial_call=True
)
def handle_drill(active_cell, clear_clicks, table_data, current):
    ctx = callback_context
    if not ctx.triggered:
        return current or {}
    trigger = ctx.triggered[0]["prop_id"].split(".")[0]
    if trigger == "clear-all-btn":
        return {}
    if trigger == "alerts-table" and active_cell and table_data:
        col = active_cell["column_id"]
        val = table_data[active_cell["row"]].get(col)
        if col in ["Host", "User", "Hash", "Process", "MitreTechnique", "SrcIP", "AdversaryGroup"] and val and str(val) not in ["N/A", "None", ""]:
            return {"field": col, "value": val}
    return current or {}

@app.callback(
    [Output("kpi-row", "children"), Output("severity-pie", "figure"), Output("group-bar", "figure"),
     Output("volume-line", "figure"), Output("tactic-line", "figure"), Output("alerts-table", "data"),
     Output("filter-status", "children"), Output("detail-panels", "children")],
    [Input("severity-filter", "value"), Input("status-filter", "value"), Input("drill-store", "data")],
    prevent_initial_call=True
)
def update_dashboard(severity, status, drill):
    filtered = get_filtered(drill, severity, status)
    status_text = "All detections"
    if drill and isinstance(drill, dict) and drill.get("field"):
        status_text = f"{drill['field']}: {str(drill['value'])[:36]}"

    total = len(filtered)
    crit = len(filtered[filtered["Severity"].isin(["Critical", "High"])])
    open_c = len(filtered[filtered["Status"].isin(["Open", "Investigating"])])

    kpis = html.Div([
        html.Div([html.Div("TOTAL DETECTIONS", style={"fontSize": "11px", "color": "#8b949e"}), html.H1(total, style={"color": TEXT, "margin": "4px 0", "fontSize": "32px", "fontWeight": "400"})],
                 style={"display": "inline-block", "width": "22%", "background": CARD, "border": f"1px solid {BORDER}", "borderRadius": "6px", "padding": "14px", "margin": "0 1%", "textAlign": "center"}),
        html.Div([html.Div("CRITICAL / HIGH", style={"fontSize": "11px", "color": "#8b949e"}), html.H1(crit, style={"color": RED, "margin": "4px 0", "fontSize": "32px", "fontWeight": "400"})],
                 style={"display": "inline-block", "width": "22%", "background": CARD, "border": f"1px solid {BORDER}", "borderRadius": "6px", "padding": "14px", "margin": "0 1%", "textAlign": "center"}),
        html.Div([html.Div("OPEN", style={"fontSize": "11px", "color": "#8b949e"}), html.H1(open_c, style={"color": GOLD, "margin": "4px 0", "fontSize": "32px", "fontWeight": "400"})],
                 style={"display": "inline-block", "width": "22%", "background": CARD, "border": f"1px solid {BORDER}", "borderRadius": "6px", "padding": "14px", "margin": "0 1%", "textAlign": "center"}),
    ])

    pie = px.pie(filtered, names="Severity", hole=0.55) if not filtered.empty else go.Figure()
    pie.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color=TEXT, title_font_color=TEXT, showlegend=True, margin=dict(t=30, b=10))
    gbar = px.bar(filtered["AdversaryGroup"].value_counts().reset_index(), x="AdversaryGroup", y="count") if not filtered.empty else go.Figure()
    gbar.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color=TEXT, title_font_color=TEXT, margin=dict(t=30, b=10))
    vline = px.line(filtered.set_index("Timestamp").resample("1h").size().reset_index(name="count"), x="Timestamp", y="count") if not filtered.empty else go.Figure()
    vline.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color=TEXT, title_font_color=TEXT, margin=dict(t=30, b=10))
    tline = px.line(filtered.groupby([pd.Grouper(key="Timestamp", freq="2h"), "MitreTactic"]).size().reset_index(name="count"), x="Timestamp", y="count", color="MitreTactic") if not filtered.empty else go.Figure()
    tline.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color=TEXT, title_font_color=TEXT, margin=dict(t=30, b=10))

    panels = []
    if drill and isinstance(drill, dict) and drill.get("value") and not filtered.empty:
        panels = [
            html.H3(f"{drill['field'].upper()}: {drill['value']}", style={"color": NEON, "marginTop": "0"}),
            html.P(f"{len(filtered)} detections · {filtered['Host'].nunique()} hosts", style={"color": "#8b949e"}),
            html.H4("Process Tree", style={"color": RED}),
            html.Div([html.Div(f"{r['ParentProcess']}  →  {r['Process']}     {r['Host']}     {r['User']}     {r['AlertTitle']}", style={"padding": "4px 0", "fontFamily": "monospace", "fontSize": "12px"}) for _, r in filtered.head(8).iterrows()],
                     style={"background": "#0d1117", "padding": "12px", "borderRadius": "4px", "border": f"1px solid {BORDER}"}),
            html.H4("Threat Intelligence", style={"color": NEON, "marginTop": "14px"}),
            html.P(filtered["GroupInfo"].iloc[0] if filtered["AdversaryGroup"].nunique() == 1 else "Multiple groups"),
            html.H4("Remediation", style={"color": GOLD, "marginTop": "14px"}),
            html.Ul([html.Li("Isolate host if confirmed malicious."), html.Li("Terminate process and review tree."), html.Li("Block related hashes and IPs."), html.Li("Document findings and rationale.")])
        ]
    detail = html.Div(panels, style={"background": CARD, "padding": "16px", "border": f"1px solid {BORDER}", "borderRadius": "6px"}) if panels else html.P("Click a field in the queue to drill down.", style={"color": "#8b949e"})
    return kpis, pie, gbar, vline, tline, filtered.to_dict("records"), status_text, detail

@app.callback(Output("proctree-content", "children"), Input("drill-store", "data"))
def update_proctree(drill):
    filtered = get_filtered(drill)
    if filtered.empty or not drill or not drill.get("value"):
        return html.P("Drill into an item on the Triage Queue first.", style={"color": "#8b949e"})
    lines = [html.Div(f"{r['ParentProcess']}  →  {r['Process']}     {r['Host']}     {r['User']}     {r['AlertTitle']}     {r['Severity']}", style={"padding": "5px 0", "fontFamily": "monospace", "fontSize": "12px"}) for _, r in filtered.head(12).iterrows()]
    return html.Div([
        html.H3(f"{drill['field']}: {drill['value']}", style={"color": NEON}),
        html.Div(lines, style={"background": CARD, "padding": "14px", "border": f"1px solid {BORDER}", "borderRadius": "6px"})
    ])

@app.callback(Output("hosts-detail", "children"), Input("hosts-table", "active_cell"), State("hosts-table", "data"), prevent_initial_call=True)
def host_click(cell, data):
    if not cell or not data: return ""
    host = data[cell["row"]]["Host"]
    sub = df[df["Host"] == host]
    return html.Div([html.H4(f"Detections on {host}", style={"color": NEON}), styled_table(sub, ["Timestamp", "AlertTitle", "Severity", "User", "Process", "Status"], page_size=6)])

@app.callback(Output("users-detail", "children"), Input("users-table", "active_cell"), State("users-table", "data"), prevent_initial_call=True)
def user_click(cell, data):
    if not cell or not data: return ""
    user = data[cell["row"]]["User"]
    sub = df[df["User"] == user]
    return html.Div([html.H4(f"Activity for {user}", style={"color": NEON}), styled_table(sub, ["Timestamp", "Host", "AlertTitle", "Severity", "Process"], page_size=6)])

@app.callback(Output("adv-detail", "children"), Input("adv-table", "active_cell"), State("adv-table", "data"), prevent_initial_call=True)
def adv_click(cell, data):
    if not cell or not data: return ""
    group = data[cell["row"]]["AdversaryGroup"]
    sub = df[df["AdversaryGroup"] == group]
    return html.Div([
        html.H4(group, style={"color": NEON}),
        html.P(groups.get(group, "")),
        html.P(f"Impacted hosts: {', '.join(sub['Host'].unique()[:10])}"),
        styled_table(sub, ["Timestamp", "Host", "AlertTitle", "Severity", "MitreTechnique", "Status"], page_size=6)
    ])

@app.callback(Output("vulns-detail", "children"), Input("vulns-table", "active_cell"), State("vulns-table", "data"), prevent_initial_call=True)
def vuln_click(cell, data):
    if not cell or not data: return ""
    vuln = data[cell["row"]]["Vulnerability"]
    sub = df[df["Vulnerability"] == vuln]
    return html.Div([
        html.H4(vuln, style={"color": NEON}),
        html.P(f"{len(sub)} detections across {sub['Host'].nunique()} hosts"),
        styled_table(sub, ["Timestamp", "Host", "AlertTitle", "Severity", "User", "Status"], page_size=6)
    ])

@app.callback(Output("mitre-detail", "children"), Input("mitre-table", "active_cell"), State("mitre-table", "data"), prevent_initial_call=True)
def mitre_click(cell, data):
    if not cell or not data: return ""
    tech = data[cell["row"]]["MitreTechnique"]
    sub = df[df["MitreTechnique"] == tech]
    return html.Div([
        html.H4(f"{tech} — {data[cell['row']]['AlertTitle']}", style={"color": NEON}),
        html.P(f"Tactic: {data[cell['row']]['MitreTactic']} · {len(sub)} detections · {sub['Host'].nunique()} hosts"),
        styled_table(sub, ["Timestamp", "Host", "User", "AlertTitle", "Severity", "Status"], page_size=6)
    ])

@app.callback(Output("ioc-detail", "children"), Input("ioc-table", "active_cell"), State("ioc-table", "data"), prevent_initial_call=True)
def ioc_click(cell, data):
    if not cell or not data: return ""
    ioc = data[cell["row"]]["IOC"]
    sub = df[df["IOC"] == ioc]
    return html.Div([
        html.H4(f"IOC: {ioc}", style={"color": NEON}),
        html.P(f"{len(sub)} related detections"),
        styled_table(sub, ["Timestamp", "Host", "AlertTitle", "Severity", "Hash", "Status"], page_size=6)
    ])

@app.callback(Output("ioa-detail", "children"), Input("ioa-table", "active_cell"), State("ioa-table", "data"), prevent_initial_call=True)
def ioa_click(cell, data):
    if not cell or not data: return ""
    ioa = data[cell["row"]]["IOA"]
    sub = df[df["IOA"] == ioa]
    return html.Div([
        html.H4(f"IOA: {ioa}", style={"color": NEON}),
        html.P(f"{len(sub)} related detections"),
        styled_table(sub, ["Timestamp", "Host", "AlertTitle", "Severity", "Process", "Status"], page_size=6)
    ])

if __name__ == "__main__":
    app.run(debug=True, port=8050)