import dash
from dash import dcc, html, Input, Output, dash_table, State, callback_context
import plotly.express as px
import plotly.graph_objects as go
import pandas as pd
import numpy as np
import hashlib
import random

# ====================== DATA GENERATION ======================
np.random.seed(42)
random.seed(42)
n = 480

techniques = [
    "T1059.001", "T1003.001", "T1021.001", "T1486", "T1566.001",
    "T1055", "T1078", "T1047", "T1218.011", "T1036.005",
    "T1547.001", "T1053.005", "T1082", "T1016", "T1041"
]
titles = [
    "PowerShell Execution", "LSASS Memory Access", "RDP Lateral Movement",
    "Ransomware Encryption Behavior", "Spearphishing Attachment",
    "Process Injection", "Valid Accounts Abuse", "WMI Remote Execution",
    "Rundll32 Proxy Execution", "Masquerading", "Registry Run Key Persistence",
    "Scheduled Task Creation", "System Information Discovery", "Network Share Discovery",
    "Exfiltration Over C2"
]
tactics = [
    "Execution", "Credential Access", "Lateral Movement", "Impact", "Initial Access",
    "Defense Evasion", "Persistence", "Execution", "Defense Evasion", "Defense Evasion",
    "Persistence", "Execution", "Discovery", "Discovery", "Exfiltration"
]

groups = {
    "Scattered Spider": "Identity-centric group known for social engineering, help-desk vishing, and MFA bypass techniques.",
    "LockBit Affiliate": "Ransomware affiliate ecosystem using living-off-the-land binaries and rapid encryption routines.",
    "APT29 (Cozy Bear)": "Highly sophisticated state-aligned actor with strong operational security and long-dwell techniques.",
    "FIN7": "Financially motivated group historically focused on payment card data and credential harvesting.",
    "Unknown / Unattributed": "Activity that has not been confidently linked to a known adversary cluster."
}

users = [f"corp\\user{i:02d}" for i in range(1, 22)] + ["corp\\admin", "corp\\svc_backup", "corp\\helpdesk", "local\\administrator"]
vulns = [
    "CVE-2024-21412 (Critical SmartScreen Bypass)",
    "CVE-2023-36884 (Office RCE)",
    "CVE-2024-38063 (Windows TCP/IP RCE)",
    "CVE-2023-23397 (Outlook Privilege Escalation)",
    "None", "None", "None", "None"
]

def safe_hash():
    return hashlib.sha256(str(random.randint(10**12, 10**18)).encode()).hexdigest()

df = pd.DataFrame({
    "Timestamp": pd.date_range(end=pd.Timestamp.now(), periods=n, freq="15min"),
    "AlertTitle": np.random.choice(titles, n),
    "MitreTechnique": np.random.choice(techniques, n),
    "MitreTactic": np.random.choice(tactics, n),
    "Severity": np.random.choice(["Critical", "High", "Medium", "Low"], n, p=[0.07, 0.21, 0.43, 0.29]),
    "Host": np.random.choice([f"WKSTN-{i:03d}" for i in range(1, 32)], n),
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
    "FilePath": [f"C:\\Users\\{random.choice(users).split('\\\\')[-1]}\\AppData\\Local\\Temp\\payload{random.randint(100,999)}.exe" if random.random() > 0.6 else "N/A" for _ in range(n)],
})
df["GroupInfo"] = df["AdversaryGroup"].map(groups)
df["PriorityScore"] = df["Severity"].map({"Critical": 4, "High": 3, "Medium": 2, "Low": 1})

# ====================== THEME ======================
NEON = "#00f0ff"
RED = "#ff2a6d"
GOLD = "#ffd700"
DARK = "#0a0e17"
CARD = "#121826"
TEXT = "#e0e6ed"
SIDEBAR = "#0d1420"

app = dash.Dash(__name__, suppress_callback_exceptions=True)
app.title = "AegisRaptor · Advanced XDR Console"

# ====================== SIDEBAR ======================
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
]

sidebar = html.Div([
    html.Div("AEGISRAPTOR", style={"color": NEON, "letterSpacing": "4px", "fontWeight": "600", "textAlign": "center", "fontSize": "18px", "marginBottom": "8px"}),
    html.Div("XDR CONSOLE", style={"color": "#7a8ca3", "textAlign": "center", "fontSize": "11px", "marginBottom": "25px", "letterSpacing": "2px"}),
    *[dcc.Link(name, href=path, style={"display": "block", "padding": "10px 16px", "color": TEXT, "textDecoration": "none", "fontSize": "13px"})
      for name, path in nav_items]
], style={"position": "fixed", "top": 0, "left": 0, "bottom": 0, "width": "200px", "background": SIDEBAR, "padding": "20px 0", "borderRight": f"1px solid {NEON}33", "overflowY": "auto"})

def styled_table(data, columns, page_size=8, id=None):
    kwargs = dict(
        data=data.to_dict("records") if isinstance(data, pd.DataFrame) else data,
        columns=[{"name": c, "id": c} for c in columns],
        page_size=page_size,
        style_cell={"backgroundColor": CARD, "color": TEXT, "border": "1px solid #1e2a3a", "padding": "6px", "fontSize": "11px", "textAlign": "left", "minWidth": "80px"},
        style_header={"backgroundColor": "#0d1420", "color": NEON, "fontWeight": "600", "border": "1px solid #1e2a3a"},
        style_data_conditional=[
            {"if": {"filter_query": "{Severity} = Critical"}, "color": RED, "fontWeight": "600"},
            {"if": {"filter_query": "{Severity} = High"}, "color": "#ff8c42"},
        ],
        filter_action="native",
        sort_action="native",
        style_table={"overflowX": "auto"},
    )
    if id is not None:
        kwargs["id"] = id
    return dash_table.DataTable(**kwargs)

# ====================== PAGES ======================
def triage_page():
    return html.Div([
        html.H1("AEGISRAPTOR DETECTION TRIAGE", style={"color": NEON, "letterSpacing": "2px", "marginBottom": "4px"}),
        html.P("Click any Host, User, Hash, Process, Technique, SrcIP, or Adversary Group in the queue to drill down.", style={"color": "#7a8ca3", "marginBottom": "12px"}),
        html.Div(id="kpi-row"),
        html.Div([
            html.Div([
                dcc.Dropdown(id="severity-filter", options=[{"label": s, "value": s} for s in ["All"] + sorted(df["Severity"].unique())], value="All", style={"marginBottom": "6px"}),
                dcc.Dropdown(id="status-filter", options=[{"label": s, "value": s} for s in ["All"] + sorted(df["Status"].unique())], value="All", style={"marginBottom": "6px"}),
                html.Button("CLEAR ALL FILTERS", id="clear-all-btn", n_clicks=0,
                            style={"background": CARD, "color": NEON, "border": f"1px solid {NEON}", "padding": "8px", "width": "100%", "cursor": "pointer", "fontSize": "12px"}),
                html.Div(id="filter-status", style={"marginTop": "10px", "color": NEON, "fontSize": "12px", "minHeight": "20px"})
            ], style={"width": "22%", "display": "inline-block", "verticalAlign": "top", "paddingRight": "10px"}),
            dcc.Graph(id="severity-pie", style={"width": "38%", "display": "inline-block"}),
            dcc.Graph(id="group-bar", style={"width": "38%", "display": "inline-block"}),
        ], style={"marginBottom": "8px"}),
        html.Div([
            dcc.Graph(id="volume-line", style={"width": "50%", "display": "inline-block"}),
            dcc.Graph(id="tactic-line", style={"width": "50%", "display": "inline-block"}),
        ]),
        html.H4("LIVE DETECTION QUEUE — click any key field", style={"color": NEON, "marginTop": "8px"}),
        dash_table.DataTable(
            id="alerts-table",
            columns=[{"name": c, "id": c} for c in ["Timestamp", "AlertTitle", "Severity", "MitreTechnique", "Host", "User", "Hash", "Process", "SrcIP", "AdversaryGroup", "Status"]],
            page_size=6,
            style_cell={"backgroundColor": CARD, "color": TEXT, "border": "1px solid #1e2a3a", "padding": "6px", "fontSize": "11px"},
            style_header={"backgroundColor": "#0d1420", "color": NEON, "fontWeight": "600"},
            style_data_conditional=[
                {"if": {"filter_query": "{Severity} = Critical"}, "color": RED},
                {"if": {"filter_query": "{Severity} = High"}, "color": "#ff8c42"},
            ],
        ),
        html.Div(id="detail-panels", style={"marginTop": "22px"}),
        dcc.Store(id="drill-store", data={})
    ])

def playbook_page():
    return html.Div([
        html.H1("DETECTION TRIAGE PLAYBOOK", style={"color": NEON}),
        html.P("Structured guidance aligned to enterprise EDR / XDR operational practices.", style={"color": "#7a8ca3", "marginBottom": "20px"}),
        html.Div([
            html.H3("1. Initial Detection Review", style={"color": NEON}),
            html.P("Confirm severity, detection title, MITRE technique and tactic, affected host, user context, and timestamp. Prioritize Critical and High severity items. Note any associated hash, IP, or IOC."),
            html.H3("2. Process and User Context", style={"color": NEON}),
            html.P("Examine the process name, parent process, and file path. Determine whether the activity is expected for that user role and host. Check other hosts where the same user or hash has appeared."),
            html.H3("3. Threat Intelligence Enrichment", style={"color": NEON}),
            html.P("Review adversary group attribution (if present), related TTPs, and IOC reputation. Use group context to guide scoping and expected follow-on activity."),
            html.H3("4. Classification and Status Management", style={"color": NEON}),
            html.P("Classify as True Positive, False Positive, or Benign. Update status from Open → Investigating → Resolved or False Positive. Record a clear rationale."),
            html.H3("5. Remediation and Mitigation", style={"color": NEON}),
            html.Ul([
                html.Li("Isolate the host when activity is confirmed malicious or high-risk."),
                html.Li("Terminate the associated process and review the full process tree."),
                html.Li("Block related hashes, domains, and IP addresses in prevention policies."),
                html.Li("Reset credentials or disable the user account if compromise is suspected."),
                html.Li("Apply patches for any related vulnerabilities on affected systems."),
            ]),
            html.H3("6. Documentation Best Practices", style={"color": NEON}),
            html.P("Document observed behavior, supporting evidence (process, hash, user, host, technique), classification rationale, actions taken, and any scoping results. Use precise language suitable for peer review, incident reports, or AI training annotation."),
            html.H3("7. Escalation Criteria", style={"color": NEON}),
            html.P("Escalate when activity appears coordinated across multiple hosts, involves high-value systems, shows persistence or lateral movement, or when confidence is low but potential impact is high."),
        ], style={"background": CARD, "padding": "24px", "borderLeft": f"4px solid {NEON}"})
    ])

def hosts_page():
    summary = df.groupby("Host").agg(
        Alerts=("AlertTitle", "count"),
        Critical=("Severity", lambda x: (x == "Critical").sum()),
        UniqueUsers=("User", "nunique"),
        UniqueHashes=("Hash", lambda x: x[x != "N/A"].nunique())
    ).reset_index().sort_values("Alerts", ascending=False)
    return html.Div([
        html.H1("HOST INVENTORY", style={"color": NEON}),
        html.P("Click a host name in the Triage Queue to see all related detections, processes, and users."),
        styled_table(summary, summary.columns.tolist())
    ])

def users_page():
    summary = df.groupby("User").agg(
        Alerts=("AlertTitle", "count"),
        Hosts=("Host", "nunique"),
        Techniques=("MitreTechnique", "nunique")
    ).reset_index().sort_values("Alerts", ascending=False)
    return html.Div([
        html.H1("USER ACTIVITY", style={"color": NEON}),
        html.P("Click a username in the detection queue to view every host that account has appeared on."),
        styled_table(summary, summary.columns.tolist())
    ])

def adversaries_page():
    summary = df.groupby("AdversaryGroup").agg(
        Alerts=("AlertTitle", "count"),
        Techniques=("MitreTechnique", "nunique"),
        Hosts=("Host", "nunique")
    ).reset_index().sort_values("Alerts", ascending=False)
    return html.Div([
        html.H1("ADVERSARY GROUPS", style={"color": NEON}),
        html.P("Group descriptions and related activity appear in the detail panel when you click a group or detection."),
        styled_table(summary, summary.columns.tolist())
    ])

def vulns_page():
    vdf = df[df["Vulnerability"] != "None"]
    summary = vdf.groupby("Vulnerability").agg(
        Count=("AlertTitle", "count"),
        Hosts=("Host", "nunique"),
        Critical=("Severity", lambda x: (x == "Critical").sum())
    ).reset_index().sort_values("Count", ascending=False)
    return html.Div([
        html.H1("VULNERABILITY CONTEXT", style={"color": NEON}),
        html.P("Vulnerabilities observed in conjunction with detections."),
        styled_table(summary, summary.columns.tolist())
    ])

def processes_page():
    return html.Div([
        html.H1("PROCESS CONTEXT", style={"color": NEON}),
        styled_table(df, ["Timestamp", "Host", "User", "Process", "ParentProcess", "FilePath", "AlertTitle", "Severity"])
    ])

def detections_page():
    return html.Div([
        html.H1("FULL DETECTION LIST", style={"color": NEON}),
        styled_table(df, ["Timestamp", "AlertTitle", "Severity", "MitreTechnique", "Host", "User", "Hash", "AdversaryGroup", "Status"], page_size=12)
    ])

def mitre_page():
    summary = df.groupby(["MitreTechnique", "MitreTactic", "AlertTitle"]).size().reset_index(name="Count").sort_values("Count", ascending=False)
    return html.Div([
        html.H1("MITRE ATT&CK EXPLORER", style={"color": NEON}),
        styled_table(summary, summary.columns.tolist())
    ])

def intel_page():
    return html.Div([
        html.H1("THREAT INTEL SUMMARY", style={"color": NEON}),
        html.P("High-level view of IOCs, IOAs, and group activity."),
        html.H3("Top IOCs", style={"color": NEON}),
        styled_table(df["IOC"].value_counts().reset_index(), ["IOC", "count"]),
        html.H3("Top IOAs", style={"color": NEON, "marginTop": "20px"}),
        styled_table(df["IOA"].value_counts().reset_index(), ["IOA", "count"]),
    ])

# ====================== LAYOUT ======================
content = html.Div(id="page-content", children=triage_page(), style={"marginLeft": "220px", "padding": "18px 28px"})
app.layout = html.Div([
    dcc.Location(id="url"),
    sidebar,
    content
], style={"background": DARK, "color": TEXT, "minHeight": "100vh", "fontFamily": "Segoe UI, system-ui, sans-serif"})

# ====================== CALLBACKS ======================
@app.callback(Output("page-content", "children"), Input("url", "pathname"))
def route(pathname):
    routes = {
        "/playbook": playbook_page(),
        "/hosts": hosts_page(),
        "/users": users_page(),
        "/adversaries": adversaries_page(),
        "/vulns": vulns_page(),
        "/processes": processes_page(),
        "/detections": detections_page(),
        "/mitre": mitre_page(),
        "/intel": intel_page(),
    }
    return routes.get(pathname, triage_page())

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
        valid_fields = ["Host", "User", "Hash", "Process", "MitreTechnique", "SrcIP", "AdversaryGroup"]
        if col in valid_fields and val and str(val) not in ["N/A", "None", ""]:
            return {"field": col, "value": val}
    return dash.no_update

@app.callback(
    [Output("kpi-row", "children"),
     Output("severity-pie", "figure"),
     Output("group-bar", "figure"),
     Output("volume-line", "figure"),
     Output("tactic-line", "figure"),
     Output("alerts-table", "data"),
     Output("filter-status", "children"),
     Output("detail-panels", "children")],
    [Input("severity-filter", "value"),
     Input("status-filter", "value"),
     Input("drill-store", "data")],
    prevent_initial_call=True
)
def update_dashboard(severity, status, drill):
    filtered = df.copy()
    if severity and severity != "All":
        filtered = filtered[filtered["Severity"] == severity]
    if status and status != "All":
        filtered = filtered[filtered["Status"] == status]

    status_text = "Viewing all detections"
    if drill and isinstance(drill, dict) and drill.get("field") and drill.get("value"):
        field = drill["field"]
        value = drill["value"]
        filtered = filtered[filtered[field] == value]
        status_text = f"Drilled into {field}: {str(value)[:48]}"

    total = len(filtered)
    crit = len(filtered[filtered["Severity"].isin(["Critical", "High"])])
    open_c = len(filtered[filtered["Status"].isin(["Open", "Investigating"])])

    kpis = html.Div([
        html.Div([html.Div("TOTAL", style={"fontSize": "10px", "color": "#7a8ca3"}), html.H2(total, style={"color": NEON, "margin": "2px 0"})],
                 style={"display": "inline-block", "width": "18%", "textAlign": "center", "background": CARD, "padding": "12px", "margin": "0 1%", "borderRadius": "6px", "border": f"1px solid {NEON}44"}),
        html.Div([html.Div("CRIT / HIGH", style={"fontSize": "10px", "color": "#7a8ca3"}), html.H2(crit, style={"color": RED, "margin": "2px 0"})],
                 style={"display": "inline-block", "width": "18%", "textAlign": "center", "background": CARD, "padding": "12px", "margin": "0 1%", "borderRadius": "6px", "border": f"1px solid {RED}44"}),
        html.Div([html.Div("OPEN", style={"fontSize": "10px", "color": "#7a8ca3"}), html.H2(open_c, style={"color": GOLD, "margin": "2px 0"})],
                 style={"display": "inline-block", "width": "18%", "textAlign": "center", "background": CARD, "padding": "12px", "margin": "0 1%", "borderRadius": "6px", "border": "1px solid #ffd70044"}),
    ], style={"marginBottom": "12px", "textAlign": "center"})

    pie = px.pie(filtered, names="Severity", hole=0.42, title="SEVERITY DISTRIBUTION") if not filtered.empty else go.Figure()
    pie.update_layout(paper_bgcolor=DARK, plot_bgcolor=DARK, font_color=TEXT, title_font_color=NEON)
    gcounts = filtered["AdversaryGroup"].value_counts().reset_index() if not filtered.empty else pd.DataFrame({"AdversaryGroup": [], "count": []})
    gbar = px.bar(gcounts, x="AdversaryGroup", y="count", title="ADVERSARY GROUP ACTIVITY") if not gcounts.empty else go.Figure()
    gbar.update_layout(paper_bgcolor=DARK, plot_bgcolor=DARK, font_color=TEXT, title_font_color=NEON)

    if not filtered.empty:
        ts = filtered.set_index("Timestamp").resample("1h").size().reset_index(name="count")
        vline = px.line(ts, x="Timestamp", y="count", title="HOURLY ALERT VOLUME")
        tts = filtered.groupby([pd.Grouper(key="Timestamp", freq="2h"), "MitreTactic"]).size().reset_index(name="count")
        tline = px.line(tts, x="Timestamp", y="count", color="MitreTactic", title="TACTIC TREND OVER TIME")
    else:
        vline = go.Figure()
        tline = go.Figure()
    vline.update_layout(paper_bgcolor=DARK, plot_bgcolor=DARK, font_color=TEXT, title_font_color=NEON)
    tline.update_layout(paper_bgcolor=DARK, plot_bgcolor=DARK, font_color=TEXT, title_font_color=NEON)

    panels = []
    if drill and isinstance(drill, dict) and drill.get("value") and not filtered.empty:
        field = drill["field"]
        value = drill["value"]
        panels.append(html.H3(f"{field.upper()}: {value}", style={"color": NEON, "marginTop": "0"}))
        panels.append(html.P(f"{len(filtered)} related detections across {filtered['Host'].nunique()} host(s)"))

        panels.append(html.H4("Process & Execution Details", style={"color": RED, "marginTop": "16px"}))
        panels.append(styled_table(filtered.head(10), ["Timestamp", "Host", "User", "Process", "ParentProcess", "FilePath", "AlertTitle"], page_size=5))

        panels.append(html.H4("Threat Intelligence", style={"color": NEON, "marginTop": "16px"}))
        group_info = filtered["GroupInfo"].iloc[0] if field == "AdversaryGroup" or filtered["AdversaryGroup"].nunique() == 1 else "Multiple or unattributed groups in this selection."
        panels.append(html.P(group_info))
        panels.append(html.P(f"Observed IOCs: {', '.join(filtered['IOC'].unique()[:6])}"))
        panels.append(html.P(f"Observed IOAs: {', '.join(filtered['IOA'].unique()[:5])}"))

        panels.append(html.H4("Remediation & Mitigation Guidance", style={"color": GOLD, "marginTop": "16px"}))
        panels.append(html.Ul([
            html.Li("Isolate affected host(s) if the activity is confirmed malicious or presents high risk."),
            html.Li("Terminate the associated process(es) and review the full parent/child process tree."),
            html.Li("Add related hashes, domains, and IP addresses to prevention policy block lists."),
            html.Li("Reset credentials or disable the user account if account compromise is suspected."),
            html.Li("Prioritize patching of any associated vulnerabilities on the impacted systems."),
            html.Li("Document the observation, classification rationale, actions taken, and scoping results."),
            html.Li("Continue scoping for the same hash, user, technique, or IOC across the environment."),
        ], style={"lineHeight": "1.65"}))

    detail = html.Div(panels, style={"background": CARD, "padding": "20px", "borderLeft": f"4px solid {NEON}", "borderRadius": "6px"}) if panels else html.P("Click any Host, User, Hash, Process, Technique, SrcIP, or Adversary Group in the queue to drill down.", style={"color": "#7a8ca3", "padding": "10px"})

    return kpis, pie, gbar, vline, tline, filtered.to_dict("records"), status_text, detail

if __name__ == "__main__":
    app.run(debug=True, port=8050)