from dash import html
from utils.data import df, TEXT, NEON, GOLD, CARD, BORDER
from utils.helpers import styled_table

def hosts_page():
    summary = df.groupby("Host").agg(Alerts=("AlertTitle", "count"), Critical=("Severity", lambda x: (x == "Critical").sum()), High=("Severity", lambda x: (x == "High").sum()), Users=("User", "nunique"), LastSeen=("Timestamp", "max")).reset_index().sort_values("Alerts", ascending=False)
    return html.Div([html.H1("HOSTS", style={"color": TEXT}), html.P("Endpoint inventory with associated detection counts and risk indicators.", style={"color": "#8b949e"}), styled_table(summary, summary.columns.tolist(), page_size=15)])

def users_page():
    summary = df.groupby("User").agg(Alerts=("AlertTitle", "count"), Hosts=("Host", "nunique"), Critical=("Severity", lambda x: (x == "Critical").sum()), LastSeen=("Timestamp", "max")).reset_index().sort_values("Alerts", ascending=False)
    return html.Div([html.H1("USERS", style={"color": TEXT}), html.P("User activity across hosts with privilege and anomaly context.", style={"color": "#8b949e"}), styled_table(summary, summary.columns.tolist(), page_size=15)])

def adversaries_page():
    summary = df.groupby("AdversaryGroup").agg(Alerts=("AlertTitle", "count"), Hosts=("Host", "nunique"), Techniques=("MitreTechnique", "nunique")).reset_index().sort_values("Alerts", ascending=False)
    return html.Div([html.H1("ADVERSARIES", style={"color": TEXT}), html.P("Threat actor activity observed in the environment.", style={"color": "#8b949e"}), styled_table(summary, summary.columns.tolist(), page_size=10)])

def processes_page():
    summary = df.groupby(["Process", "ParentProcess"]).agg(Count=("AlertTitle", "count"), Hosts=("Host", "nunique")).reset_index().sort_values("Count", ascending=False)
    return html.Div([html.H1("PROCESSES", style={"color": TEXT}), html.P("Process execution summary and parent-child relationships.", style={"color": "#8b949e"}), styled_table(summary, summary.columns.tolist(), page_size=15)])

def detections_page():
    return html.Div([html.H1("DETECTIONS", style={"color": TEXT}), html.P("Full detection records. Use the Triage Queue for interactive filtering and drill-down.", style={"color": "#8b949e"}), styled_table(df, ["Timestamp", "AlertTitle", "Severity", "Host", "User", "MitreTechnique", "Status"], page_size=15)])

def mitre_page():
    summary = df.groupby(["MitreTechnique", "MitreTactic"]).agg(Count=("AlertTitle", "count"), Hosts=("Host", "nunique")).reset_index().sort_values("Count", ascending=False)
    return html.Div([html.H1("MITRE EXPLORER", style={"color": TEXT}), html.P("Techniques observed in the environment with frequency and host impact.", style={"color": "#8b949e"}), styled_table(summary, summary.columns.tolist(), page_size=15)])

def navigator_page():
    return html.Div([html.H1("MITRE ATT&CK Navigator", style={"color": TEXT}), html.P("Technique coverage based on observed detections.", style={"color": "#8b949e"}), html.Div([html.P("Techniques present in this dataset:"), html.Ul([html.Li(t) for t in sorted(df["MitreTechnique"].unique())], style={"color": TEXT})], style={"background": CARD, "padding": "16px", "borderRadius": "6px", "border": f"1px solid {BORDER}"})])

def nist_page():
    return html.Div([html.H1("NIST Control Mapping", style={"color": TEXT}), html.P("Map observed techniques to NIST SP 800-53 controls.", style={"color": "#8b949e"}), html.Div("See the IR Plan for full NIST SP 800-61 alignment.", style={"background": CARD, "padding": "16px", "borderRadius": "6px", "color": TEXT})])

def d3fend_page():
    return html.Div([html.H1("MITRE D3FEND", style={"color": TEXT}), html.P("Defensive countermeasures recommended for observed techniques.", style={"color": "#8b949e"}), html.Div("Process analysis, credential hardening, and network traffic analysis are the primary countermeasures.", style={"background": CARD, "padding": "16px", "borderRadius": "6px", "color": TEXT})])

def vulns_page():
    return html.Div([html.H1("VULNERABILITIES", style={"color": TEXT}), html.P("Vulnerability context associated with detections.", style={"color": "#8b949e"}), html.Div("No vulnerability data is currently linked in this dataset.", style={"background": CARD, "padding": "16px", "borderRadius": "6px", "color": TEXT})])

def intel_page():
    return html.Div([html.H1("THREAT INTEL", style={"color": TEXT}), html.P("IOC and adversary context.", style={"color": "#8b949e"}), html.Div("Hash and IP indicators are present in the detection records.", style={"background": CARD, "padding": "16px", "borderRadius": "6px", "color": TEXT})])

def proctree_page():
    return html.Div([html.H1("PROCESS TREE", style={"color": TEXT}), html.P("Select a detection in the Triage Queue to view its process ancestry and remediation steps.", style={"color": "#8b949e"}), html.Div("Process trees are rendered in the detail panel when you click a row in the Triage Queue table.", style={"background": CARD, "padding": "16px", "borderRadius": "6px", "color": TEXT})])
