from dash import html, dcc
import pandas as pd
from utils.data import df, TEXT, NEON, GOLD, CARD, BORDER
from utils.helpers import styled_table

def hosts_page():
    summary = df.groupby("Host").agg(Alerts=("AlertTitle", "count"), Critical=("Severity", lambda x: (x == "Critical").sum()), High=("Severity", lambda x: (x == "High").sum()), Users=("User", "nunique"), LastSeen=("Timestamp", "max")).reset_index().sort_values("Alerts", ascending=False)
    return html.Div([html.H1("HOSTS", style={"color": TEXT}), html.P("Click a host to see all detections and users.", style={"color": "#8b949e"}), styled_table(summary, summary.columns.tolist(), page_size=12, id="hosts-table"), html.Div(id="hosts-detail", style={"marginTop": "16px"})])

def users_page():
    summary = df.groupby("User").agg(Alerts=("AlertTitle", "count"), Hosts=("Host", "nunique"), Critical=("Severity", lambda x: (x == "Critical").sum()), LastSeen=("Timestamp", "max")).reset_index().sort_values("Alerts", ascending=False)
    return html.Div([html.H1("USERS", style={"color": TEXT}), html.P("Click a user to see all hosts and detections.", style={"color": "#8b949e"}), styled_table(summary, summary.columns.tolist(), page_size=12, id="users-table"), html.Div(id="users-detail", style={"marginTop": "16px"})])

def adversaries_page():
    summary = df.groupby("AdversaryGroup").agg(Alerts=("AlertTitle", "count"), Hosts=("Host", "nunique"), Techniques=("MitreTechnique", "nunique")).reset_index().sort_values("Alerts", ascending=False)
    return html.Div([html.H1("ADVERSARIES", style={"color": TEXT}), html.P("Click an adversary for profile and impacted assets.", style={"color": "#8b949e"}), styled_table(summary, summary.columns.tolist(), page_size=8, id="adv-table"), html.Div(id="adv-detail", style={"marginTop": "16px"})])

def processes_page():
    summary = df.groupby(["Process", "ParentProcess"]).agg(Count=("AlertTitle", "count"), Hosts=("Host", "nunique")).reset_index().sort_values("Count", ascending=False)
    return html.Div([html.H1("PROCESSES", style={"color": TEXT}), html.P("Click a process for related detections.", style={"color": "#8b949e"}), styled_table(summary, summary.columns.tolist(), page_size=12, id="processes-table"), html.Div(id="processes-detail", style={"marginTop": "16px"})])

def vulns_page():
    summary = df[df["Vulnerability"] != "None"].groupby("Vulnerability").agg(Count=("AlertTitle", "count"), Hosts=("Host", "nunique")).reset_index().sort_values("Count", ascending=False)
    return html.Div([html.H1("VULNERABILITIES", style={"color": TEXT}), html.P("Click a vulnerability for CVSS and remediation.", style={"color": "#8b949e"}), styled_table(summary, summary.columns.tolist(), page_size=8, id="vulns-table"), html.Div(id="vulns-detail", style={"marginTop": "16px"})])

def mitre_page():
    summary = df.groupby(["MitreTechnique", "MitreTactic"]).agg(Count=("AlertTitle", "count"), Hosts=("Host", "nunique")).reset_index().sort_values("Count", ascending=False)
    return html.Div([html.H1("MITRE EXPLORER", style={"color": TEXT}), html.P("Click a technique for description and remediation.", style={"color": "#8b949e"}), styled_table(summary, summary.columns.tolist(), page_size=12, id="mitre-table"), html.Div(id="mitre-detail", style={"marginTop": "16px"})])

def intel_page():
    ioc = df[df["IOC"] != "None"].groupby("IOC").agg(Count=("AlertTitle", "count"), Hosts=("Host", "nunique")).reset_index().sort_values("Count", ascending=False)
    ioa = df[df["IOA"] != "None"].groupby("IOA").agg(Count=("AlertTitle", "count"), Hosts=("Host", "nunique")).reset_index().sort_values("Count", ascending=False)
    return html.Div([html.H1("THREAT INTEL", style={"color": TEXT}), html.P("Click an IOC or IOA to see all related alerts and impacted hosts.", style={"color": "#8b949e"}), html.H3("IOCs", style={"color": NEON}), styled_table(ioc, ioc.columns.tolist(), page_size=6, id="ioc-table"), html.Div(id="ioc-detail", style={"marginTop": "12px"}), html.H3("IOAs", style={"color": NEON, "marginTop": "20px"}), styled_table(ioa, ioa.columns.tolist(), page_size=6, id="ioa-table"), html.Div(id="ioa-detail", style={"marginTop": "12px"})])

def navigator_page():
    techs = sorted(df["MitreTechnique"].unique())
    tech_df = pd.DataFrame({"MitreTechnique": techs})
    tech_df["Count"] = tech_df["MitreTechnique"].map(lambda t: len(df[df["MitreTechnique"] == t]))
    tech_df["Hosts"] = tech_df["MitreTechnique"].map(lambda t: df[df["MitreTechnique"] == t]["Host"].nunique())
    return html.Div([html.H1("MITRE ATT&CK Navigator", style={"color": TEXT}), html.P("Click a technique to see all related alerts, hosts, and remediation guidance.", style={"color": "#8b949e"}), styled_table(tech_df, tech_df.columns.tolist(), page_size=12, id="nav-table"), html.Div(id="nav-detail", style={"marginTop": "16px"})])

def nist_page():
    summary = df.groupby("MitreTechnique").agg(Count=("AlertTitle", "count")).reset_index()
    return html.Div([html.H1("NIST Control Mapping", style={"color": TEXT}), styled_table(summary, summary.columns.tolist(), page_size=10, id="nist-table"), html.Div(id="nist-detail", style={"marginTop": "16px"})])

def d3fend_page():
    summary = df.groupby("MitreTechnique").agg(Count=("AlertTitle", "count")).reset_index()
    return html.Div([html.H1("MITRE D3FEND", style={"color": TEXT}), styled_table(summary, summary.columns.tolist(), page_size=10, id="d3fend-table"), html.Div(id="d3fend-detail", style={"marginTop": "16px"})])

def detections_page():
    return html.Div([html.H1("DETECTIONS", style={"color": TEXT}), html.P("Click a detection for process tree and remediation guidance.", style={"color": "#8b949e"}), styled_table(df, ["Timestamp", "AlertTitle", "Severity", "Host", "User", "MitreTechnique", "Status"], page_size=12, id="detections-table"), html.Div(id="detections-detail", style={"marginTop": "16px"})])
