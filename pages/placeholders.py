from dash import html
from utils.data import TEXT, NEON, CARD, BORDER

def placeholder_page(title, description):
    return html.Div([
        html.H1(title, style={"color": TEXT}),
        html.P(description, style={"color": "#8b949e"}),
        html.Div("This page is under construction. Content will be added in a future update.", style={"background": CARD, "padding": "20px", "border": f"1px solid {BORDER}", "borderRadius": "6px", "marginTop": "16px", "color": TEXT}),
    ])

def navigator_page():
    return placeholder_page("MITRE ATT&CK Navigator", "Visual exploration of techniques observed in the environment with Navigator layer export.")

def nist_page():
    return placeholder_page("NIST Control Mapping", "Map observed MITRE techniques to NIST SP 800-53 controls with implementation guidance.")

def d3fend_page():
    return placeholder_page("MITRE D3FEND", "Defensive countermeasures mapped to observed techniques.")

def hosts_page():
    return placeholder_page("Hosts", "Endpoint inventory with associated detections, users, and risk posture.")

def users_page():
    return placeholder_page("Users", "User activity across hosts with privilege and anomaly context.")

def processes_page():
    return placeholder_page("Processes", "Process execution summary and parent-child relationships.")

def adversaries_page():
    return placeholder_page("Adversaries", "Threat actor profiles linked to observed activity.")

def vulns_page():
    return placeholder_page("Vulnerabilities", "Known vulnerabilities associated with detections and recommended remediation.")

def detections_page():
    return placeholder_page("Detections", "Detailed detection records with full context and remediation steps.")

def mitre_page():
    return placeholder_page("MITRE Explorer", "Technique descriptions, related detections, and defensive guidance.")

def intel_page():
    return placeholder_page("Threat Intel", "IOC and IOA enrichment with adversary context.")

def proctree_page():
    return placeholder_page("Process Tree", "Visual process ancestry for selected detections.")
