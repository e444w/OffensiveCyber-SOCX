from dash import html
from utils.data import df, TEXT, NEON, GOLD, CARD, BORDER, mitre_desc
from utils.helpers import styled_table
import pandas as pd

def mitre_mapping_page():
    tactic_summary = df.groupby("MitreTactic").agg(Techniques=("MitreTechnique", "nunique"), Alerts=("AlertTitle", "count"), Hosts=("Host", "nunique")).reset_index().sort_values("Alerts", ascending=False)
    tech_summary = df.groupby(["MitreTechnique", "MitreTactic"]).agg(Count=("AlertTitle", "count"), Hosts=("Host", "nunique")).reset_index().sort_values("Count", ascending=False)
    return html.Div([
        html.H1("MITRE ATT&CK Mapping", style={"color": TEXT}),
        html.P("Technique coverage by tactic with alert volume and host impact.", style={"color": "#8b949e", "marginBottom": "16px"}),
        html.H3("Tactic Coverage", style={"color": NEON}),
        styled_table(tactic_summary, tactic_summary.columns.tolist(), page_size=8),
        html.H3("Technique Details", style={"color": NEON, "marginTop": "20px"}),
        styled_table(tech_summary, tech_summary.columns.tolist(), page_size=12),
        html.H3("Technique Descriptions", style={"color": GOLD, "marginTop": "24px"}),
        html.Div([html.Div([html.Strong(tech, style={"color": NEON}), html.P(desc, style={"margin": "4px 0 12px 0", "fontSize": "13px"})]) for tech, desc in mitre_desc.items()], style={"background": CARD, "padding": "16px", "borderRadius": "6px", "border": f"1px solid {BORDER}"}),
    ])

def automation_page():
    auto_rules = [
        {"Trigger": "Critical severity + Credential Access", "Action": "Auto-isolate host + notify IR", "Status": "Enabled"},
        {"Trigger": "Ransomware IOA detected", "Action": "Block process + snapshot + escalate", "Status": "Enabled"},
        {"Trigger": "Multiple hosts same hash", "Action": "Hunt across fleet + block hash", "Status": "Enabled"},
        {"Trigger": "Phishing payload executed", "Action": "Quarantine + reset credentials", "Status": "Review"},
        {"Trigger": "Lateral movement sequence", "Action": "Restrict RDP + review sessions", "Status": "Enabled"},
        {"Trigger": "New persistence mechanism", "Action": "Alert Tier 2 + validate key", "Status": "Enabled"},
    ]
    rules_df = pd.DataFrame(auto_rules)
    return html.Div([
        html.H1("SOC Automation", style={"color": TEXT}),
        html.P("Automated response rules and playbook triggers for common detection patterns.", style={"color": "#8b949e", "marginBottom": "16px"}),
        html.H3("Active Automation Rules", style={"color": NEON}),
        styled_table(rules_df, rules_df.columns.tolist(), page_size=8),
        html.H3("Automation Playbooks", style={"color": GOLD, "marginTop": "24px"}),
        html.Div([
            html.H4("Credential Access Response", style={"color": NEON}),
            html.P("1. Isolate host. 2. Terminate LSASS-accessing process. 3. Enable Credential Guard. 4. Force password reset. 5. Review recent logons."),
            html.H4("Ransomware Containment", style={"color": NEON}),
            html.P("1. Isolate host immediately. 2. Terminate encryption processes. 3. Restore from offline backup. 4. Hunt for precursors. 5. Document scope."),
            html.H4("Phishing Payload Response", style={"color": NEON}),
            html.P("1. Quarantine attachment. 2. Block sender domain. 3. Reset credentials if executed. 4. Search for hash across fleet. 5. Document email headers."),
            html.H4("Lateral Movement Block", style={"color": NEON}),
            html.P("1. Restrict RDP to jump hosts. 2. Terminate remote sessions. 3. Enforce MFA. 4. Review recent remote activity. 5. Monitor for further movement."),
        ], style={"background": CARD, "padding": "16px", "borderRadius": "6px", "border": f"1px solid {BORDER}"}),
        html.H3("Integration Points", style={"color": GOLD, "marginTop": "24px"}),
        html.Ul([
            html.Li("CrowdStrike Falcon Real Time Response — remote shell and script execution"),
            html.Li("Fusion SOAR — automated workflow orchestration"),
            html.Li("Identity provider — account disable and MFA enforcement"),
            html.Li("Network controls — block C2 domains and IPs"),
            html.Li("Backup system — trigger immutable restore points"),
        ], style={"color": TEXT}),
    ])
