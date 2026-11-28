from dash import html
from utils.data import TEXT, NEON, GOLD, CARD, BORDER

def irplan_page():
    return html.Div([
        html.H1("INCIDENT RESPONSE PLAN", style={"color": TEXT}),
        html.P("Aligned with NIST SP 800-61 and designed for endpoint-driven incidents detected by EDR platforms such as CrowdStrike Falcon.", style={"color": "#8b949e", "marginBottom": "20px"}),
        html.H2("Phase 1: Preparation", style={"color": NEON}),
        html.Div([
            html.P("Maintain up-to-date asset inventory, network diagrams, and contact lists. Ensure EDR sensors are deployed and reporting. Conduct regular tabletop exercises. Pre-approve isolation and credential-reset procedures."),
        ], style={"background": CARD, "padding": "16px", "border": f"1px solid {BORDER}", "borderRadius": "6px", "marginBottom": "16px"}),
        html.H2("Phase 2: Detection and Analysis", style={"color": NEON}),
        html.Div([
            html.P("Triage detections using the Detection Triage Playbook. Determine scope, root cause, and business impact. Collect volatile and non-volatile evidence. Assign an incident severity and open a formal incident ticket."),
        ], style={"background": CARD, "padding": "16px", "border": f"1px solid {BORDER}", "borderRadius": "6px", "marginBottom": "16px"}),
        html.H2("Phase 3: Containment, Eradication, and Recovery", style={"color": NEON}),
        html.Div([
            html.H4("Short-term Containment", style={"color": GOLD}),
            html.P("Isolate affected hosts. Disable compromised accounts. Block known malicious indicators at the perimeter and EDR."),
            html.H4("Eradication", style={"color": GOLD}),
            html.P("Remove persistence mechanisms, malware, and unauthorized accounts. Patch exploited vulnerabilities. Reimage hosts when integrity cannot be assured."),
            html.H4("Recovery", style={"color": GOLD}),
            html.P("Restore systems from known-good backups. Monitor closely for re-infection. Gradually return hosts to production."),
        ], style={"background": CARD, "padding": "16px", "border": f"1px solid {BORDER}", "borderRadius": "6px", "marginBottom": "16px"}),
        html.H2("Phase 4: Post-Incident Activity", style={"color": NEON}),
        html.Div([
            html.P("Conduct a lessons-learned meeting within 72 hours. Update detection rules, playbooks, and training materials. Document residual risk and any required long-term improvements."),
        ], style={"background": CARD, "padding": "16px", "border": f"1px solid {BORDER}", "borderRadius": "6px", "marginBottom": "16px"}),
    ])
