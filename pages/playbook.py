from dash import html
from utils.data import TEXT, NEON, GOLD, CARD, BORDER

def playbook_page():
    return html.Div([
        html.H1("DETECTION TRIAGE PLAYBOOK", style={"color": TEXT}),
        html.P("This playbook is designed for SOC analysts performing first- and second-line triage of endpoint detections. It maps directly to CrowdStrike Falcon workflows and standard EDR processes.", style={"color": "#8b949e", "marginBottom": "20px"}),
        html.H2("1. Initial Triage (0–15 minutes)", style={"color": NEON}),
        html.Div([
            html.H4("1.1 Confirm Alert Context", style={"color": GOLD}),
            html.P("Open the detection in the console. Record the host, user, process, parent process, command line, hash, and MITRE technique. Note the severity and any linked IOCs/IOAs."),
            html.H4("1.2 Validate True Positive vs False Positive", style={"color": GOLD}),
            html.P("Check whether the process is signed, expected for the user’s role, or matches known administrative activity. Look at the parent-child relationship and the full command line. If the activity is legitimate, mark as False Positive and document the business justification."),
            html.H4("1.3 Immediate Containment Decision", style={"color": GOLD}),
            html.P("If the detection indicates active ransomware, credential dumping, or confirmed C2, isolate the host immediately. Isolation stops lateral movement while preserving forensic evidence."),
        ], style={"background": CARD, "padding": "16px", "border": f"1px solid {BORDER}", "borderRadius": "6px", "marginBottom": "16px"}),
        html.H2("2. Investigation Steps", style={"color": NEON}),
        html.Div([
            html.H4("2.1 Process Tree Analysis", style={"color": GOLD}),
            html.P("Examine the full process ancestry. Identify the initial execution vector (email, RDP, USB, etc.). Look for injection, masquerading, or living-off-the-land binaries."),
            html.H4("2.2 Network and Persistence", style={"color": GOLD}),
            html.P("Review outbound connections, scheduled tasks, registry run keys, and service creation. Correlate with threat intelligence for known C2 infrastructure."),
            html.H4("2.3 Scope Expansion", style={"color": GOLD}),
            html.P("Search for the same hash, domain, IP, or technique across the environment. Identify other hosts or users that may be compromised."),
        ], style={"background": CARD, "padding": "16px", "border": f"1px solid {BORDER}", "borderRadius": "6px", "marginBottom": "16px"}),
        html.H2("3. Technique-Specific Guidance", style={"color": NEON}),
        html.P("Each detection carries technique-aware remediation steps. Click a technique in the triage queue or MITRE Explorer to view the exact containment, eradication, and recovery actions."),
        html.H2("4. Documentation and Handoff", style={"color": NEON}),
        html.P("Document the timeline, evidence collected, actions taken, and residual risk. Escalate to IR if the scope exceeds a single host or involves privileged credentials."),
    ])
