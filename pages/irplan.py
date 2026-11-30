from dash import html
from utils.data import TEXT, NEON, GOLD, CARD, BORDER

def irplan_page():
    return html.Div([
        html.H1("INCIDENT RESPONSE PLAN", style={"color": TEXT}),
        html.P("Aligned with NIST SP 800-61 Rev. 2 and designed for endpoint-driven incidents detected by EDR platforms such as CrowdStrike Falcon.", style={"color": "#8b949e", "marginBottom": "20px"}),

        html.H2("Phase 1: Preparation", style={"color": NEON}),
        html.Div([
            html.H4("1.1 Establish Incident Response Capability", style={"color": GOLD}),
            html.P("Define roles and responsibilities for the CSIRT. Document escalation paths, communication channels, and decision authority. Maintain 24/7 contact information for key stakeholders."),
            html.H4("1.2 Acquire Tools and Resources", style={"color": GOLD}),
            html.P("Deploy and maintain EDR sensors across all endpoints. Ensure logging is centralized and retained for at least 90 days. Maintain offline/immutable backups. Pre-stage forensic tools and isolation procedures."),
            html.H4("1.3 Train and Exercise", style={"color": GOLD}),
            html.P("Conduct tabletop exercises quarterly. Train analysts on triage playbooks and common MITRE techniques. Validate that isolation, credential reset, and reimaging procedures work as documented."),
            html.H4("1.4 Establish Communication Plan", style={"color": GOLD}),
            html.P("Define internal and external notification requirements. Identify legal, PR, and executive stakeholders. Document when and how to engage law enforcement or regulatory bodies."),
        ], style={"background": CARD, "padding": "16px", "border": f"1px solid {BORDER}", "borderRadius": "6px", "marginBottom": "16px"}),

        html.H2("Phase 2: Detection and Analysis", style={"color": NEON}),
        html.Div([
            html.H4("2.1 Detection Sources", style={"color": GOLD}),
            html.P("Primary: EDR alerts (CrowdStrike Falcon, etc.). Secondary: SIEM correlation, network IDS, user reports, threat intelligence feeds. Monitor for high-fidelity indicators such as credential dumping, ransomware behavior, and C2 communication."),
            html.H4("2.2 Analysis and Validation", style={"color": GOLD}),
            html.P("Triage detections using the Detection Triage Playbook. Determine if the activity is malicious, benign, or unknown. Document host, user, process tree, hash, network indicators, and MITRE technique. Assess scope: single host, multiple hosts, or enterprise-wide."),
            html.H4("2.3 Incident Declaration", style={"color": GOLD}),
            html.P("Assign severity based on business impact and confidence. Open a formal incident ticket with unique ID. Notify the IR lead and relevant stakeholders. Begin evidence collection (volatile memory, disk image, logs) before containment alters the system."),
            html.H4("2.4 Documentation", style={"color": GOLD}),
            html.P("Maintain a running timeline of observations, actions, and decisions. Preserve original alerts and raw logs. Record analyst notes on why activity was classified as true positive or false positive."),
        ], style={"background": CARD, "padding": "16px", "border": f"1px solid {BORDER}", "borderRadius": "6px", "marginBottom": "16px"}),

        html.H2("Phase 3: Containment, Eradication, and Recovery", style={"color": NEON}),
        html.Div([
            html.H4("3.1 Short-term Containment", style={"color": GOLD}),
            html.P("Isolate affected hosts via EDR network containment or firewall rules. Disable compromised accounts and reset credentials. Block known malicious hashes, domains, and IPs at the perimeter and EDR. Prevent lateral movement by restricting remote access protocols."),
            html.H4("3.2 Long-term Containment", style={"color": GOLD}),
            html.P("Apply temporary access controls while systems remain online for business continuity. Implement additional monitoring on high-value assets. Segment networks to limit blast radius if full eradication is delayed."),
            html.H4("3.3 Eradication", style={"color": GOLD}),
            html.P("Remove malware, persistence mechanisms (registry run keys, scheduled tasks, services), and unauthorized accounts. Patch exploited vulnerabilities. Reimage hosts when integrity cannot be assured. Verify that the same indicators do not reappear after removal."),
            html.H4("3.4 Recovery", style={"color": GOLD}),
            html.P("Restore systems from known-good offline backups. Validate backup integrity before restoration. Monitor closely for re-infection indicators. Gradually return hosts to production with enhanced logging. Confirm that business functions are restored."),
        ], style={"background": CARD, "padding": "16px", "border": f"1px solid {BORDER}", "borderRadius": "6px", "marginBottom": "16px"}),

        html.H2("Phase 4: Post-Incident Activity", style={"color": NEON}),
        html.Div([
            html.H4("4.1 Lessons Learned", style={"color": GOLD}),
            html.P("Conduct a lessons-learned meeting within 72 hours of resolution. Identify what worked, what failed, and what was missing. Document the root cause, timeline, and residual risk."),
            html.H4("4.2 Evidence Retention", style={"color": GOLD}),
            html.P("Retain incident artifacts (logs, memory dumps, disk images, email) according to legal and regulatory requirements. Securely store evidence for potential law enforcement or litigation needs."),
            html.H4("4.3 Process Improvement", style={"color": GOLD}),
            html.P("Update detection rules, playbooks, and training materials based on findings. Close gaps in logging, access controls, or response procedures. Track action items to completion."),
            html.H4("4.4 Metrics and Reporting", style={"color": GOLD}),
            html.P("Report mean time to detect, mean time to contain, and mean time to recover. Share sanitized findings with relevant teams. Update risk assessments and executive reporting."),
        ], style={"background": CARD, "padding": "16px", "border": f"1px solid {BORDER}", "borderRadius": "6px", "marginBottom": "16px"}),
    ])
