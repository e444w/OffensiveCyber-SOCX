from dash import html
from utils.data import TEXT, NEON, GOLD, CARD, BORDER

def killchain_page():
    return html.Div([
        html.H1("CYBER KILL CHAIN MAPPING", style={"color": TEXT}),
        html.P("Lockheed Martin Cyber Kill Chain stages mapped to observed MITRE ATT&CK techniques and recommended defensive actions.", style={"color": "#8b949e", "marginBottom": "20px"}),
        html.H2("1. Reconnaissance", style={"color": NEON}),
        html.P("Adversary gathers information about the target. Look for scanning, OSINT, and phishing preparation. Defense: External attack surface management and user awareness."),
        html.H2("2. Weaponization", style={"color": NEON}),
        html.P("Adversary couples exploit with payload. Defense: Email filtering, attachment sandboxing, and threat intelligence on known malicious toolkits."),
        html.H2("3. Delivery", style={"color": NEON}),
        html.P("Adversary transmits the weaponized package. Common vectors: spearphishing attachment (T1566.001), malicious link, or drive-by. Defense: Email security gateway and browser isolation."),
        html.H2("4. Exploitation", style={"color": NEON}),
        html.P("Adversary triggers the exploit. Defense: Patch management, application control, and exploit mitigation (DEP, ASLR, Control Flow Guard)."),
        html.H2("5. Installation", style={"color": NEON}),
        html.P("Adversary installs persistence. Techniques include Registry Run Keys (T1547.001) and Scheduled Tasks (T1053.005). Defense: EDR behavioral detection and application allowlisting."),
        html.H2("6. Command and Control", style={"color": NEON}),
        html.P("Adversary establishes C2. Defense: Network traffic analysis, DNS filtering, and egress controls."),
        html.H2("7. Actions on Objectives", style={"color": NEON}),
        html.P("Adversary achieves goals: data encryption (T1486), exfiltration (T1041), or credential theft (T1003.001). Defense: Rapid isolation, backup integrity verification, and data loss prevention."),
    ])
