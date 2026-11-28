import pandas as pd
import numpy as np
import hashlib
import random

np.random.seed(42)
random.seed(42)
n = 520

techniques = ["T1059.001", "T1003.001", "T1021.001", "T1486", "T1566.001", "T1055", "T1078", "T1047", "T1218.011", "T1036.005", "T1547.001", "T1053.005", "T1082", "T1016", "T1041"]
titles = ["PowerShell Execution", "LSASS Memory Access", "RDP Lateral Movement", "Ransomware Encryption Behavior", "Spearphishing Attachment", "Process Injection", "Valid Accounts Abuse", "WMI Remote Execution", "Rundll32 Proxy Execution", "Masquerading", "Registry Run Key Persistence", "Scheduled Task Creation", "System Information Discovery", "Network Share Discovery", "Exfiltration Over C2"]
tactics = ["Execution", "Credential Access", "Lateral Movement", "Impact", "Initial Access", "Defense Evasion", "Persistence", "Execution", "Defense Evasion", "Defense Evasion", "Persistence", "Execution", "Discovery", "Discovery", "Exfiltration"]

groups = {
    "Scattered Spider": "Identity-centric group known for social engineering and MFA bypass.",
    "LockBit Affiliate": "Ransomware affiliate ecosystem using living-off-the-land binaries.",
    "APT29 (Cozy Bear)": "Highly sophisticated state-aligned actor with strong operational security.",
    "FIN7": "Financially motivated group focused on payment card data and credentials.",
    "Unknown / Unattributed": "Activity not confidently linked to a known adversary cluster."
}

users = [f"corp\\user{i:02d}" for i in range(1, 24)] + ["corp\\admin", "corp\\svc_backup", "corp\\helpdesk", "local\\administrator"]

def safe_hash():
    return hashlib.sha256(str(random.randint(10**12, 10**18)).encode()).hexdigest()

statuses = ["Open", "Investigating", "Escalated", "IR In Progress", "Resolved", "False Positive", "Closed"]
status_probs = [0.12, 0.18, 0.14, 0.10, 0.28, 0.10, 0.08]

df = pd.DataFrame({
    "Timestamp": pd.date_range(end=pd.Timestamp.now(), periods=n, freq="12min"),
    "AlertTitle": np.random.choice(titles, n),
    "MitreTechnique": np.random.choice(techniques, n),
    "MitreTactic": np.random.choice(tactics, n),
    "Severity": np.random.choice(["Critical", "High", "Medium", "Low"], n, p=[0.07, 0.21, 0.43, 0.29]),
    "Host": np.random.choice([f"WKSTN-{i:03d}" for i in range(1, 36)], n),
    "User": np.random.choice(users, n),
    "Status": np.random.choice(statuses, n, p=status_probs),
    "Process": np.random.choice(["powershell.exe", "cmd.exe", "rundll32.exe", "svchost.exe", "explorer.exe", "wscript.exe", "mshta.exe", "regsvr32.exe"], n),
    "ParentProcess": np.random.choice(["explorer.exe", "services.exe", "winlogon.exe", "svchost.exe", "cmd.exe", "powershell.exe"], n),
    "SrcIP": [f"10.{random.randint(1,40)}.{random.randint(0,255)}.{random.randint(1,254)}" for _ in range(n)],
    "Hash": [safe_hash() if random.random() > 0.38 else "N/A" for _ in range(n)],
    "AdversaryGroup": np.random.choice(list(groups.keys()), n, p=[0.11, 0.17, 0.07, 0.13, 0.52]),
})

NEON = "#00d4ff"
RED = "#ff4d6d"
GOLD = "#ffb703"
DARK = "#0d1117"
CARD = "#161b22"
TEXT = "#e6edf3"
SIDEBAR = "#010409"
BORDER = "#30363d"
HOVER = dict(bgcolor="#0d1117", font_size=13, font_family="sans-serif", font_color="#e6edf3", bordercolor="#30363d")
