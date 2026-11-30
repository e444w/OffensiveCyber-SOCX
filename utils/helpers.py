from dash import dash_table
import plotly.graph_objects as go
from utils.data import df, CARD, TEXT, BORDER, NEON, RED, HOVER

def styled_table(data, columns, page_size=8, id=None):
    kwargs = dict(
        data=data.to_dict("records") if hasattr(data, "to_dict") else data,
        columns=[{"name": c, "id": c} for c in columns],
        page_size=page_size,
        style_cell={"backgroundColor": CARD, "color": TEXT, "border": f"1px solid {BORDER}", "padding": "7px", "fontSize": "12px", "textAlign": "left"},
        style_header={"backgroundColor": "#0d1117", "color": NEON, "fontWeight": "600", "border": f"1px solid {BORDER}"},
        style_data_conditional=[{"if": {"filter_query": "{Severity} = Critical"}, "color": RED, "fontWeight": "600"}],
        filter_action="native", sort_action="native", style_table={"overflowX": "auto"},
    )
    if id is not None:
        kwargs["id"] = id
    return dash_table.DataTable(**kwargs)

def get_filtered(drill, severity=None, status=None, group=None, technique=None, host=None):
    filtered = df.copy()
    if severity and severity != "All": filtered = filtered[filtered["Severity"] == severity]
    if status and status != "All": filtered = filtered[filtered["Status"] == status]
    if group and group != "All": filtered = filtered[filtered["AdversaryGroup"] == group]
    if technique and technique != "All": filtered = filtered[filtered["MitreTechnique"] == technique]
    if host and host != "All": filtered = filtered[filtered["Host"] == host]
    if drill and isinstance(drill, dict) and drill.get("field") and drill.get("value"):
        filtered = filtered[filtered[drill["field"]] == drill["value"]]
    return filtered

def remediation_for(technique):
    mapping = {
        "T1059.001": "1. Isolate the host if confirmed malicious.\n2. Terminate the PowerShell process.\n3. Enable Constrained Language Mode and block unsigned scripts.\n4. Review script block logs and reset any compromised credentials.\n5. Document the full command line and parent process.",
        "T1003.001": "1. Isolate the host immediately.\n2. Terminate any process accessing LSASS.\n3. Enable Credential Guard and restrict LSASS access.\n4. Force password reset for affected accounts and review recent logons.\n5. Collect memory if deeper analysis is required.",
        "T1021.001": "1. Isolate the host.\n2. Terminate the RDP session.\n3. Restrict RDP to approved jump hosts and enforce MFA.\n4. Review recent remote sessions and reset credentials if needed.\n5. Monitor for further lateral movement.",
        "T1486": "1. Isolate the host immediately.\n2. Terminate encryption processes.\n3. Restore from known-good offline backups.\n4. Hunt for encryption precursors and related indicators.\n5. Document scope and impacted data.",
        "T1566.001": "1. Quarantine the attachment and block the sender/domain.\n2. Determine if the payload was executed.\n3. Reset credentials if the user opened the attachment.\n4. Search for the same hash or domain across the environment.\n5. Document the email headers and attachment hash.",
        "T1055": "1. Isolate the host if high risk.\n2. Terminate the injected process.\n3. Collect a memory dump if needed.\n4. Review the parent process and injection technique.\n5. Block related indicators.",
        "T1078": "1. Disable or reset the account.\n2. Review recent logons and privilege usage.\n3. Enforce MFA on the account.\n4. Check for related activity on other hosts.\n5. Document the account and timeline.",
        "T1047": "1. Restrict WMI remote access.\n2. Terminate related processes.\n3. Review recent WMI activity.\n4. Isolate if lateral movement is confirmed.\n5. Document the WMI consumer or class used.",
        "T1547.001": "1. Remove unauthorized Run keys.\n2. Terminate any related processes.\n3. Validate the key does not reappear.\n4. Review other persistence mechanisms on the host.\n5. Document the registry path and value.",
        "T1041": "1. Block the C2 domain/IP.\n2. Isolate the host.\n3. Inspect outbound traffic and related processes.\n4. Collect network artifacts if needed.\n5. Document the destination and volume of data.",
    }
    return mapping.get(technique, "1. Isolate the host if high risk.\n2. Terminate the associated process.\n3. Block related hashes, domains, and IPs.\n4. Review parent process and user context.\n5. Document observations, classification, and actions taken.")

def make_process_tree_figure(filtered_df):
    if filtered_df.empty:
        return go.Figure()
    edges, nodes = [], set()
    for _, r in filtered_df.head(12).iterrows():
        parent, child = r["ParentProcess"], r["Process"]
        nodes.add(parent); nodes.add(child)
        edges.append((parent, child))
    node_list = list(nodes)
    pos = {node: (i % 4, i // 4) for i, node in enumerate(node_list)}
    edge_x, edge_y = [], []
    for p, c in edges:
        if p in pos and c in pos:
            x0, y0 = pos[p]; x1, y1 = pos[c]
            edge_x += [x0, x1, None]; edge_y += [y0, y1, None]
    fig = go.Figure()
    fig.add_trace(go.Scatter(x=edge_x, y=edge_y, mode="lines", line=dict(width=2, color="#000000"), hoverinfo="none"))
    fig.add_trace(go.Scatter(x=[pos[n][0] for n in node_list], y=[pos[n][1] for n in node_list], mode="markers+text", text=node_list, textposition="top center", marker=dict(size=16, color="#e63946"), hoverinfo="text", textfont=dict(color="#000000", size=11)))
    fig.update_layout(
        paper_bgcolor="#ffffff",
        plot_bgcolor="#ffffff",
        font_color="#000000",
        showlegend=False,
        margin=dict(l=20, r=20, t=20, b=20),
        height=300,
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False, showline=False),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False, showline=False),
    )
    return fig
