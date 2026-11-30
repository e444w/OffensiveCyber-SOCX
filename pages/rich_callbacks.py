from dash import Input, Output, State, callback, html, dcc
import plotly.express as px
import plotly.graph_objects as go
import pandas as pd
from utils.data import df, NEON, RED, GOLD, TEXT, CARD, BORDER, groups, vuln_details, mitre_desc
from utils.helpers import remediation_for, make_process_tree_figure, styled_table

@callback(
    [Output("severity-pie", "figure"), Output("group-bar", "figure"), Output("volume-line", "figure"), Output("tactic-line", "figure"), Output("alerts-table", "data"), Output("kpi-row", "children"), Output("filter-status", "children")],
    [Input("severity-filter", "value"), Input("status-filter", "value"), Input("group-filter", "value"), Input("technique-filter", "value"), Input("host-filter", "value")]
)
def update_triage(severity, status, group, technique, host):
    filtered = df.copy()
    if severity and severity != "All": filtered = filtered[filtered["Severity"] == severity]
    if status and status != "All": filtered = filtered[filtered["Status"] == status]
    if group and group != "All": filtered = filtered[filtered["AdversaryGroup"] == group]
    if technique and technique != "All": filtered = filtered[filtered["MitreTechnique"] == technique]
    if host and host != "All": filtered = filtered[filtered["Host"] == host]
    pie = px.pie(filtered, names="Severity", title="Alerts by Severity", color="Severity", color_discrete_map={"Critical": RED, "High": GOLD, "Medium": NEON, "Low": "#8b949e"})
    pie.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color=TEXT, title_font_color=TEXT)
    group_counts = filtered["AdversaryGroup"].value_counts().reset_index()
    group_counts.columns = ["AdversaryGroup", "count"]
    bar = px.bar(group_counts, x="AdversaryGroup", y="count", title="Alerts by Adversary Group")
    bar.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color=TEXT, title_font_color=TEXT)
    vol = filtered.groupby(pd.Grouper(key="Timestamp", freq="4h")).size().reset_index(name="count")
    vline = px.line(vol, x="Timestamp", y="count", title="Detection Volume Over Time", markers=True)
    vline.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color=TEXT, title_font_color=TEXT)
    if not filtered.empty:
        top_tactics = filtered["MitreTactic"].value_counts().head(5).index.tolist()
        tactic_df = filtered[filtered["MitreTactic"].isin(top_tactics)]
        tactic_trend = tactic_df.groupby([pd.Grouper(key="Timestamp", freq="4h"), "MitreTactic"]).size().reset_index(name="count")
        tline = px.line(tactic_trend, x="Timestamp", y="count", color="MitreTactic", title="Top Tactics Over Time", markers=True)
        tline.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color=TEXT, title_font_color=TEXT, legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1))
    else:
        tline = go.Figure()
    total = len(filtered)
    crit = len(filtered[filtered["Severity"].isin(["Critical", "High"])])
    open_count = len(filtered[filtered["Status"].isin(["Open", "Investigating"])])
    kpis = html.Div([html.Div([html.Div("TOTAL", style={"fontSize": "11px", "color": "#8b949e"}), html.Div(str(total), style={"fontSize": "28px", "color": NEON, "fontWeight": "600"})], style={"display": "inline-block", "marginRight": "32px"}), html.Div([html.Div("CRIT / HIGH", style={"fontSize": "11px", "color": "#8b949e"}), html.Div(str(crit), style={"fontSize": "28px", "color": RED, "fontWeight": "600"})], style={"display": "inline-block", "marginRight": "32px"}), html.Div([html.Div("OPEN", style={"fontSize": "11px", "color": "#8b949e"}), html.Div(str(open_count), style={"fontSize": "28px", "color": GOLD, "fontWeight": "600"})], style={"display": "inline-block"})], style={"marginBottom": "16px"})
    status_text = f"Showing {total} detections"
    if severity and severity != "All": status_text += f" | Severity: {severity}"
    if host and host != "All": status_text += f" | Host: {host}"
    return pie, bar, vline, tline, filtered.to_dict("records"), kpis, status_text

@callback(Output("detail-panels", "children"), Input("alerts-table", "active_cell"), State("alerts-table", "data"))
def show_detail(active_cell, table_data):
    if not active_cell or not table_data: return html.Div("Click any row to view process tree and remediation.", style={"color": "#8b949e", "padding": "12px"})
    row = table_data[active_cell["row"]]
    technique = row.get("MitreTechnique", "")
    host = row.get("Host", "")
    related = df[df["Host"] == host].head(8)
    tree_fig = make_process_tree_figure(related)
    rem = remediation_for(technique)
    return html.Div([html.H3(f"Detection Detail — {row.get('AlertTitle', '')}", style={"color": NEON, "marginTop": "0"}), html.Div([html.Div([html.Strong("Host: "), html.Span(host), html.Br(), html.Strong("User: "), html.Span(row.get("User", "")), html.Br(), html.Strong("Process: "), html.Span(row.get("Process", "")), html.Br(), html.Strong("Technique: "), html.Span(technique)], style={"flex": "1", "padding": "12px", "background": CARD, "borderRadius": "6px", "marginRight": "12px"}), html.Div([dcc.Graph(figure=tree_fig, style={"height": "280px"})], style={"flex": "2"})], style={"display": "flex", "marginBottom": "12px"}), html.Div([html.H4("Remediation Steps", style={"color": GOLD, "marginTop": "0"}), html.Pre(rem, style={"whiteSpace": "pre-wrap", "color": TEXT, "fontFamily": "inherit", "margin": "0"})], style={"background": CARD, "padding": "16px", "borderRadius": "6px", "border": f"1px solid {BORDER}"})])

@callback(Output("hosts-detail", "children"), Input("hosts-table", "active_cell"), State("hosts-table", "data"), prevent_initial_call=True)
def host_click(cell, data):
    if not cell or not data: return ""
    host = data[cell["row"]]["Host"]
    return html.Div([html.H4(host, style={"color": NEON}), styled_table(df[df["Host"] == host], ["Timestamp", "AlertTitle", "Severity", "User", "MitreTechnique"], page_size=5)])

@callback(Output("users-detail", "children"), Input("users-table", "active_cell"), State("users-table", "data"), prevent_initial_call=True)
def user_click(cell, data):
    if not cell or not data: return ""
    user = data[cell["row"]]["User"]
    return html.Div([html.H4(user, style={"color": NEON}), styled_table(df[df["User"] == user], ["Timestamp", "Host", "AlertTitle"], page_size=5)])

@callback(Output("adv-detail", "children"), Input("adv-table", "active_cell"), State("adv-table", "data"), prevent_initial_call=True)
def adv_click(cell, data):
    if not cell or not data: return ""
    group = data[cell["row"]]["AdversaryGroup"]
    return html.Div([html.H4(group, style={"color": NEON}), html.P(groups.get(group, "")), styled_table(df[df["AdversaryGroup"] == group], ["Timestamp", "Host", "User", "AlertTitle"], page_size=5)])

@callback(Output("vulns-detail", "children"), Input("vulns-table", "active_cell"), State("vulns-table", "data"), prevent_initial_call=True)
def vuln_click(cell, data):
    if not cell or not data: return ""
    vuln = data[cell["row"]]["Vulnerability"]
    details = vuln_details.get(vuln, {})
    return html.Div([html.H4(vuln, style={"color": NEON}), html.P(f"CVSS: {details.get('cvss', 'N/A')}"), html.P(details.get("desc", "")), styled_table(df[df["Vulnerability"] == vuln], ["Timestamp", "Host", "AlertTitle"], page_size=5)])

@callback(Output("mitre-detail", "children"), Input("mitre-table", "active_cell"), State("mitre-table", "data"), prevent_initial_call=True)
def mitre_click(cell, data):
    if not cell or not data: return ""
    tech = data[cell["row"]]["MitreTechnique"]
    return html.Div([html.H4(tech, style={"color": NEON}), html.P(mitre_desc.get(tech, "")), html.Pre(remediation_for(tech), style={"whiteSpace": "pre-wrap", "fontSize": "12px"}), styled_table(df[df["MitreTechnique"] == tech], ["Timestamp", "Host", "AlertTitle"], page_size=5)])

@callback(Output("nav-detail", "children"), Input("nav-table", "active_cell"), State("nav-table", "data"), prevent_initial_call=True)
def nav_click(cell, data):
    if not cell or not data: return ""
    tech = data[cell["row"]]["MitreTechnique"]
    return html.Div([html.H4(tech, style={"color": NEON}), html.P(mitre_desc.get(tech, "")), html.Pre(remediation_for(tech), style={"whiteSpace": "pre-wrap", "fontSize": "12px"}), styled_table(df[df["MitreTechnique"] == tech], ["Timestamp", "Host", "User", "AlertTitle", "Severity"], page_size=5)])

@callback(Output("ioc-detail", "children"), Input("ioc-table", "active_cell"), State("ioc-table", "data"), prevent_initial_call=True)
def ioc_click(cell, data):
    if not cell or not data: return ""
    ioc = data[cell["row"]]["IOC"]
    return html.Div([html.H4(ioc, style={"color": NEON}), styled_table(df[df["IOC"] == ioc], ["Timestamp", "Host", "AlertTitle", "Severity"], page_size=5)])

@callback(Output("ioa-detail", "children"), Input("ioa-table", "active_cell"), State("ioa-table", "data"), prevent_initial_call=True)
def ioa_click(cell, data):
    if not cell or not data: return ""
    ioa = data[cell["row"]]["IOA"]
    return html.Div([html.H4(ioa, style={"color": NEON}), styled_table(df[df["IOA"] == ioa], ["Timestamp", "Host", "AlertTitle", "Severity"], page_size=5)])

@callback(Output("detections-detail", "children"), Input("detections-table", "active_cell"), State("detections-table", "data"), prevent_initial_call=True)
def detections_click(cell, data):
    if not cell or not data: return ""
    row = data[cell["row"]]
    host, tech = row.get("Host"), row.get("MitreTechnique")
    filtered = df[(df["Host"] == host) & (df["MitreTechnique"] == tech)]
    return html.Div([html.H4(f"Detection on {host}", style={"color": NEON}), dcc.Graph(figure=make_process_tree_figure(filtered), style={"height": "280px"}), html.Pre(remediation_for(tech), style={"whiteSpace": "pre-wrap", "fontSize": "12px", "background": "#0d1117", "padding": "10px", "borderRadius": "4px"})])
