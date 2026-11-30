from dash import Input, Output, State, callback, html, dcc
import plotly.express as px
import plotly.graph_objects as go
import pandas as pd
from utils.data import df, NEON, RED, GOLD, TEXT, CARD, BORDER
from utils.helpers import remediation_for, make_process_tree_figure

@callback(
    [Output("severity-pie", "figure"),
     Output("group-bar", "figure"),
     Output("volume-line", "figure"),
     Output("tactic-line", "figure"),
     Output("alerts-table", "data"),
     Output("kpi-row", "children"),
     Output("filter-status", "children")],
    [Input("severity-filter", "value"),
     Input("status-filter", "value"),
     Input("group-filter", "value"),
     Input("technique-filter", "value"),
     Input("host-filter", "value")]
)
def update_triage(severity, status, group, technique, host):
    filtered = df.copy()
    if severity and severity != "All":
        filtered = filtered[filtered["Severity"] == severity]
    if status and status != "All":
        filtered = filtered[filtered["Status"] == status]
    if group and group != "All":
        filtered = filtered[filtered["AdversaryGroup"] == group]
    if technique and technique != "All":
        filtered = filtered[filtered["MitreTechnique"] == technique]
    if host and host != "All":
        filtered = filtered[filtered["Host"] == host]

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
    kpis = html.Div([
        html.Div([html.Div("TOTAL", style={"fontSize": "11px", "color": "#8b949e"}), html.Div(str(total), style={"fontSize": "28px", "color": NEON, "fontWeight": "600"})], style={"display": "inline-block", "marginRight": "32px"}),
        html.Div([html.Div("CRIT / HIGH", style={"fontSize": "11px", "color": "#8b949e"}), html.Div(str(crit), style={"fontSize": "28px", "color": RED, "fontWeight": "600"})], style={"display": "inline-block", "marginRight": "32px"}),
        html.Div([html.Div("OPEN", style={"fontSize": "11px", "color": "#8b949e"}), html.Div(str(open_count), style={"fontSize": "28px", "color": GOLD, "fontWeight": "600"})], style={"display": "inline-block"}),
    ], style={"marginBottom": "16px"})

    status_text = f"Showing {total} detections"
    if severity and severity != "All":
        status_text += f" | Severity: {severity}"
    if host and host != "All":
        status_text += f" | Host: {host}"

    return pie, bar, vline, tline, filtered.to_dict("records"), kpis, status_text


@callback(
    Output("detail-panels", "children"),
    Input("alerts-table", "active_cell"),
    State("alerts-table", "data")
)
def show_detail(active_cell, table_data):
    if not active_cell or not table_data:
        return html.Div("Click any row in the table to view process tree and remediation steps.", style={"color": "#8b949e", "padding": "12px"})

    row = table_data[active_cell["row"]]
    technique = row.get("MitreTechnique", "")
    host = row.get("Host", "")
    process = row.get("Process", "")
    parent = row.get("ParentProcess", "explorer.exe")

    related = df[df["Host"] == host].head(8)
    tree_fig = make_process_tree_figure(related)
    remediation = remediation_for(technique)

    return html.Div([
        html.H3(f"Detection Detail — {row.get('AlertTitle', '')}", style={"color": NEON, "marginTop": "0"}),
        html.Div([
            html.Div([
                html.Strong("Host: "), html.Span(host), html.Br(),
                html.Strong("User: "), html.Span(row.get("User", "")), html.Br(),
                html.Strong("Process: "), html.Span(process), html.Br(),
                html.Strong("Parent: "), html.Span(parent), html.Br(),
                html.Strong("Technique: "), html.Span(technique), html.Br(),
                html.Strong("Severity: "), html.Span(row.get("Severity", "")),
            ], style={"flex": "1", "padding": "12px", "background": CARD, "borderRadius": "6px", "marginRight": "12px"}),
            html.Div([dcc.Graph(figure=tree_fig, style={"height": "280px"})], style={"flex": "2"}),
        ], style={"display": "flex", "marginBottom": "12px"}),
        html.Div([
            html.H4("Remediation Steps", style={"color": GOLD, "marginTop": "0"}),
            html.Pre(remediation, style={"whiteSpace": "pre-wrap", "color": TEXT, "fontFamily": "inherit", "margin": "0"}),
        ], style={"background": CARD, "padding": "16px", "borderRadius": "6px", "border": f"1px solid {BORDER}"}),
    ], style={"marginBottom": "16px"})
