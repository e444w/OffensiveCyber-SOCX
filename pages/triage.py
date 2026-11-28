from dash import dcc, html
from utils.data import df, NEON, RED, GOLD, DARK, CARD, TEXT, BORDER
from utils.helpers import styled_table

def triage_page():
    return html.Div([
        html.H1("DETECTION TRIAGE", style={"color": TEXT, "marginBottom": "8px"}),
        html.P("Contextual view of detections, assets, users, and vulnerabilities. Click any field to drill down.", style={"color": "#8b949e", "marginBottom": "16px"}),
        html.Div(id="kpi-row"),
        html.Div([
            dcc.Dropdown(id="severity-filter", options=[{"label": s, "value": s} for s in ["All", "Critical", "High", "Medium", "Low"]], value="All", clearable=False, style={"width": "18%", "display": "inline-block", "marginRight": "1%"}),
            dcc.Dropdown(id="status-filter", options=[{"label": s, "value": s} for s in ["All"] + list(df["Status"].unique())], value="All", clearable=False, style={"width": "18%", "display": "inline-block", "marginRight": "1%"}),
            dcc.Dropdown(id="group-filter", options=[{"label": s, "value": s} for s in ["All"] + list(df["AdversaryGroup"].unique())], value="All", clearable=False, style={"width": "18%", "display": "inline-block", "marginRight": "1%"}),
            dcc.Dropdown(id="technique-filter", options=[{"label": s, "value": s} for s in ["All"] + list(df["MitreTechnique"].unique())], value="All", clearable=False, style={"width": "18%", "display": "inline-block", "marginRight": "1%"}),
            dcc.Dropdown(id="host-filter", options=[{"label": s, "value": s} for s in ["All"] + sorted(df["Host"].unique())], value="All", clearable=False, style={"width": "18%", "display": "inline-block"}),
        ], style={"marginBottom": "12px"}),
        html.Div([
            html.Button("CLEAR ALL FILTERS", id="clear-all-btn", style={"padding": "8px 16px", "background": CARD, "color": NEON, "border": f"1px solid {NEON}", "borderRadius": "4px", "cursor": "pointer"}),
            html.Div(id="filter-status", style={"display": "inline-block", "marginLeft": "16px", "color": "#8b949e", "fontSize": "13px"}),
        ], style={"marginBottom": "16px"}),
        html.Div([
            dcc.Graph(id="severity-pie", style={"height": "320px"}),
            dcc.Graph(id="group-bar", style={"height": "320px", "marginTop": "8px"}),
            dcc.Graph(id="volume-line", style={"height": "340px", "marginTop": "8px"}),
            dcc.Graph(id="tactic-line", style={"height": "340px", "marginTop": "8px"}),
        ], style={"marginBottom": "16px"}),
        html.Div(id="detail-panels", style={"marginBottom": "16px"}),
        styled_table(df.head(0), ["Timestamp", "AlertTitle", "Severity", "MitreTechnique", "Host", "User", "Hash", "Process", "SrcIP", "AdversaryGroup", "Status"], page_size=10, id="alerts-table"),
        html.Button("CLEAR SELECTION", id="clear-selection-btn", style={"marginTop": "8px", "padding": "6px 12px", "background": "transparent", "color": "#8b949e", "border": f"1px solid {BORDER}", "borderRadius": "4px"}),
    ])
