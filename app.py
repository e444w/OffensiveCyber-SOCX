import dash
from dash import dcc, html, Input, Output
import os

from utils.data import NEON, TEXT, SIDEBAR, BORDER, DARK
from pages.triage import triage_page
from pages.playbook import playbook_page
from pages.irplan import irplan_page
from pages.killchain import killchain_page
from pages.rich_pages import (
    hosts_page, users_page, adversaries_page, processes_page,
    detections_page, mitre_page, navigator_page, nist_page,
    d3fend_page, vulns_page, intel_page, proctree_page
)
from pages.automation import mitre_mapping_page, automation_page
import pages.rich_callbacks  # noqa: F401

app = dash.Dash(__name__, suppress_callback_exceptions=True)
app.title = "SOC-X · OffensiveCyber"

nav_items = [
    ("Triage Queue", "/"), ("Playbook", "/playbook"), ("IR Plan", "/irplan"), ("Cyber Kill Chain", "/killchain"),
    ("MITRE Mapping", "/mitre-map"), ("SOC Automation", "/automation"),
    ("MITRE Navigator", "/navigator"), ("NIST Mapping", "/nist"), ("D3FEND", "/d3fend"), ("Hosts", "/hosts"),
    ("Users", "/users"), ("Processes", "/processes"), ("Adversaries", "/adversaries"), ("Vulnerabilities", "/vulns"),
    ("Detections", "/detections"), ("MITRE Explorer", "/mitre"), ("Threat Intel", "/intel"), ("Process Tree", "/proctree"),
]

sidebar = html.Div([
    html.Div("SOC-X", style={"color": NEON, "letterSpacing": "5px", "fontWeight": "700", "textAlign": "center", "fontSize": "22px", "marginBottom": "2px"}),
    html.Div("OFFENSIVECYBER", style={"color": "#8b949e", "textAlign": "center", "fontSize": "13px", "marginBottom": "28px", "letterSpacing": "1.2px", "fontWeight": "500"}),
    html.Div(id="nav-links")
], style={"position": "fixed", "top": 0, "left": 0, "bottom": 0, "width": "200px", "background": SIDEBAR, "padding": "18px 0", "borderRight": f"1px solid {BORDER}", "overflowY": "auto"})

app.layout = html.Div([
    dcc.Location(id="url"),
    dcc.Store(id="drill-store", data={}),
    sidebar,
    html.Div(id="page-content", children=triage_page(), style={"marginLeft": "220px", "padding": "16px 24px"})
], style={"background": DARK, "color": TEXT, "minHeight": "100vh", "fontFamily": "-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"})

@app.callback(Output("page-content", "children"), Input("url", "pathname"))
def route(pathname):
    return {
        "/playbook": playbook_page(),
        "/irplan": irplan_page(),
        "/killchain": killchain_page(),
        "/mitre-map": mitre_mapping_page(),
        "/automation": automation_page(),
        "/navigator": navigator_page(),
        "/nist": nist_page(),
        "/d3fend": d3fend_page(),
        "/hosts": hosts_page(),
        "/users": users_page(),
        "/processes": processes_page(),
        "/adversaries": adversaries_page(),
        "/vulns": vulns_page(),
        "/detections": detections_page(),
        "/mitre": mitre_page(),
        "/intel": intel_page(),
        "/proctree": proctree_page(),
    }.get(pathname, triage_page())

@app.callback(Output("nav-links", "children"), Input("url", "pathname"))
def update_nav(pathname):
    links = []
    for name, path in nav_items:
        is_active = (pathname == path) or (pathname == "/" and path == "/")
        links.append(dcc.Link(name, href=path, style={
            "display": "block", "padding": "9px 14px",
            "color": NEON if is_active else TEXT,
            "textDecoration": "none", "fontSize": "13px",
            "background": "#161b22" if is_active else "transparent",
            "borderLeft": f"3px solid {NEON}" if is_active else "3px solid transparent",
            "fontWeight": "600" if is_active else "400",
        }))
    return links

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8050))
    app.run(debug=False, host="0.0.0.0", port=port)

server = app.server
