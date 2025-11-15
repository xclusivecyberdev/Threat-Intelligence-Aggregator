"""
Main Dashboard Application using Dash and Plotly
"""
import dash
from dash import dcc, html, Input, Output, State
import dash_bootstrap_components as dbc
import plotly.graph_objs as go
import plotly.express as px
from datetime import datetime, timedelta
import requests
import pandas as pd

from config import get_settings

settings = get_settings()

# API base URL
API_URL = f"http://{settings.api_host}:{settings.api_port}/api/v1"

# Initialize Dash app
app = dash.Dash(
    __name__,
    external_stylesheets=[dbc.themes.DARKLY],
    title="Threat Intelligence Platform"
)

# Layout
app.layout = dbc.Container([
    dbc.Row([
        dbc.Col([
            html.H1("🛡️ Threat Intelligence Platform", className="text-center mb-4"),
            html.Hr()
        ])
    ]),

    # Statistics Cards
    dbc.Row([
        dbc.Col([
            dbc.Card([
                dbc.CardBody([
                    html.H4("Total Indicators", className="card-title"),
                    html.H2(id="total-indicators", className="text-primary")
                ])
            ])
        ], width=3),
        dbc.Col([
            dbc.Card([
                dbc.CardBody([
                    html.H4("Malicious", className="card-title"),
                    html.H2(id="malicious-count", className="text-danger")
                ])
            ])
        ], width=3),
        dbc.Col([
            dbc.Card([
                dbc.CardBody([
                    html.H4("Clean", className="card-title"),
                    html.H2(id="clean-count", className="text-success")
                ])
            ])
        ], width=3),
        dbc.Col([
            dbc.Card([
                dbc.CardBody([
                    html.H4("Recent (24h)", className="card-title"),
                    html.H2(id="recent-activity", className="text-info")
                ])
            ])
        ], width=3),
    ], className="mb-4"),

    # Analysis Section
    dbc.Row([
        dbc.Col([
            dbc.Card([
                dbc.CardHeader(html.H4("Threat Analysis")),
                dbc.CardBody([
                    dbc.Row([
                        dbc.Col([
                            dbc.Label("Indicator Type"),
                            dbc.Select(
                                id="indicator-type",
                                options=[
                                    {"label": "IP Address", "value": "ip"},
                                    {"label": "Domain", "value": "domain"},
                                    {"label": "URL", "value": "url"},
                                    {"label": "File Hash", "value": "hash"}
                                ],
                                value="ip"
                            )
                        ], width=4),
                        dbc.Col([
                            dbc.Label("Value to Analyze"),
                            dbc.Input(
                                id="analyze-value",
                                placeholder="Enter IP, domain, URL, or hash...",
                                type="text"
                            )
                        ], width=6),
                        dbc.Col([
                            dbc.Label("\u00A0"),
                            dbc.Button(
                                "Analyze",
                                id="analyze-button",
                                color="primary",
                                className="w-100"
                            )
                        ], width=2)
                    ]),
                    html.Hr(),
                    dbc.Spinner(html.Div(id="analysis-results"))
                ])
            ])
        ])
    ], className="mb-4"),

    # Charts Row 1
    dbc.Row([
        dbc.Col([
            dbc.Card([
                dbc.CardHeader(html.H5("Indicator Type Distribution")),
                dbc.CardBody([
                    dcc.Graph(id="type-distribution")
                ])
            ])
        ], width=6),
        dbc.Col([
            dbc.Card([
                dbc.CardHeader(html.H5("Threat Score Distribution")),
                dbc.CardBody([
                    dcc.Graph(id="threat-score-distribution")
                ])
            ])
        ], width=6),
    ], className="mb-4"),

    # Charts Row 2
    dbc.Row([
        dbc.Col([
            dbc.Card([
                dbc.CardHeader(html.H5("Activity Trend (24h)")),
                dbc.CardBody([
                    dcc.Graph(id="activity-trend")
                ])
            ])
        ], width=12),
    ], className="mb-4"),

    # Recent Indicators Table
    dbc.Row([
        dbc.Col([
            dbc.Card([
                dbc.CardHeader(html.H5("Recent Malicious Indicators")),
                dbc.CardBody([
                    html.Div(id="recent-indicators-table")
                ])
            ])
        ])
    ], className="mb-4"),

    # Correlation Events
    dbc.Row([
        dbc.Col([
            dbc.Card([
                dbc.CardHeader(html.H5("Recent Correlation Events")),
                dbc.CardBody([
                    html.Div(id="correlation-events")
                ])
            ])
        ])
    ], className="mb-4"),

    # Auto-refresh interval
    dcc.Interval(
        id='interval-component',
        interval=30*1000,  # 30 seconds
        n_intervals=0
    )
], fluid=True, className="p-4")


def fetch_api(endpoint):
    """Helper function to fetch data from API"""
    try:
        response = requests.get(f"{API_URL}/{endpoint}", timeout=10)
        if response.status_code == 200:
            return response.json()
        return None
    except Exception as e:
        print(f"API Error: {e}")
        return None


@app.callback(
    [
        Output("total-indicators", "children"),
        Output("malicious-count", "children"),
        Output("clean-count", "children"),
        Output("recent-activity", "children"),
    ],
    Input("interval-component", "n_intervals")
)
def update_statistics(n):
    """Update statistics cards"""
    data = fetch_api("stats/overview")
    if data:
        return (
            str(data.get("total_indicators", 0)),
            str(data.get("malicious_count", 0)),
            str(data.get("clean_count", 0)),
            str(data.get("recent_activity_24h", 0))
        )
    return "0", "0", "0", "0"


@app.callback(
    Output("type-distribution", "figure"),
    Input("interval-component", "n_intervals")
)
def update_type_distribution(n):
    """Update type distribution pie chart"""
    data = fetch_api("stats/overview")
    if data and "by_type" in data:
        by_type = data["by_type"]
        if by_type:
            df = pd.DataFrame(list(by_type.items()), columns=['Type', 'Count'])
            fig = px.pie(
                df,
                values='Count',
                names='Type',
                title="",
                color_discrete_sequence=px.colors.qualitative.Set3
            )
            fig.update_layout(template="plotly_dark", paper_bgcolor='rgba(0,0,0,0)')
            return fig

    return go.Figure()


@app.callback(
    Output("threat-score-distribution", "figure"),
    Input("interval-component", "n_intervals")
)
def update_threat_score_distribution(n):
    """Update threat score distribution histogram"""
    data = fetch_api("indicators/?limit=1000")
    if data and isinstance(data, list):
        scores = [item.get("threat_score", 0) for item in data]
        if scores:
            fig = go.Figure(data=[
                go.Histogram(
                    x=scores,
                    nbinsx=20,
                    marker_color='#FF6B6B'
                )
            ])
            fig.update_layout(
                xaxis_title="Threat Score",
                yaxis_title="Count",
                template="plotly_dark",
                paper_bgcolor='rgba(0,0,0,0)',
                showlegend=False
            )
            return fig

    return go.Figure()


@app.callback(
    Output("activity-trend", "figure"),
    Input("interval-component", "n_intervals")
)
def update_activity_trend(n):
    """Update activity trend line chart"""
    data = fetch_api("stats/trends?hours=24")
    if data and "hourly_counts" in data:
        hourly = data["hourly_counts"]
        hourly_mal = data.get("hourly_malicious", {})

        if hourly:
            hours = sorted(hourly.keys())
            counts = [hourly[h] for h in hours]
            mal_counts = [hourly_mal.get(h, 0) for h in hours]

            fig = go.Figure()
            fig.add_trace(go.Scatter(
                x=hours,
                y=counts,
                name="Total",
                mode='lines+markers',
                line=dict(color='#4ECDC4', width=2)
            ))
            fig.add_trace(go.Scatter(
                x=hours,
                y=mal_counts,
                name="Malicious",
                mode='lines+markers',
                line=dict(color='#FF6B6B', width=2)
            ))

            fig.update_layout(
                xaxis_title="Time",
                yaxis_title="Indicators",
                template="plotly_dark",
                paper_bgcolor='rgba(0,0,0,0)',
                legend=dict(x=0.01, y=0.99)
            )
            return fig

    return go.Figure()


@app.callback(
    Output("recent-indicators-table", "children"),
    Input("interval-component", "n_intervals")
)
def update_recent_indicators(n):
    """Update recent indicators table"""
    data = fetch_api("indicators/?malicious_only=true&limit=10")
    if data and isinstance(data, list):
        if not data:
            return html.P("No malicious indicators found", className="text-muted")

        return dbc.Table([
            html.Thead([
                html.Tr([
                    html.Th("Type"),
                    html.Th("Value"),
                    html.Th("Threat Score"),
                    html.Th("Sources"),
                    html.Th("Last Seen")
                ])
            ]),
            html.Tbody([
                html.Tr([
                    html.Td(item["type"].upper()),
                    html.Td(item["value"][:50] + "..." if len(item["value"]) > 50 else item["value"]),
                    html.Td(
                        f"{item['threat_score']:.1f}",
                        style={"color": "#FF6B6B" if item['threat_score'] > 70 else "#FFA500"}
                    ),
                    html.Td(", ".join(item["sources"][:2])),
                    html.Td(item["last_seen"][:19])
                ]) for item in data
            ])
        ], striped=True, bordered=True, hover=True, size="sm")

    return html.P("Loading...", className="text-muted")


@app.callback(
    Output("correlation-events", "children"),
    Input("interval-component", "n_intervals")
)
def update_correlation_events(n):
    """Update correlation events"""
    data = fetch_api("stats/correlation-events?hours=24")
    if data and "events" in data:
        events = data["events"][:10]
        if not events:
            return html.P("No correlation events detected", className="text-muted")

        severity_colors = {
            "critical": "danger",
            "high": "warning",
            "medium": "info",
            "low": "secondary"
        }

        return dbc.ListGroup([
            dbc.ListGroupItem([
                dbc.Row([
                    dbc.Col([
                        dbc.Badge(
                            event["severity"].upper(),
                            color=severity_colors.get(event["severity"], "secondary"),
                            className="me-2"
                        ),
                        html.Span(event["description"])
                    ], width=10),
                    dbc.Col([
                        html.Small(event["detected_at"][:19], className="text-muted")
                    ], width=2, className="text-end")
                ])
            ]) for event in events
        ])

    return html.P("Loading...", className="text-muted")


@app.callback(
    Output("analysis-results", "children"),
    Input("analyze-button", "n_clicks"),
    State("indicator-type", "value"),
    State("analyze-value", "value"),
    prevent_initial_call=True
)
def analyze_indicator(n_clicks, indicator_type, value):
    """Analyze indicator when button is clicked"""
    if not value:
        return dbc.Alert("Please enter a value to analyze", color="warning")

    try:
        response = requests.post(
            f"{API_URL}/analyze/{indicator_type}",
            json={"value": value, "use_cache": True},
            timeout=30
        )

        if response.status_code == 200:
            data = response.json()
            if data.get("success"):
                result = data["data"]

                threat_color = "danger" if result.get("is_malicious") else "success"
                threat_text = "MALICIOUS" if result.get("is_malicious") else "CLEAN"

                return dbc.Card([
                    dbc.CardHeader([
                        html.H5(f"Analysis Results for: {value}")
                    ]),
                    dbc.CardBody([
                        dbc.Row([
                            dbc.Col([
                                html.H6("Threat Score:"),
                                html.H3(
                                    f"{result.get('threat_score', 0):.1f}/100",
                                    className=f"text-{threat_color}"
                                )
                            ], width=3),
                            dbc.Col([
                                html.H6("Status:"),
                                html.H3(
                                    threat_text,
                                    className=f"text-{threat_color}"
                                )
                            ], width=3),
                            dbc.Col([
                                html.H6("Sources:"),
                                html.P(", ".join(result.get("sources", {}).keys()))
                            ], width=6)
                        ]),
                        html.Hr(),
                        html.H6("Source Details:"),
                        html.Div([
                            dbc.Card([
                                dbc.CardHeader(source_name),
                                dbc.CardBody([
                                    html.P(f"Reputation Score: {source_data.get('reputation_score', 'N/A')}")
                                ])
                            ], className="mb-2")
                            for source_name, source_data in result.get("sources", {}).items()
                        ])
                    ])
                ], className="mt-3")

        return dbc.Alert(f"Error: {response.status_code}", color="danger")
    except Exception as e:
        return dbc.Alert(f"Error: {str(e)}", color="danger")


if __name__ == "__main__":
    app.run_server(
        host=settings.dashboard_host,
        port=settings.dashboard_port,
        debug=settings.dashboard_debug
    )
