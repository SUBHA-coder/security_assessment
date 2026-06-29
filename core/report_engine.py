import json
from pathlib import Path
from typing import Dict, Any
from jinja2 import Environment, FileSystemLoader, select_autoescape
import plotly.graph_objects as go
import pandas as pd
from core.models import AssessmentReport
from utils.logger import logger
from utils.helpers import read_file_safely
from config import TEMPLATES_DIR, REPORTS_DIR, THEME

class ReportEngine:
    """
    Renders the final, visual assessment report using HTML and Jinja2 templates,
    integrating dynamic charts generated via Plotly.
    """

    def __init__(self) -> None:
        # Jinja2 environment setup
        self.env = Environment(
            loader=FileSystemLoader(str(TEMPLATES_DIR)),
            autoescape=select_autoescape(["html", "xml"])
        )

    def generate_html_report(self, report: AssessmentReport, output_path: Path) -> bool:
        """
        Generates the visual dashboard HTML report combining the Bootstrap layout,
        the static templates, and dynamic HTML components from Plotly charts.
        """
        logger.info(f"Generating visual HTML report at: {output_path}")

        try:
            # 1. Generate Plotly Charts (HTML strings)
            gauge_chart = self._generate_gauge_chart(report.security_score, report.risk_level, report.risk_color)
            pie_chart = self._generate_severity_pie_chart(report)
            ports_chart = self._generate_ports_bar_chart(report)
            time_chart = self._generate_execution_time_chart(report)

            # 2. Render Template
            template = self.env.get_template("report.html")
            
            # Map findings counts
            sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
            for f in report.findings:
                sev = f.severity.upper()
                if sev in sev_counts:
                    sev_counts[sev] += 1

            html_content = template.render(
                report=report,
                sev_counts=sev_counts,
                gauge_chart_html=gauge_chart,
                pie_chart_html=pie_chart,
                ports_chart_html=ports_chart,
                time_chart_html=time_chart,
                theme=THEME
            )

            # 3. Save to output path
            output_path.write_text(html_content, encoding="utf-8")
            logger.info("HTML report generated successfully.")
            return True

        except Exception as e:
            logger.error(f"Failed to generate HTML report: {e}")
            return False

    def _generate_gauge_chart(self, score: int, level: str, color: str) -> str:
        """
        Generates Plotly gauge chart representing the security score.
        """
        # Map color names to hex codes if necessary
        color_hex = THEME["severity_colors"].get(color.upper(), "#38bdf8")
        if color == "green":
            color_hex = "#22c55e"
        elif color == "blue":
            color_hex = "#3b82f6"
        elif color == "yellow":
            color_hex = "#eab308"
        elif color == "orange":
            color_hex = "#f97316"
        elif color == "red":
            color_hex = "#ef4444"

        fig = go.Figure(go.Indicator(
            mode="gauge+number",
            value=score,
            title={'text': f"Risk: {level}", 'font': {'color': THEME["text_color"], 'size': 18}},
            gauge={
                'axis': {'range': [0, 100], 'tickcolor': THEME["text_color"]},
                'bar': {'color': color_hex},
                'bgcolor': 'rgba(30, 41, 59, 0.5)',
                'borderwidth': 1,
                'bordercolor': THEME["border_color"],
                'steps': [
                    {'range': [0, 50], 'color': 'rgba(239, 68, 68, 0.1)'},
                    {'range': [50, 75], 'color': 'rgba(234, 179, 8, 0.1)'},
                    {'range': [75, 100], 'color': 'rgba(34, 197, 94, 0.1)'}
                ],
            },
            number={'font': {'color': THEME["text_color"]}}
        ))

        fig.update_layout(
            paper_bgcolor='rgba(0,0,0,0)',
            plot_bgcolor='rgba(0,0,0,0)',
            font={'color': THEME["text_color"]},
            height=260,
            margin=dict(l=20, r=20, t=50, b=20)
        )
        return fig.to_html(full_html=False, include_plotlyjs='cdn')

    def _generate_severity_pie_chart(self, report: AssessmentReport) -> str:
        """
        Generates Plotly Pie Chart representing finding severity distribution.
        """
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for finding in report.findings:
            sev = finding.severity.upper()
            if sev in counts:
                counts[sev] += 1
            else:
                counts["INFO"] += 1

        df = pd.DataFrame(list(counts.items()), columns=["Severity", "Count"])
        df = df[df["Count"] > 0]

        if df.empty:
            return "<div class='text-muted text-center py-4'>No findings detected to plot.</div>"

        # Apply predefined color mapping
        colors = [THEME["severity_colors"].get(s, "#38bdf8") for s in df["Severity"]]

        fig = go.Figure(data=[go.Pie(
            labels=df["Severity"],
            values=df["Count"],
            hole=.4,
            marker_colors=colors,
            textinfo='value+percent',
            textfont=dict(color=THEME["text_color"])
        )])

        fig.update_layout(
            paper_bgcolor='rgba(0,0,0,0)',
            plot_bgcolor='rgba(0,0,0,0)',
            font={'color': THEME["text_color"]},
            height=260,
            margin=dict(l=20, r=20, t=20, b=20),
            showlegend=True,
            legend=dict(orientation="h", yanchor="bottom", y=-0.2, xanchor="center", x=0.5)
        )
        return fig.to_html(full_html=False, include_plotlyjs=False)

    def _generate_ports_bar_chart(self, report: AssessmentReport) -> str:
        """
        Generates Plotly horizontal bar chart of open ports.
        """
        ports = []
        for finding in report.findings:
            if finding.scanner == "Nmap" and "Open Port" in finding.title:
                # Extract port from affected resource
                parts = finding.affected_resource.split(":")
                if len(parts) > 1:
                    ports.append(parts[-1])

        if not ports:
            return "<div class='text-muted text-center py-4'>No open ports detected to plot.</div>"

        df = pd.DataFrame(ports, columns=["Port"])
        counts = df["Port"].value_counts().reset_index()
        counts.columns = ["Port", "Count"]

        fig = go.Figure(data=[go.Bar(
            x=counts["Port"],
            y=counts["Count"],
            marker_color=THEME["accent_color"],
            opacity=0.8
        )])

        fig.update_layout(
            paper_bgcolor='rgba(0,0,0,0)',
            plot_bgcolor='rgba(0,0,0,0)',
            font={'color': THEME["text_color"]},
            height=260,
            xaxis=dict(title="Port Number", gridcolor='rgba(255,255,255,0.05)', tickfont=dict(color=THEME["text_color"])),
            yaxis=dict(title="Count", gridcolor='rgba(255,255,255,0.05)', tickfont=dict(color=THEME["text_color"])),
            margin=dict(l=40, r=20, t=30, b=40)
        )
        return fig.to_html(full_html=False, include_plotlyjs=False)

    def _generate_execution_time_chart(self, report: AssessmentReport) -> str:
        """
        Generates execution time chart for all ran scanners.
        """
        scanners = []
        durations = []
        for name, res in report.scanners.items():
            scanners.append(name)
            durations.append(res.execution_time)

        if not scanners:
            return "<div class='text-muted text-center py-4'>No scan execution metrics.</div>"

        fig = go.Figure(data=[go.Bar(
            y=scanners,
            x=durations,
            orientation='h',
            marker_color='#a855f7', # Purple Accent
            opacity=0.8
        )])

        fig.update_layout(
            paper_bgcolor='rgba(0,0,0,0)',
            plot_bgcolor='rgba(0,0,0,0)',
            font={'color': THEME["text_color"]},
            height=260,
            xaxis=dict(title="Duration (seconds)", gridcolor='rgba(255,255,255,0.05)', tickfont=dict(color=THEME["text_color"])),
            yaxis=dict(title="Scanner", gridcolor='rgba(255,255,255,0.05)', tickfont=dict(color=THEME["text_color"])),
            margin=dict(l=60, r=20, t=30, b=40)
        )
        return fig.to_html(full_html=False, include_plotlyjs=False)
