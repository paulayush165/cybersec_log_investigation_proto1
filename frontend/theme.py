"""Appearance modes (dark / light) for LogD.Tech.

The dark palette is the baseline in ``frontend/styles.css``. This module holds
the light palette — emitted as CSS variable overrides when the switch is on —
plus the Plotly colors used by both modes, so charts follow the UI.
"""
import streamlit as st

LIGHT_TOKENS = {
    # Surfaces
    "--bg": "#f6f6f8",
    "--bg-surface": "#fbfbfc",
    "--bg-elevated": "#ffffff",
    "--bg-hover": "#eeeef3",
    "--bg-inset": "#f1f1f5",
    # Lines
    "--border": "rgba(18, 18, 22, 0.09)",
    "--border-strong": "rgba(18, 18, 22, 0.16)",
    "--border-accent": "rgba(76, 92, 224, 0.38)",
    # Text
    "--text": "#17171c",
    "--text-secondary": "#4c4c57",
    "--text-muted": "#71717c",
    # Accent
    "--accent": "#4c5ce0",
    "--accent-hover": "#3d4bcc",
    "--accent-soft": "rgba(76, 92, 224, 0.10)",
    "--on-accent": "#ffffff",
    # Severity
    "--sev-critical": "#cf2645",
    "--sev-high": "#b45309",
    "--sev-medium": "#2563eb",
    "--sev-low": "#0d8a63",
    "--sev-info": "#6b7280",
    # Tints & depth
    "--tint-1": "rgba(18, 18, 22, 0.025)",
    "--tint-2": "rgba(18, 18, 22, 0.05)",
    "--sheen": "rgba(18, 18, 22, 0.10)",
    "--glow": "rgba(76, 92, 224, 0.07)",
    "--shadow": "rgba(16, 16, 24, 0.16)",
    "--scroll-thumb": "#d4d4dc",
    "--scroll-thumb-hover": "#bcbcc7",
    "--code-text": "#23232a",
}

_FONTS = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif"

_CHART = {
    "dark": {"text": "#a1a1aa", "strong": "#f4f4f5", "grid": "#22222a"},
    "light": {"text": "#5b5b66", "strong": "#17171c", "grid": "#e3e3e9"},
}

_SEVERITY = {
    "dark": {
        "CRITICAL": "#fb7185",
        "HIGH": "#fbbf24",
        "MEDIUM": "#60a5fa",
        "LOW": "#34d399",
        "INFO": "#a1a1aa",
    },
    "light": {
        "CRITICAL": "#cf2645",
        "HIGH": "#b45309",
        "MEDIUM": "#2563eb",
        "LOW": "#0d8a63",
        "INFO": "#6b7280",
    },
}


def current_mode() -> str:
    """Return the active appearance mode for this session."""
    return "light" if st.session_state.get("theme_light") else "dark"


def is_light() -> bool:
    return current_mode() == "light"


def light_css() -> str:
    """CSS variable overrides that turn the dark baseline into the light theme."""
    body = "".join(f"{name}: {value};" for name, value in LIGHT_TOKENS.items())
    return f"<style>:root{{ {body} }}</style>"


def chart_theme() -> dict:
    """Colors for Plotly figures so charts match the active mode."""
    mode = current_mode()
    return {**_CHART[mode], "severity": _SEVERITY[mode], "font": _FONTS}
