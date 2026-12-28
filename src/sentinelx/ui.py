from __future__ import annotations

import streamlit as st


SEVERITY_COLORS = {
    "critical": "#ef4444",
    "high": "#f97316",
    "medium": "#eab308",
    "low": "#3b82f6",
    "informational": "#94a3b8",
    "healthy": "#22c55e",
}


def theme_css(theme: str, collapsed: bool = False) -> str:
    if theme == "light":
        colors = {
            "ink": "#172033",
            "muted": "#64748b",
            "app": "#eef3f8",
            "panel": "#ffffff",
            "panel_alt": "#f8fafc",
            "line": "#dbe4ef",
            "sidebar": "#f8fafc",
            "primary": "#0891b2",
            "teal": "#0f766e",
        }
    else:
        colors = {
            "ink": "#f1f5f9",
            "muted": "#94a3b8",
            "app": "#080f1c",
            "panel": "#111e30",
            "panel_alt": "#162338",
            "line": "#25364b",
            "sidebar": "#0d1728",
            "primary": "#22d3ee",
            "teal": "#2dd4bf",
        }
    return f"""
    <style>
    :root {{
        --sx-ink: {colors["ink"]};
        --sx-muted: {colors["muted"]};
        --sx-app: {colors["app"]};
        --sx-panel: {colors["panel"]};
        --sx-panel-alt: {colors["panel_alt"]};
        --sx-line: {colors["line"]};
        --sx-primary: {colors["primary"]};
        --sx-teal: {colors["teal"]};
    }}
    .stApp {{
        background: var(--sx-app);
        color: var(--sx-ink);
        font-family: Inter, "Segoe UI", -apple-system, BlinkMacSystemFont, sans-serif;
    }}
    ::selection {{
        background: {colors["primary"]};
        color: {colors["sidebar"]};
    }}
    header[data-testid="stHeader"] {{
        position: fixed !important;
        left: 300px !important;
        top: 0 !important;
        width: calc(100% - 300px) !important;
        height: 68px !important;
        z-index: 300 !important;
        background: {colors["sidebar"]};
        border-bottom: 1px solid {colors["line"]};
        box-shadow: none;
    }}
    body:has([data-testid="stSidebar"][data-collapsed="true"]) header[data-testid="stHeader"] {{
        left: 0 !important;
        width: 100% !important;
    }}
    [data-testid="stDecoration"], #MainMenu,
    footer[data-testid="stFooter"], footer,
    [data-testid="stStatusWidget"] {{ display: none !important; }}
    header[data-testid="stHeader"] [data-testid="stToolbar"] {{
        display: none !important;
    }}
    [data-testid="stSidebarCollapsedControl"] {{
        display: none !important;
    }}
    [data-testid="stSidebarCollapsedControl"] button {{
        background: transparent !important;
        color: var(--sx-primary) !important;
        border: none !important;
    }}
    [data-testid="stSidebarCollapseButton"] {{
        display: none !important;
    }}
    [data-testid="stSidebar"] {{
        background: {colors["sidebar"]};
        border-right: 1px solid var(--sx-line);
        min-width: 244px;
        width: 300px;
        overflow-y: auto;
        height: 100vh;
        position: fixed !important;
        left: 0;
        top: 0;
        z-index: 100;
    }}
    [data-testid="stSidebar"] [data-testid="stVerticalBlock"] {{
        gap: 0.35rem;
    }}
    [data-testid="stSidebar"] [data-testid="stVerticalBlock"] [data-testid="stMarkdownContainer"] {{
        width: 100%;
    }}
    [data-testid="stSidebar"] [data-testid="stVerticalBlockBorderWrapper"],
    [data-testid="stSidebar"] [data-testid="stSidebarUserContent"],
    [data-testid="stSidebar"] > div:first-child {{
        height: 100vh;
        max-height: 100vh;
        overflow-y: auto !important;
        overscroll-behavior: contain;
    }}
    [data-testid="stSidebar"] [data-testid="stButton"] button {{
        width: 100%;
        justify-content: flex-start;
        background: transparent !important;
        color: {colors["muted"]} !important;
        border: 1px solid transparent !important;
        border-radius: 8px;
        min-height: 38px;
        height: 38px;
        padding-left: 14px;
        box-shadow: none !important;
    }}
    [data-testid="stSidebar"] [data-testid="stButton"] button[kind="primary"] {{
        background: {colors["panel_alt"]} !important;
        color: {colors["primary"]} !important;
        border: 1px solid {colors["line"]} !important;
        border-left: 1px solid {colors["primary"]} !important;
        font-weight: 750;
        transform: none !important;
    }}
    [data-testid="stSidebar"] [data-testid="stButton"] button p {{
        color: {colors["muted"]} !important;
        line-height: 1.25;
        white-space: nowrap;
        overflow: visible;
    }}
    [data-testid="stSidebar"] [data-testid="stButton"] button[kind="primary"] p {{
        color: {colors["primary"]} !important;
    }}
    [data-testid="stSidebar"] hr {{
        border-color: var(--sx-line);
        opacity: 0.7;
        margin: 0.7rem 0;
    }}
    h1, h2, h3, h4 {{
        color: var(--sx-ink) !important;
    }}
    [data-testid="stCaptionContainer"], [data-testid="stMarkdownContainer"] p,
    [data-testid="stMarkdownContainer"] li, [data-testid="stMarkdownContainer"] span {{
        color: var(--sx-ink);
    }}
    [data-testid="stMarkdownContainer"] .sx-muted,
    [data-testid="stMarkdownContainer"] .sx-card-label,
    [data-testid="stMarkdownContainer"] .sx-card-detail {{
        color: var(--sx-muted);
    }}
    h1 {{ font-size: 1.65rem !important; letter-spacing: -0.02em; }}
    h2 {{ font-size: 1.15rem !important; }}
    h3 {{ font-size: 1rem !important; }}
    [data-testid="stMetric"] {{
        background: var(--sx-panel);
        border: 1px solid var(--sx-line);
        border-radius: 10px;
        padding: 14px 16px;
        box-shadow: 0 8px 24px rgba(2, 8, 23, 0.08);
    }}
    [data-testid="stMetricLabel"] p {{
        color: var(--sx-muted);
        font-size: 0.78rem;
        font-weight: 650;
        text-transform: uppercase;
        letter-spacing: 0.04em;
    }}
    [data-testid="stMetricValue"] {{
        color: var(--sx-ink);
        font-size: 1.55rem;
        font-weight: 720;
    }}
    [data-baseweb="input"], [data-baseweb="textarea"], [data-baseweb="select"] {{
        background: var(--sx-panel) !important;
        border-color: var(--sx-line) !important;
        color: var(--sx-ink) !important;
    }}
    [data-testid="stTextInput"], [data-testid="stTextInput"] > div,
    [data-testid="stTextInput"] [data-baseweb="base-input"],
    [data-testid="stTextInput"] [data-baseweb="input"],
    [data-testid="stTextInputRootElement"] {{
        background: var(--sx-panel) !important;
        border-color: var(--sx-line) !important;
    }}
    [data-testid="stTextInputField"] {{
        color: var(--sx-ink) !important;
        -webkit-text-fill-color: var(--sx-ink) !important;
        caret-color: var(--sx-primary) !important;
    }}
    [data-testid="stTextInput"] ::placeholder,
    [data-testid="stTextInputField"]::placeholder {{
        color: var(--sx-muted) !important;
        opacity: 1 !important;
    }}
    [data-baseweb="input"] input, [data-baseweb="textarea"] textarea,
    [data-baseweb="select"] span, [data-baseweb="select"] div {{
        color: var(--sx-ink) !important;
    }}
    {"""
    [data-baseweb="popover"], [data-baseweb="menu"], [data-baseweb="listbox"],
    [role="listbox"], [role="option"], [role="dialog"],
    [data-testid="stPopoverBody"], [data-testid="stTooltipContent"] {
        background: #111e30 !important;
        color: #f1f5f9 !important;
        border: 1px solid #25364b !important;
        box-shadow: 0 12px 32px rgba(0, 0, 0, 0.38) !important;
    }
    [data-baseweb="popover"] *, [data-baseweb="menu"] *,
    [data-baseweb="listbox"] *, [role="listbox"] *,
    [role="option"] *, [role="dialog"] *,
    [data-testid="stPopoverBody"] *, [data-testid="stTooltipContent"] * {
        color: #f1f5f9 !important;
    }
    [data-baseweb="select"] [role="combobox"] {
        background: #111e30 !important;
        color: #f1f5f9 !important;
    }
    [data-testid="stSidebar"] [data-testid="stCaptionContainer"],
    [data-testid="stSidebar"] [data-testid="stCaptionContainer"] p {
        color: #94a3b8 !important;
    }
    [data-testid="stAppViewContainer"] [data-testid="stButton"] button {
        background: #111e30 !important;
        color: #f1f5f9 !important;
        border: 1px solid #25364b !important;
    }
    [data-testid="stAppViewContainer"] [data-testid="stButton"] button p {
        color: #f1f5f9 !important;
    }
    [data-testid="stPopoverButton"], [data-testid="stPopoverButton"] p,
    [data-testid="stPopoverButton"] span {
        background: #111e30 !important;
        color: #f1f5f9 !important;
        border-color: #25364b !important;
    }
    [data-testid="stAlertContainer"] {
        background: #162338 !important;
        color: #f1f5f9 !important;
        border: 1px solid #25364b !important;
    }
    [data-testid="stAlertContainer"] * {
        color: #f1f5f9 !important;
    }
    [data-testid="stElementToolbar"], [data-testid="stElementToolbarButtonContainer"],
    [data-testid="stElementToolbar"] button, [data-testid="stElementToolbarButtonContainer"] button,
    [data-testid="stElementToolbar"] div, [data-testid="stElementToolbarButtonContainer"] div {
        background: #111e30 !important;
        color: #94a3b8 !important;
        border-color: #25364b !important;
    }
    """ if theme == "dark" else """
    [data-baseweb="popover"], [data-baseweb="menu"], [data-baseweb="listbox"],
    [role="listbox"], [role="option"], [role="dialog"],
    [data-testid="stPopoverBody"], [data-testid="stTooltipContent"] {
        background: #ffffff !important;
        color: #172033 !important;
        border: 1px solid #dbe4ef !important;
    }
    """}
    [data-testid="stWidgetLabel"] p, [data-testid="stWidgetLabel"] label {{
        color: var(--sx-muted) !important;
    }}
    [data-testid="stButton"] button {{
        background: var(--sx-panel) !important;
        color: var(--sx-ink) !important;
        border: 1px solid var(--sx-line) !important;
    }}
    [data-testid="stButton"] button p {{
        color: inherit !important;
    }}
    [data-testid="stMainBlockContainer"], .block-container {{
        width: 100% !important;
        max-width: 1480px !important;
        margin-left: auto !important;
        margin-right: auto !important;
    }}
    [data-testid="stAppViewContainer"] {{
        height: 100vh;
        overflow-y: auto;
        scrollbar-gutter: stable;
    }}
    [data-testid="stAppViewBlockContainer"] {{
        padding-left: 1.25rem !important;
        padding-right: 1.25rem !important;
        padding-top: 112px !important;
    }}
    [data-testid="stHeading"],
    [data-testid="stSubheader"],
    h1, h2, h3 {{
        position: relative;
        z-index: 1;
        display: block;
        visibility: visible;
        min-height: 1.2em;
        margin-top: 12px !important;
        margin-bottom: 10px !important;
        padding-top: 2px;
        padding-bottom: 2px;
        scroll-margin-top: 112px;
        overflow: visible;
    }}
    [data-testid="stHorizontalBlock"] {{
        width: 100% !important;
        max-width: 100% !important;
    }}
    [data-testid="column"] {{
        min-width: 0 !important;
    }}
    .block-container [data-testid="stHorizontalBlock"]:first-of-type {{
        height: 68px;
        position: relative;
        align-items: center;
        margin: 0;
    }}
    .block-container [data-testid="stHorizontalBlock"]:first-of-type [data-testid="column"]:nth-of-type(1) {{
        position: fixed;
        z-index: 310;
        left: 330px;
        top: 9px;
        width: 210px;
        min-width: 210px;
    }}
    body:has([data-testid="stSidebar"][data-collapsed="true"]) .block-container [data-testid="stHorizontalBlock"]:first-of-type [data-testid="column"]:nth-of-type(1) {{
        left: 64px;
    }}
    .block-container [data-testid="stHorizontalBlock"]:first-of-type [data-testid="column"]:nth-of-type(2) {{
        position: fixed;
        z-index: 311;
        left: calc(300px + 260px);
        top: 11px;
        width: min(520px, calc(100vw - 780px));
    }}
    body:has([data-testid="stSidebar"][data-collapsed="true"]) .block-container [data-testid="stHorizontalBlock"]:first-of-type [data-testid="column"]:nth-of-type(2) {{
        left: 260px;
        width: min(520px, calc(100vw - 620px));
    }}
    .block-container [data-testid="stHorizontalBlock"]:first-of-type [data-testid="column"]:nth-of-type(3) {{
        position: fixed;
        z-index: 311;
        right: 18px;
        top: 10px;
        width: 210px;
        min-width: 210px;
    }}
    .block-container [data-testid="stHorizontalBlock"]:first-of-type [data-testid="column"]:nth-of-type(3) [data-testid="stHorizontalBlock"] {{
        flex-wrap: nowrap;
        gap: 6px;
    }}
    .sx-header-title {{
        display: flex;
        flex-direction: column;
        line-height: 1.12;
    }}
    .st-key-global_search {{
        position: fixed !important;
        z-index: 320 !important;
        left: 560px;
        top: 11px;
        width: min(520px, calc(100vw - 840px));
    }}
    .st-key-sx-notifications {{
        position: fixed !important;
        z-index: 321 !important;
        right: 190px;
        top: 10px;
    }}
    .st-key-sx-theme-toggle {{
        position: fixed !important;
        z-index: 321 !important;
        right: 105px;
        top: 10px;
    }}
    .st-key-sx-profile {{
        position: fixed !important;
        z-index: 321 !important;
        right: 18px;
        top: 10px;
    }}
    .st-key-sx-sidebar-toggle {{
        position: fixed !important;
        z-index: 322 !important;
        left: 252px;
        top: 10px;
    }}
    .sx-header-title {{
        position: fixed;
        z-index: 320;
        left: 330px;
        top: 9px;
        height: 50px;
    }}
    .sx-header-title strong {{
        color: var(--sx-ink);
        font-size: 1.05rem;
    }}
    .sx-keyboard-shortcut {{
        position: absolute;
        right: 8px;
        top: 13px;
        color: var(--sx-muted);
        border: 1px solid var(--sx-line);
        border-radius: 5px;
        background: var(--sx-panel-alt);
        padding: 2px 6px;
        font-size: 0.68rem;
        pointer-events: none;
    }}
    @media (min-width: 901px) {{
        [data-testid="stAppViewContainer"] {{
            position: absolute;
            left: 300px;
            width: calc(100% - 300px) !important;
        }}
    }}
    body:has([data-testid="stSidebar"][data-collapsed="true"]) [data-testid="stAppViewContainer"] {{
        left: 0 !important;
        width: 100% !important;
    }}
    body:has([data-testid="stSidebar"][data-collapsed="true"]) [data-testid="stAppViewBlockContainer"] {{
        padding-top: 112px !important;
    }}
    body:has([data-testid="stSidebar"][data-collapsed="true"]) .st-key-global_search {{
        left: 260px;
        width: min(520px, calc(100vw - 620px));
    }}
    body:has([data-testid="stSidebar"][data-collapsed="true"]) .sx-header-title {{
        left: 64px;
    }}
    body:has([data-testid="stSidebar"][data-collapsed="true"]) [data-testid="stSidebar"] {{
        display: none !important;
        width: 0 !important;
        min-width: 0 !important;
    }}
    button[aria-label="Expand sidebar"] {{
        display: flex !important;
        position: fixed !important;
        z-index: 1000002 !important;
        left: 12px !important;
        top: 8px !important;
        width: 38px !important;
        height: 38px !important;
        align-items: center !important;
        justify-content: center !important;
        border: 1px solid var(--sx-line) !important;
        border-radius: 8px !important;
        background: var(--sx-panel) !important;
        color: var(--sx-primary) !important;
        box-shadow: 0 4px 14px rgba(2, 8, 23, 0.28) !important;
    }}
    @media (max-width: 900px) {{
        header[data-testid="stHeader"] {{
            left: 0 !important;
            width: 100% !important;
        }}
        .st-key-sx-sidebar-toggle {{
            left: 172px !important;
        }}
        .st-key-global_search {{
            left: 210px;
            width: calc(100vw - 420px);
        }}
        .st-key-sx-notifications {{ right: 150px; }}
        .st-key-sx-theme-toggle {{ right: 82px; }}
        .st-key-sx-profile {{ right: 8px; }}
        .sx-header-title {{
            left: 58px;
            width: 150px;
        }}
        .block-container [data-testid="stHorizontalBlock"]:first-of-type [data-testid="column"]:nth-of-type(1) {{
            left: 58px;
            width: 150px;
            min-width: 150px;
        }}
        .block-container [data-testid="stHorizontalBlock"]:first-of-type [data-testid="column"]:nth-of-type(2) {{
            left: 210px;
            width: calc(100vw - 420px);
        }}
        .block-container [data-testid="stHorizontalBlock"]:first-of-type [data-testid="column"]:nth-of-type(3) {{
            right: 8px;
            width: 190px;
            min-width: 190px;
        }}
        [data-testid="stSidebar"] {{
            width: 220px !important;
            min-width: 220px !important;
        }}
        [data-testid="stAppViewContainer"] {{
            position: absolute;
            left: 0;
            width: 100% !important;
        }}
        [data-testid="stAppViewBlockContainer"] {{
            padding-left: 0.65rem !important;
            padding-right: 0.65rem !important;
        }}
        body:has([data-testid="stSidebar"][data-collapsed="true"]) .st-key-sx-sidebar-toggle {{
            left: 12px !important;
        }}
        [data-testid="stHorizontalBlock"] {{
            flex-wrap: wrap !important;
        }}
        [data-testid="column"] {{
            flex: 1 1 220px !important;
            width: 100% !important;
        }}
        [data-testid="stSidebar"] [data-testid="stButton"] button {{
            min-height: 38px;
            padding-left: 10px;
        }}
        .sx-nav-section {{ margin-top: 8px; }}
        [data-testid="stAppViewBlockContainer"] [data-testid="stHorizontalBlock"]:first-of-type {{
            flex-direction: column !important;
        }}
        [data-testid="stTextInput"], [data-testid="stButton"] {{
            min-width: 0;
        }}
    }}
    @media (max-width: 620px) {{
        [data-testid="stAppViewBlockContainer"] {{
            padding-left: 0.45rem !important;
            padding-right: 0.45rem !important;
        }}
        [data-testid="stHorizontalBlock"] [data-testid="column"] {{
            flex: 1 1 100% !important;
            width: 100% !important;
        }}
        h1 {{ font-size: 1.35rem !important; }}
        .sx-card {{
            min-height: 82px;
            padding: 12px;
        }}
        [data-testid="stDataFrame"] {{
            overflow-x: auto;
        }}
    }}
    [data-testid="stDataFrame"], [data-testid="stTable"] {{
        border: 1px solid var(--sx-line);
        border-radius: 10px;
        overflow: hidden;
        background: var(--sx-panel);
    }}
    [data-testid="stAlert"], [data-testid="stNotification"], [data-testid="stToast"] {{
        background: var(--sx-panel-alt) !important;
        color: var(--sx-ink) !important;
        border: 1px solid var(--sx-line) !important;
        border-radius: 8px !important;
        box-shadow: none !important;
    }}
    [data-testid="stAlert"] p, [data-testid="stNotification"] p, [data-testid="stToast"] p {{
        color: var(--sx-ink) !important;
    }}
    [data-testid="stAlert"][kind="success"] {{ border-left: 3px solid #22c55e !important; }}
    [data-testid="stAlert"][kind="warning"] {{ border-left: 3px solid #eab308 !important; }}
    [data-testid="stAlert"][kind="error"] {{ border-left: 3px solid #ef4444 !important; }}
    [data-testid="stAlert"][kind="info"] {{ border-left: 3px solid #22d3ee !important; }}
    [data-testid="stExpander"], [data-testid="stExpander"] > details {{
        background: var(--sx-panel) !important;
        border: 1px solid var(--sx-line) !important;
        border-radius: 8px !important;
    }}
    [data-testid="stExpander"] summary, [data-testid="stExpander"] summary p,
    [data-testid="stExpander"] summary span {{
        color: var(--sx-ink) !important;
    }}
    [data-testid="stDataFrame"] [role="table"], [data-testid="stTable"] table {{
        background: var(--sx-panel) !important;
        color: var(--sx-ink) !important;
    }}
    [data-testid="stDataFrame"] * {{ border-color: var(--sx-line) !important; }}
    .sx-card {{
        background: var(--sx-panel);
        border: 1px solid var(--sx-line);
        border-radius: 10px;
        padding: 16px;
        min-height: 96px;
        box-shadow: 0 8px 24px rgba(2, 8, 23, 0.07);
    }}
    .sx-card-label {{
        color: var(--sx-muted);
        font-size: 0.72rem;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.06em;
    }}
    .sx-card-value {{
        color: var(--sx-ink);
        font-size: 1.7rem;
        font-weight: 760;
        margin-top: 5px;
    }}
    .sx-card-detail {{
        color: var(--sx-muted);
        font-size: 0.78rem;
        margin-top: 5px;
    }}
    .sx-card-link {{
        display: block;
        color: inherit;
        text-decoration: none;
        border: 0;
        outline: 0;
    }}
    .sx-card-link:hover,
    .sx-card-link:focus {{
        color: inherit;
        text-decoration: none;
        border: 0;
        outline: 0;
    }}
    .sx-card-link *,
    .sx-card-link *:hover,
    .sx-card-link *:focus {{
        color: inherit;
        text-decoration: none;
        border: none;
    }}
    .sx-page-header {{
        display: flex;
        align-items: center;
        justify-content: space-between;
        border-bottom: 1px solid var(--sx-line);
        padding: 4px 0 14px 0;
        margin-bottom: 14px;
    }}
    .sx-eyebrow {{
        color: var(--sx-primary);
        font-size: 0.68rem;
        font-weight: 800;
        letter-spacing: 0.12em;
        text-transform: uppercase;
    }}
    .sx-muted {{ color: var(--sx-muted); }}
    .sx-status-chip {{
        display: inline-block;
        border: 1px solid var(--sx-line);
        border-radius: 999px;
        background: var(--sx-panel-alt);
        color: var(--sx-muted);
        padding: 5px 10px;
        font-size: 0.75rem;
        font-weight: 700;
    }}
    .sx-nav-section {{
        color: var(--sx-muted);
        font-size: 0.66rem;
        font-weight: 800;
        letter-spacing: 0.10em;
        margin: 10px 8px 3px 8px;
        line-height: 1.2;
        height: 18px;
    }}
    .sx-logo {{
        display: flex;
        align-items: center;
        gap: 10px;
        padding: 8px 8px 14px 8px;
        color: var(--sx-ink);
        font-size: 1.05rem;
        font-weight: 800;
        letter-spacing: 0.04em;
    }}
    .sx-logo-mark {{
        width: 34px;
        height: 34px;
        border-radius: 8px;
        display: grid;
        place-items: center;
        background: linear-gradient(135deg, {colors["primary"]}, {colors["teal"]});
        color: #07111f;
        font-size: 0.9rem;
    }}
    div[data-testid="stExpander"], section[data-testid="stFileUploaderDropzone"] {{
        border: 1px solid var(--sx-line);
        border-radius: 10px;
        background: var(--sx-panel);
    }}
    .block-container {{
        padding-top: 0.75rem;
        padding-bottom: 2rem;
        max-width: 1480px;
    }}
    {"""
    [data-testid="stSidebar"] { display:none !important; width:0 !important; min-width:0 !important; }
    header[data-testid="stHeader"] { left:0 !important; width:100% !important; }
    [data-testid="stAppViewContainer"] { left:0 !important; width:100% !important; }
    .st-key-global_search { left:260px !important; width:min(520px, calc(100vw - 620px)) !important; }
    .sx-header-title { left:64px !important; }
    .st-key-sx-sidebar-toggle { left:12px !important; }
    """ if collapsed else ""}
    </style>
    """


def apply_theme() -> str:
    query_theme = st.query_params.get("theme")
    if query_theme in {"dark", "light"}:
        st.session_state["sentinelx_theme"] = str(query_theme)
    theme = st.session_state.setdefault("sentinelx_theme", "dark")
    collapsed = st.session_state.setdefault("sentinelx_sidebar_collapsed", False)
    st.markdown(theme_css(theme, collapsed), unsafe_allow_html=True)
    return theme


def render_sidebar_brand() -> None:
    st.sidebar.markdown(
        '<div class="sx-logo"><div class="sx-logo-mark">SX</div><div>SENTINELX</div></div>',
        unsafe_allow_html=True,
    )


def render_sidebar_navigation() -> str:
    sections: dict[str, list[str]] = {
        "WORKSPACE": ["Overview", "Live Event Monitoring", "Alerts", "Incidents"],
        "INVESTIGATION": ["Threat Hunting", "Network Security", "Endpoint Security", "Attack Timeline"],
        "THREAT INTELLIGENCE": ["MITRE ATT&CK", "IOC Investigation", "Threat Intelligence"],
        "ADMINISTRATION": ["Integrations", "Data Sources", "Detection Rules", "Response Automation", "System Health", "Settings"],
    }
    icons = {
        "Overview": "⌂",
        "Live Event Monitoring": "≋",
        "Alerts": "!",
        "Incidents": "◆",
        "Threat Hunting": "⌕",
        "Network Security": "◎",
        "Endpoint Security": "▣",
        "Attack Timeline": "◷",
        "MITRE ATT&CK": "M",
        "IOC Investigation": "◉",
        "Threat Intelligence": "TI",
        "Integrations": "⇄",
        "Data Sources": "◫",
        "Detection Rules": "⌁",
        "Response Automation": "▶",
        "System Health": "✓",
        "Settings": "⚙",
    }
    selected = st.session_state.setdefault("sentinelx_page", "Overview")
    for heading, pages in sections.items():
        st.sidebar.markdown(f'<div class="sx-nav-section">{heading}</div>', unsafe_allow_html=True)
        for page in pages:
            active = "primary" if page == selected else "secondary"
            if st.sidebar.button(
                f'{icons[page]}  {page}',
                key=f"nav_{heading}_{page}",
                use_container_width=True,
                type=active,
                help=f"Open {page}",
            ):
                selected = page
                st.session_state["sentinelx_page"] = page
                st.rerun()
    return selected


def render_header(
    title: str,
    subtitle: str,
    theme: str,
    notification_count: int = 0,
    notification_items: list[dict[str, object]] | None = None,
) -> None:
    left, center, right = st.columns([1.8, 3.2, 1.8])
    with left:
        if st.button("☰", key="sx-sidebar-toggle", help="Toggle sidebar"):
            st.session_state["sentinelx_sidebar_collapsed"] = not st.session_state.setdefault("sentinelx_sidebar_collapsed", False)
            st.rerun()
        st.markdown(
            f'<div class="sx-header-title"><span class="sx-eyebrow">SECURITY OPERATIONS</span>'
            f'<strong>{title}</strong></div>',
            unsafe_allow_html=True,
        )
    with center:
        st.text_input(
            "Global search",
            placeholder="Search events, alerts, endpoints, IPs...",
            label_visibility="collapsed",
            key="global_search",
        )
        st.markdown('<span class="sx-keyboard-shortcut">Ctrl/⌘ K</span>', unsafe_allow_html=True)
    with right:
        notification_label = f"🔔 {notification_count}" if notification_count else "🔔"
        with st.popover(notification_label, help="Security notifications", key="sx-notifications"):
            st.caption("Notifications")
            if notification_items:
                for item in notification_items[:8]:
                    label = str(item.get("title", "Security notification"))
                    severity = str(item.get("severity", "info")).upper()
                    if st.button(f"{severity} · {label}", key=f"notification-{item.get('fingerprint')}", use_container_width=True):
                        st.session_state["sentinelx_page"] = "Incidents"
                        st.rerun()
            else:
                st.caption("No unread security alerts.")

        if st.button("Light" if theme == "dark" else "Dark", key="sx-theme-toggle", help="Switch theme"):
            st.session_state["sentinelx_theme"] = "light" if theme == "dark" else "dark"
            st.query_params["theme"] = st.session_state["sentinelx_theme"]
            st.rerun()
        with st.popover("LA", help="Analyst profile", key="sx-profile"):
            st.caption("Local SOC Analyst")
            st.caption("Role: Analyst")
            if st.button("Settings", key="sx-profile-settings", use_container_width=True):
                st.session_state["sentinelx_page"] = "Settings"
                st.rerun()


def metric_card(label: str, value: int | str, detail: str = "", accent: str | None = None) -> str:
    border = f'border-top: 3px solid {accent};' if accent else ""
    return (
        f'<div class="sx-card" style="{border}">'
        f'<div class="sx-card-label">{label}</div>'
        f'<div class="sx-card-value">{value}</div>'
        f'<div class="sx-card-detail">{detail}</div>'
        "</div>"
    )


def status_chip(label: str, color: str | None = None) -> str:
    style = f"border-color:{color}; color:{color};" if color else ""
    return f'<span class="sx-status-chip" style="{style}">{label}</span>'
