from __future__ import annotations

import streamlit as st


SEVERITY_COLORS = {
    "critical": "#f43f5e",
    "high": "#fb923c",
    "medium": "#f59e0b",
    "low": "#38bdf8",
    "informational": "#94a3b8",
    "healthy": "#34d399",
}

SEVERITY_ORDER = ["critical", "high", "medium", "low"]

TONE_COLORS = {
    "healthy": SEVERITY_COLORS["healthy"],
    "critical": SEVERITY_COLORS["critical"],
    "high": SEVERITY_COLORS["high"],
    "medium": SEVERITY_COLORS["medium"],
    "low": SEVERITY_COLORS["low"],
    "info": "#5b8cff",
    "muted": SEVERITY_COLORS["informational"],
}


def _tokens(theme: str) -> dict[str, str]:
    if theme == "light":
        return {
            "app": "#f3f5fa",
            "panel": "#ffffff",
            "panel_alt": "#f6f8fc",
            "line": "#e3e8f0",
            "ink": "#0f172a",
            "muted": "#5b6b85",
            "sidebar": "#ffffff",
            "sidebar_alt": "#f6f8fc",
            "primary": "#2563eb",
            "primary_soft": "#e8efff",
            "accent": "#0e91b8",
            "grid": "#eef2f8",
            "shadow": "0 1px 2px rgba(15,23,42,.05), 0 10px 26px rgba(15,23,42,.07)",
            "shadow_sm": "0 1px 2px rgba(15,23,42,.06)",
        }
    return {
        "app": "#0a1020",
        "panel": "#111a2e",
        "panel_alt": "#16213b",
        "line": "#22304c",
        "ink": "#e8eefb",
        "muted": "#93a4c2",
        "sidebar": "#0c1424",
        "sidebar_alt": "#111a2e",
        "primary": "#5b8cff",
        "primary_soft": "#16233f",
        "accent": "#22d3ee",
        "grid": "#1b2740",
        "shadow": "0 1px 2px rgba(0,0,0,.45), 0 14px 34px rgba(0,0,0,.38)",
        "shadow_sm": "0 1px 2px rgba(0,0,0,.5)",
    }


def theme_css(theme: str) -> str:
    c = _tokens(theme)
    return f"""
    <style>
    :root {{
        --sx-app: {c["app"]};
        --sx-panel: {c["panel"]};
        --sx-panel-alt: {c["panel_alt"]};
        --sx-line: {c["line"]};
        --sx-ink: {c["ink"]};
        --sx-muted: {c["muted"]};
        --sx-sidebar: {c["sidebar"]};
        --sx-sidebar-alt: {c["sidebar_alt"]};
        --sx-primary: {c["primary"]};
        --sx-primary-soft: {c["primary_soft"]};
        --sx-accent: {c["accent"]};
        --sx-grid: {c["grid"]};
        --sx-shadow: {c["shadow"]};
        --sx-shadow-sm: {c["shadow_sm"]};
    }}

    html, body, [class*="css"] {{
        font-family: Inter, "Segoe UI", -apple-system, BlinkMacSystemFont, "Helvetica Neue", sans-serif;
    }}
    .stApp, [data-testid="stAppViewContainer"] {{ background: var(--sx-app); color: var(--sx-ink); }}
    ::selection {{ background: var(--sx-primary); color: #fff; }}

    #MainMenu, footer, footer[data-testid="stFooter"],
    [data-testid="stStatusWidget"], [data-testid="stDecoration"] {{ display: none !important; }}
    header[data-testid="stHeader"] {{ background: transparent !important; box-shadow: none !important; }}
    /* Keep the header toolbar itself visible: it hosts the sidebar expand control
       shown after the sidebar is collapsed. Hide only the deploy/toolbar action
       group so the chrome stays clean without removing the reopen button. */
    header[data-testid="stHeader"] [data-testid="stToolbarActions"] {{ display: none !important; }}

    /* Sidebar collapse + expand controls stay visible, aligned, and on-brand. */
    [data-testid="stSidebarCollapseButton"],
    [data-testid="stExpandSidebarButton"] {{ display: flex !important; visibility: visible !important; }}
    [data-testid="stSidebarCollapseButton"] button,
    [data-testid="stExpandSidebarButton"] button {{
        color: var(--sx-primary) !important;
        background: transparent !important;
        border: none !important;
        box-shadow: none !important;
        border-radius: 8px !important;
        min-height: 34px;
        height: 34px;
        padding: 0 8px;
    }}
    [data-testid="stSidebarCollapseButton"] button:hover,
    [data-testid="stExpandSidebarButton"] button:hover {{
        background: var(--sx-primary-soft) !important;
    }}

    .block-container, [data-testid="stMainBlockContainer"] {{
        max-width: 1500px !important;
        padding-top: 1.25rem !important;
        padding-bottom: 3rem !important;
    }}

    h1, h2, h3, h4, h5 {{ color: var(--sx-ink) !important; letter-spacing: -0.01em; }}
    p, li, span, label, .stMarkdown {{ color: var(--sx-ink); }}
    a {{ color: var(--sx-primary); }}

    /* ---------- Sidebar ---------- */
    [data-testid="stSidebar"] {{
        background: var(--sx-sidebar);
        border-right: 1px solid var(--sx-line);
    }}
    [data-testid="stSidebar"] [data-testid="stSidebarContent"] {{ padding-top: 0.5rem; }}
    [data-testid="stSidebar"] [data-testid="stVerticalBlock"] {{ gap: 0.1rem; }}
    [data-testid="stSidebar"] [data-testid="stMarkdown"] {{ margin: 0 !important; }}
    /* Streamlit adds a -16px bottom margin to markdown containers. On our custom
       sidebar blocks (brand + section labels) that makes the block overflow and the
       next element overlaps/clips it, so neutralize it here. */
    [data-testid="stSidebar"] [data-testid="stMarkdownContainer"] {{ margin-bottom: 0 !important; }}
    [data-testid="stSidebar"] hr {{ border-color: var(--sx-line); opacity: 0.8; margin: 0.7rem 0; }}
    [data-testid="stSidebar"] [data-testid="stCaptionContainer"],
    [data-testid="stSidebar"] [data-testid="stCaptionContainer"] p {{ color: var(--sx-muted) !important; }}

    [data-testid="stSidebar"] [data-testid="stButton"] button {{
        width: 100%;
        justify-content: flex-start;
        background: transparent !important;
        color: var(--sx-muted) !important;
        border: 1px solid transparent !important;
        border-radius: 10px;
        min-height: 40px;
        height: 40px;
        padding: 0 12px;
        font-weight: 600;
        box-shadow: none !important;
        transition: background .12s ease, color .12s ease;
    }}
    [data-testid="stSidebar"] [data-testid="stButton"] button:hover {{
        background: var(--sx-sidebar-alt) !important;
        color: var(--sx-ink) !important;
    }}
    [data-testid="stSidebar"] [data-testid="stButton"] button p {{
        color: inherit !important;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
        font-size: 0.88rem;
    }}
    /* Streamlit centers button contents; left-align nav items instead. */
    [data-testid="stSidebar"] [data-testid="stButton"] button > div,
    [data-testid="stSidebar"] [data-testid="stButton"] button > div > span {{
        justify-content: flex-start !important;
    }}
    [data-testid="stSidebar"] [data-testid="stButton"] button [data-testid="stMarkdownContainer"],
    [data-testid="stSidebar"] [data-testid="stButton"] button p {{
        text-align: left !important;
    }}
    [data-testid="stSidebar"] [data-testid="stButton"] button[kind="primary"] {{
        background: var(--sx-primary-soft) !important;
        color: var(--sx-primary) !important;
        border: 1px solid var(--sx-primary) !important;
    }}
    [data-testid="stSidebar"] [data-testid="stButton"] button[kind="primary"] p {{
        color: var(--sx-primary) !important;
        font-weight: 750;
    }}
    /* Fixed-width material icon keeps every nav label aligned to the same x. */
    [data-testid="stSidebar"] [data-testid="stButton"] button [data-testid="stIconMaterial"] {{
        font-size: 1.15rem;
        color: inherit !important;
        margin-right: 2px;
        vertical-align: middle;
    }}

    .sx-brand {{ display: flex; align-items: center; gap: 12px; padding: 6px 8px 12px; }}
    .sx-brand-mark {{
        width: 38px; height: 38px; border-radius: 11px; display: grid; place-items: center;
        font-weight: 850; font-size: 0.9rem; color: #06101f;
        background: linear-gradient(135deg, var(--sx-primary), var(--sx-accent));
        box-shadow: var(--sx-shadow);
    }}
    .sx-brand-text {{ display: flex; flex-direction: column; line-height: 1.15; }}
    .sx-brand-name {{ font-weight: 850; letter-spacing: 0.16em; font-size: 1rem; color: var(--sx-ink); }}
    .sx-brand-sub {{ font-size: 0.6rem; letter-spacing: 0.24em; color: var(--sx-muted); text-transform: uppercase; }}
    .sx-nav-label {{
        color: var(--sx-muted); font-size: 0.62rem; font-weight: 800; letter-spacing: 0.16em;
        line-height: 1.5; text-transform: uppercase;
        padding: 16px 0 6px 12px;
    }}

    /* ---------- Page header ---------- */
    .sx-page-head {{ padding: 2px 0 2px; }}
    .sx-eyebrow {{ color: var(--sx-primary); font-weight: 800; letter-spacing: 0.18em; font-size: 0.64rem; text-transform: uppercase; }}
    .sx-page-title {{ font-size: 1.5rem; font-weight: 820; color: var(--sx-ink); margin: 0.15rem 0 0.2rem; line-height: 1.15; }}
    .sx-page-sub {{ color: var(--sx-muted); font-size: 0.85rem; }}
    .sx-head-rule {{ height: 1px; background: var(--sx-line); margin: 14px 0 18px; }}

    /* ---------- Section headers ---------- */
    .sx-section {{ display: flex; align-items: baseline; gap: 10px; margin: 4px 0 12px; }}
    .sx-section-title {{ font-size: 1.02rem; font-weight: 760; color: var(--sx-ink); }}
    .sx-section-cap {{ color: var(--sx-muted); font-size: 0.8rem; }}

    /* ---------- KPI cards ---------- */
    .sx-kpi {{
        position: relative; overflow: hidden;
        background: var(--sx-panel);
        border: 1px solid var(--sx-line);
        border-radius: 14px;
        padding: 16px 18px 15px;
        box-shadow: var(--sx-shadow-sm);
        transition: transform .14s ease, box-shadow .14s ease, border-color .14s ease;
    }}
    .sx-kpi::before {{
        content: ""; position: absolute; left: 0; top: 0; bottom: 0; width: 4px;
        background: var(--sx-accent, var(--sx-line));
        border-radius: 14px 0 0 14px;
    }}
    /* Whole card is one clickable target, with no underlines anywhere inside. */
    [data-testid="stMarkdownContainer"] a.sx-kpi-link,
    a.sx-kpi-link,
    a.sx-kpi-link:link,
    a.sx-kpi-link:visited,
    a.sx-kpi-link:hover,
    a.sx-kpi-link:active,
    a.sx-kpi-link * {{
        text-decoration: none !important;
        color: inherit !important;
    }}
    a.sx-kpi-link {{
        display: block;
        width: 100%;
        outline: none;
        border-radius: 14px;
    }}
    a.sx-kpi-link .sx-kpi {{ height: 100%; cursor: pointer; }}
    [data-testid="stMarkdownContainer"] p:has(a.sx-kpi-link),
    [data-testid="stMarkdownContainer"]:has(> a.sx-kpi-link) {{ margin: 0; }}
    a.sx-kpi-link:hover .sx-kpi,
    a.sx-kpi-link:focus-visible .sx-kpi {{
        transform: translateY(-2px);
        box-shadow: var(--sx-shadow);
        border-color: var(--sx-primary);
    }}
    .sx-kpi-label {{ color: var(--sx-muted); font-size: 0.7rem; font-weight: 750; letter-spacing: 0.07em; text-transform: uppercase; }}
    .sx-kpi-value {{ color: var(--sx-ink); font-size: 1.85rem; font-weight: 800; line-height: 1.15; margin-top: 6px; }}
    .sx-kpi-detail {{ color: var(--sx-muted); font-size: 0.76rem; margin-top: 5px; }}

    /* ---------- Pills / chips ---------- */
    .sx-pill {{
        display: inline-flex; align-items: center; gap: 7px;
        padding: 5px 11px; border-radius: 999px;
        font-size: 0.73rem; font-weight: 700;
        border: 1px solid var(--sx-line);
        background: var(--sx-panel-alt);
        color: var(--sx-muted);
        margin-right: 8px;
    }}
    .sx-pill .sx-dot {{ width: 8px; height: 8px; border-radius: 50%; background: currentColor; }}
    .sx-badge {{
        display: inline-block; padding: 2px 9px; border-radius: 6px;
        font-size: 0.7rem; font-weight: 750; letter-spacing: 0.03em;
        background: var(--sx-panel-alt); border: 1px solid var(--sx-line); color: var(--sx-muted);
    }}
    .sx-muted {{ color: var(--sx-muted); }}

    /* ---------- Metrics (st.metric) ---------- */
    [data-testid="stMetric"] {{
        background: var(--sx-panel);
        border: 1px solid var(--sx-line);
        border-radius: 12px;
        padding: 14px 16px;
        box-shadow: var(--sx-shadow-sm);
    }}
    [data-testid="stMetricLabel"] p {{ color: var(--sx-muted); font-size: 0.78rem; font-weight: 650; }}
    [data-testid="stMetricValue"] {{ color: var(--sx-ink); font-weight: 760; }}

    /* ---------- Inputs ---------- */
    [data-baseweb="input"], [data-baseweb="textarea"], [data-baseweb="select"] > div {{
        background: var(--sx-panel) !important;
        border-color: var(--sx-line) !important;
        border-radius: 10px !important;
    }}
    [data-baseweb="input"] input, [data-baseweb="textarea"] textarea {{
        color: var(--sx-ink) !important;
        -webkit-text-fill-color: var(--sx-ink) !important;
        caret-color: var(--sx-primary) !important;
    }}
    input::placeholder, textarea::placeholder {{ color: var(--sx-muted) !important; opacity: 1 !important; }}
    [data-baseweb="popover"], [data-baseweb="menu"], [data-baseweb="listbox"],
    [role="listbox"], [role="option"], [role="dialog"], [data-testid="stPopoverBody"] {{
        background: var(--sx-panel) !important;
        border: 1px solid var(--sx-line) !important;
        border-radius: 12px !important;
        box-shadow: var(--sx-shadow) !important;
    }}
    [data-baseweb="popover"] *, [data-baseweb="menu"] *, [data-baseweb="listbox"] *,
    [role="option"] *, [role="dialog"] *, [data-testid="stPopoverBody"] * {{ color: var(--sx-ink) !important; }}
    [data-testid="stWidgetLabel"] p, [data-testid="stWidgetLabel"] label {{ color: var(--sx-muted) !important; }}

    /* ---------- Buttons (main) ---------- */
    [data-testid="stMainBlockContainer"] [data-testid="stButton"] button,
    [data-testid="stAppViewContainer"] [data-testid="stButton"] button {{
        background: var(--sx-panel) !important;
        color: var(--sx-ink) !important;
        border: 1px solid var(--sx-line) !important;
        border-radius: 10px;
        font-weight: 600;
        box-shadow: none !important;
        transition: border-color .12s ease, color .12s ease, background .12s ease;
    }}
    [data-testid="stMainBlockContainer"] [data-testid="stButton"] button:hover {{
        border-color: var(--sx-primary) !important;
        color: var(--sx-primary) !important;
    }}
    [data-testid="stMainBlockContainer"] [data-testid="stButton"] button[kind="primary"] {{
        background: var(--sx-primary) !important;
        color: #ffffff !important;
        border-color: var(--sx-primary) !important;
    }}
    [data-testid="stButton"] button p {{ color: inherit !important; }}
    [data-testid="stPopoverButton"], [data-testid="stPopoverButton"] p, [data-testid="stPopoverButton"] span {{
        color: var(--sx-ink) !important;
    }}
    [data-testid="stPopoverButton"] {{
        background: var(--sx-panel) !important;
        border: 1px solid var(--sx-line) !important;
        border-radius: 10px !important;
    }}

    /* ---------- Dataframes / tables ---------- */
    [data-testid="stDataFrame"], [data-testid="stTable"] {{
        border: 1px solid var(--sx-line);
        border-radius: 12px;
        overflow: hidden;
        background: var(--sx-panel);
        box-shadow: var(--sx-shadow-sm);
    }}
    [data-testid="stDataFrame"] * {{ border-color: var(--sx-line) !important; }}
    /* Bridge the active SentinelX theme into the glide-data-grid palette so the
       table body/header follow light/dark instead of the static base theme. */
    [data-testid="stDataFrame"],
    [data-testid="stDataFrameResizable"],
    [data-testid="stDataFrame"] *,
    [data-testid="stDataFrameResizable"] * {{
        --gdg-bg-cell: var(--sx-panel) !important;
        --gdg-bg-cell-medium: var(--sx-panel-alt) !important;
        --gdg-bg-header: var(--sx-panel-alt) !important;
        --gdg-bg-header-has-focus: var(--sx-panel-alt) !important;
        --gdg-bg-header-hovered: var(--sx-panel-alt) !important;
        --gdg-bg-bubble: var(--sx-panel-alt) !important;
        --gdg-bg-bubble-selected: var(--sx-primary) !important;
        --gdg-border-color: var(--sx-line) !important;
        --gdg-horizontal-border-color: var(--sx-line) !important;
        --gdg-vertical-border-color: var(--sx-line) !important;
        --gdg-accent-color: var(--sx-primary) !important;
        --gdg-accent-light: var(--sx-primary-soft) !important;
        --gdg-accent-fg: #ffffff !important;
        --gdg-link-color: var(--sx-primary) !important;
        --gdg-text-dark: var(--sx-ink) !important;
        --gdg-text-medium: var(--sx-muted) !important;
        --gdg-text-light: var(--sx-muted) !important;
        --gdg-text-bubble: var(--sx-ink) !important;
        --gdg-text-header: var(--sx-ink) !important;
        --gdg-text-group-header: var(--sx-ink) !important;
        --gdg-text-header-selected: #ffffff !important;
    }}

    /* ---------- Alerts / expanders / tabs ---------- */
    [data-testid="stAlert"] {{
        background: var(--sx-panel-alt) !important;
        color: var(--sx-ink) !important;
        border: 1px solid var(--sx-line) !important;
        border-radius: 10px !important;
    }}
    [data-testid="stAlert"] p {{ color: var(--sx-ink) !important; }}
    [data-testid="stAlert"][kind="success"] {{ border-left: 3px solid {SEVERITY_COLORS["healthy"]} !important; }}
    [data-testid="stAlert"][kind="warning"] {{ border-left: 3px solid {SEVERITY_COLORS["medium"]} !important; }}
    [data-testid="stAlert"][kind="error"] {{ border-left: 3px solid {SEVERITY_COLORS["critical"]} !important; }}
    [data-testid="stAlert"][kind="info"] {{ border-left: 3px solid var(--sx-primary) !important; }}
    [data-testid="stExpander"], [data-testid="stExpander"] > details {{
        background: var(--sx-panel) !important;
        border: 1px solid var(--sx-line) !important;
        border-radius: 12px !important;
    }}
    [data-testid="stExpander"] summary, [data-testid="stExpander"] summary p,
    [data-testid="stExpander"] summary span {{ color: var(--sx-ink) !important; }}
    [data-baseweb="tab-list"] {{ gap: 4px; border-bottom: 1px solid var(--sx-line); }}
    [data-baseweb="tab"] {{
        background: transparent !important; color: var(--sx-muted) !important;
        font-weight: 650; border-radius: 8px 8px 0 0;
    }}
    [data-baseweb="tab"][aria-selected="true"] {{ color: var(--sx-primary) !important; }}
    [data-baseweb="tab-highlight"] {{ background: var(--sx-primary) !important; }}
    [data-baseweb="tab-border"] {{ background: var(--sx-line) !important; }}

    /* ---------- Charts ---------- */
    [data-testid="stArrowVegaLiteChart"] {{ border-radius: 12px; }}
    </style>
    """


def theme_tokens(theme: str) -> dict[str, str]:
    """Expose the resolved design tokens so charts/tables can match the theme."""
    return _tokens(theme)


def apply_theme() -> str:
    query_theme = st.query_params.get("theme")
    if query_theme in {"dark", "light"}:
        st.session_state["sentinelx_theme"] = str(query_theme)
    theme = st.session_state.setdefault("sentinelx_theme", "light")
    st.markdown(theme_css(theme), unsafe_allow_html=True)
    return theme


def render_sidebar_brand() -> None:
    st.sidebar.markdown(
        '<div class="sx-brand">'
        '<div class="sx-brand-mark">SX</div>'
        '<div class="sx-brand-text">'
        '<span class="sx-brand-name">SENTINELX</span>'
        '<span class="sx-brand-sub">Security Operations</span>'
        '</div></div>',
        unsafe_allow_html=True,
    )


NAV_SECTIONS: dict[str, list[str]] = {
    "Monitor": ["Overview", "Alerts", "Incidents", "Live Events"],
    "Investigate": ["Threat Hunting", "Endpoints", "Network", "ATT&CK Coverage"],
    "Intelligence": ["Threat Intelligence"],
    "Operations": ["Detection Rules", "Data Sources", "System Health", "Settings"],
}

NAV_ICONS = {
    "Overview": "dashboard",
    "Alerts": "notifications",
    "Incidents": "report",
    "Live Events": "sensors",
    "Threat Hunting": "travel_explore",
    "Endpoints": "devices",
    "Network": "lan",
    "ATT&CK Coverage": "radar",
    "Threat Intelligence": "shield",
    "Detection Rules": "rule",
    "Data Sources": "database",
    "System Health": "monitor_heart",
    "Settings": "settings",
}


def render_sidebar_navigation() -> str:
    selected = st.session_state.setdefault("sentinelx_page", "Overview")
    if selected not in NAV_ICONS:
        selected = "Overview"
        st.session_state["sentinelx_page"] = selected
    for heading, pages in NAV_SECTIONS.items():
        st.sidebar.markdown(f'<div class="sx-nav-label">{heading}</div>', unsafe_allow_html=True)
        for page in pages:
            active = "primary" if page == selected else "secondary"
            if st.sidebar.button(
                page,
                key=f"nav_{heading}_{page}",
                width="stretch",
                type=active,
                icon=f":material/{NAV_ICONS[page]}:",
                help=f"Open {page}",
            ):
                st.session_state["sentinelx_page"] = page
                st.rerun()
    return selected


def page_header(title: str, subtitle: str = "") -> None:
    st.markdown(
        f'<div class="sx-page-head">'
        f'<div class="sx-eyebrow">Security Operations</div>'
        f'<div class="sx-page-title">{title}</div>'
        f'<div class="sx-page-sub">{subtitle}</div>'
        f'</div><div class="sx-head-rule"></div>',
        unsafe_allow_html=True,
    )


def render_header(
    title: str,
    subtitle: str,
    theme: str,
    notification_count: int = 0,
    notification_items: list[dict[str, object]] | None = None,
) -> None:
    title_col, search_col, action_col = st.columns([3.4, 2.4, 1.5], vertical_alignment="center")
    with title_col:
        page_header(title, subtitle)
    with search_col:
        st.text_input(
            "Global search",
            placeholder="Search events, alerts, endpoints, IPs…",
            label_visibility="collapsed",
            key="global_search",
        )
    with action_col:
        notif_label = f"🔔 {notification_count}" if notification_count else "🔔"
        btn_col, theme_col = st.columns([1.1, 1])
        with btn_col:
            with st.popover(notif_label, help="Security notifications", width="stretch"):
                st.caption("Notifications")
                if notification_items:
                    for item in notification_items[:8]:
                        label = str(item.get("title", "Security notification"))
                        severity = str(item.get("severity", "info")).upper()
                        if st.button(
                            f"{severity} · {label}",
                            key=f"notification-{item.get('fingerprint')}",
                            width="stretch",
                        ):
                            st.session_state["sentinelx_page"] = "Incidents"
                            st.rerun()
                else:
                    st.caption("No unread security alerts.")
        with theme_col:
            if st.button(
                "🌙" if theme == "dark" else "☀",
                key="sx-theme-toggle",
                help="Switch theme",
                width="stretch",
            ):
                st.session_state["sentinelx_theme"] = "light" if theme == "dark" else "dark"
                st.query_params["theme"] = st.session_state["sentinelx_theme"]
                st.rerun()


def section_header(title: str, caption: str = "") -> None:
    cap = f'<span class="sx-section-cap">{caption}</span>' if caption else ""
    st.markdown(
        f'<div class="sx-section"><span class="sx-section-title">{title}</span>{cap}</div>',
        unsafe_allow_html=True,
    )


def metric_card(
    label: str,
    value: int | str,
    detail: str = "",
    accent: str | None = None,
) -> str:
    style = f' style="--sx-accent: {accent};"' if accent else ""
    return (
        f'<div class="sx-kpi"{style}>'
        f'<div class="sx-kpi-label">{label}</div>'
        f'<div class="sx-kpi-value">{value}</div>'
        f'<div class="sx-kpi-detail">{detail}</div>'
        '</div>'
    )


def metric_card_link(
    label: str,
    value: int | str,
    detail: str = "",
    accent: str | None = None,
    href: str = "",
) -> str:
    return f'<a class="sx-kpi-link" href="{href}">{metric_card(label, value, detail, accent)}</a>'


def status_chip(label: str, color: str | None = None) -> str:
    style = f' style="color:{color}; border-color:{color};"' if color else ""
    return f'<span class="sx-pill"{style}><span class="sx-dot"></span>{label}</span>'


def severity_badge(severity: str) -> str:
    color = SEVERITY_COLORS.get(str(severity).lower(), SEVERITY_COLORS["informational"])
    return f'<span class="sx-badge" style="color:{color}; border-color:{color};">{str(severity).upper()}</span>'
