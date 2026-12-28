from __future__ import annotations

import json
import ipaddress
import logging
import csv
import io
from datetime import datetime, timedelta, timezone
from typing import Any

import streamlit as st
import altair as alt
import pandas as pd
from zoneinfo import ZoneInfo

from sentinelx.config import Settings
from sentinelx.indexer import WazuhIndexerClient, WazuhIndexerError
from sentinelx.manager import WazuhManagerClient, WazuhManagerError
from sentinelx.storage import SentinelStore
from sentinelx.threat_intel import AbuseIPDBClient, ThreatIntelError
from sentinelx.attack import map_techniques
from sentinelx.ui import SEVERITY_COLORS, apply_theme, metric_card, render_header, render_sidebar_brand, render_sidebar_navigation, status_chip

logger = logging.getLogger(__name__)

IST = ZoneInfo("Asia/Kolkata")

st.set_page_config(page_title="SentinelX SOC", page_icon="SX", layout="wide", initial_sidebar_state="expanded")


@st.cache_resource
def _store_for(database_url: str) -> SentinelStore:
    store = SentinelStore(database_url)
    store.initialize()
    return store


def _indexer_status(settings: Settings) -> tuple[str, str]:
    if not settings.wazuh_configured:
        return "Not configured", "Wazuh Indexer credentials are not configured"
    try:
        with WazuhIndexerClient(settings) as client:
            client.check_connection()
        return "Connected", "Live Indexer connection check passed"
    except WazuhIndexerError as error:
        return "Degraded", str(error)


def _manager_agents(settings: Settings) -> list[Any]:
    with WazuhManagerClient(settings) as manager:
        return manager.get_agents()


def _manager_status(settings: Settings) -> tuple[str, str, list[Any]]:
    if not settings.wazuh_api_configured:
        return "Not configured", "Wazuh Manager credentials are not configured", []
    try:
        with WazuhManagerClient(settings) as manager:
            agents = manager.get_agents()
        return "Connected", f"{len(agents)} registered agent(s) returned", agents
    except WazuhManagerError as error:
        return "Unavailable", str(error), []


def _endpoint_status(status: str) -> str:
    normalized = status.strip().lower()
    if normalized in {"active", "connected"}:
        return "Connected"
    if normalized in {"disconnected", "never_connected"}:
        return "Disconnected"
    if normalized == "pending":
        return "Pending"
    return "Unknown"


def _format_time(value: Any) -> str:
    if not isinstance(value, datetime):
        return "N/A"
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(IST).strftime("%Y-%m-%d %H:%M:%S IST")


def _event_table(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "Time": _format_time(row.get("occurred_at")),
            "Host": row.get("host") or "N/A",
            "Severity": str(row.get("severity", "")).upper(),
            "Category": row.get("category") or "N/A",
            "Event ID": row.get("event_id") or row.get("rule_id") or "N/A",
            "Source IP": row.get("source_ip") or "N/A",
            "User": row.get("username") or "N/A",
            "Process": row.get("process_name") or "N/A",
            "Description": row.get("description") or "N/A",
        }
        for row in rows
    ]


def _event_csv(rows: list[dict[str, Any]]) -> str:
    buffer = io.StringIO()
    table_rows = _event_table(rows)
    if not table_rows:
        return ""
    writer = csv.DictWriter(buffer, fieldnames=list(table_rows[0]))
    writer.writeheader()
    writer.writerows(table_rows)
    return buffer.getvalue()


def _incident_table(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "Created": _format_time(row.get("created_at")),
            "Severity": str(row.get("severity", "")).upper(),
            "Status": row.get("status"),
            "Title": row.get("title"),
            "Host": row.get("host"),
            "Confidence": f"{row.get('confidence', 0)}%",
            "ATT&CK": ", ".join(row.get("mitre_techniques", [])),
        }
        for row in rows
    ]


def _status_line(settings: Settings, store: SentinelStore) -> None:
    last_success = store.get_value("wazuh_last_success")
    last_error = store.get_value("wazuh_last_error")
    indexer_status, indexer_evidence = _indexer_status(settings)
    if not settings.wazuh_configured:
        st.warning("Wazuh Indexer is not configured. No events have been generated or imported by SentinelX.")
    elif indexer_status == "Degraded":
        st.error(f"Indexer connection unavailable: {indexer_evidence}")
    elif last_success and not last_error:
        st.success(f"Indexer poll succeeded at {_format_time(datetime.fromisoformat(last_success))}")
    else:
        st.info("Indexer is configured; waiting for the first successful ingestion poll.")


def _overview(store: SentinelStore, settings: Settings) -> None:
    st.caption(f"Last updated: {_format_time(datetime.now(timezone.utc))}")
    metrics = store.dashboard_metrics()
    counts = metrics["active_alerts"]
    all_incidents = store.list_incidents(limit=1000)
    open_incident_count = sum(
        1 for incident in all_incidents
        if incident["status"] in {"open", "investigating", "new", "contained"}
    )
    endpoint_count = len(metrics["endpoints"])
    last_success = store.get_value("wazuh_last_success")
    active_agent_count: int | str = "N/A"
    disconnected_agent_count: int | str = "N/A"
    if settings.wazuh_api_configured:
        _, _, agents = _manager_status(settings)
        active_agent_count = sum(1 for agent in agents if _endpoint_status(agent.status) == "Connected")
        disconnected_agent_count = sum(1 for agent in agents if _endpoint_status(agent.status) in {"Disconnected", "Unknown"})

    cards = st.columns(4)
    card_values = [
        ("TOTAL EVENTS", metrics["total_events"], "Real Wazuh documents", None),
        ("CRITICAL ALERTS", counts.get("critical", 0), "Open SentinelX detections", SEVERITY_COLORS["critical"]),
        ("HIGH ALERTS", counts.get("high", 0), "Open SentinelX detections", SEVERITY_COLORS["high"]),
        ("MEDIUM ALERTS", counts.get("medium", 0), "Open SentinelX detections", SEVERITY_COLORS["medium"]),
    ]
    for column, (label, value, detail, accent) in zip(cards, card_values):
        with column:
            severity = label.removesuffix(" ALERTS").lower()
            if severity in {"critical", "high", "medium"}:
                st.markdown(
                    f'<a class="sx-card-link" style="text-decoration:none;display:block;" href="?sentinelx_page=Alerts&sentinelx_alert_severity={severity}&theme={st.session_state.get("sentinelx_theme", "dark")}">'
                    f'{metric_card(label, value, detail, accent)}</a>',
                    unsafe_allow_html=True,
                )
            elif label == "TOTAL EVENTS":
                st.markdown(
                    f'<a class="sx-card-link" style="text-decoration:none;display:block;" href="?sentinelx_page=Live%20Event%20Monitoring&theme={st.session_state.get("sentinelx_theme", "dark")}">'
                    f'{metric_card(label, value, detail, accent)}</a>',
                    unsafe_allow_html=True,
                )
            else:
                st.markdown(metric_card(label, value, detail, accent), unsafe_allow_html=True)

    cards = st.columns(4)
    card_values = [
        ("LOW ALERTS", counts.get("low", 0), "Open SentinelX detections", SEVERITY_COLORS["low"]),
        ("OPEN INCIDENTS", open_incident_count, "New or active investigations", SEVERITY_COLORS["medium"]),
        ("ACTIVE ENDPOINTS", active_agent_count if settings.wazuh_api_configured else endpoint_count, "Manager verified" if settings.wazuh_api_configured else "Observed in telemetry", SEVERITY_COLORS["healthy"]),
        ("DISCONNECTED", disconnected_agent_count, "Wazuh Manager status" if settings.wazuh_api_configured else "Manager API not configured", SEVERITY_COLORS["informational"]),
    ]
    for column, (label, value, detail, accent) in zip(cards, card_values):
        with column:
            if label == "LOW ALERTS":
                st.markdown(
                    f'<a class="sx-card-link" style="text-decoration:none;display:block;" href="?sentinelx_page=Alerts&sentinelx_alert_severity=low&theme={st.session_state.get("sentinelx_theme", "dark")}">'
                    f'{metric_card(label, value, detail, accent)}</a>',
                    unsafe_allow_html=True,
                )
            elif label in {"OPEN INCIDENTS", "ACTIVE ENDPOINTS", "DISCONNECTED"}:
                destination = "Endpoint%20Security" if label in {"ACTIVE ENDPOINTS", "DISCONNECTED"} else "Incidents"
                st.markdown(
                    f'<a class="sx-card-link" style="text-decoration:none;display:block;" href="?sentinelx_page={destination}&theme={st.session_state.get("sentinelx_theme", "dark")}">'
                    f'{metric_card(label, value, detail, accent)}</a>',
                    unsafe_allow_html=True,
                )
            else:
                st.markdown(metric_card(label, value, detail, accent), unsafe_allow_html=True)

    status_left, status_right = st.columns([3, 1])
    with status_left:
        if not settings.wazuh_configured:
            st.info("Wazuh Indexer is not configured. No synthetic events are loaded.")
        elif last_success:
            st.success(f"Last successful ingestion: {_format_time(datetime.fromisoformat(last_success))}")
        else:
            st.warning("Indexer is configured; no successful ingestion has been recorded.")
    with status_right:
        indexer_status, _ = _indexer_status(settings)
        manager_status, _, _ = _manager_status(settings)
        indexer_connected = indexer_status == "Connected"
        manager_connected = manager_status == "Connected"
        st.markdown(
            status_chip(
                indexer_status.upper(),
                SEVERITY_COLORS["healthy"] if indexer_connected else SEVERITY_COLORS["informational"],
            )
            + status_chip(
                f"WAZUH SERVER {manager_status.upper()}",
                SEVERITY_COLORS["healthy"] if manager_connected else SEVERITY_COLORS["informational"],
            ),
            unsafe_allow_html=True,
        )

    left, right = st.columns([1.15, 1])
    with left:
        st.subheader("Endpoint status")
        if settings.wazuh_api_configured:
            manager_status, manager_evidence, agents = _manager_status(settings)
            endpoint_rows = [
                {
                    "Component": "Wazuh Server",
                    "Name": "Wazuh Manager",
                    "ID": "SERVER",
                    "Status": manager_status,
                    "IP": settings.wazuh_api_url,
                    "Operating system": "N/A",
                    "Last keepalive": "Live API check",
                }
            ]
            endpoint_rows.extend(
                [
                    {
                        "Component": "Endpoint",
                        "Name": agent.name,
                        "ID": agent.agent_id,
                        "Status": _endpoint_status(agent.status),
                        "IP": agent.ip,
                        "Operating system": " ".join(filter(None, (agent.os_name, agent.os_version))),
                        "Last keepalive": agent.last_keep_alive,
                    }
                    for agent in agents
                ]
            )
            st.dataframe(endpoint_rows, hide_index=True, use_container_width=True)
            if manager_status != "Connected":
                st.warning(f"Wazuh Manager API unavailable: {manager_evidence}")
            elif not agents:
                st.info("Wazuh Manager is connected, but no endpoints are registered.")
        elif metrics["endpoints"]:
            st.caption("Showing last telemetry observed; Wazuh connection status is not configured.")
            endpoint_rows = [
                {"Host": host, "Last event observed": _format_time(last_seen)}
                for host, last_seen in sorted(metrics["endpoints"].items())
            ]
            st.dataframe(endpoint_rows, hide_index=True, use_container_width=True)
        else:
            st.info("No endpoint telemetry observed yet.")
    with right:
        st.subheader("Event source distribution")
        if metrics["source_counts"]:
            chart_rows = [
                {"Source": source, "Events": count}
                for source, count in metrics["source_counts"].items()
            ]
            chart = (
                alt.Chart(pd.DataFrame(chart_rows))
                .mark_bar(cornerRadiusTopLeft=3, cornerRadiusTopRight=3)
                .encode(
                    x=alt.X("Events:Q", title="Events"),
                    y=alt.Y("Source:N", title=None, sort="-x"),
                    color=alt.Color("Source:N", legend=None, scale=alt.Scale(scheme="category10")),
                    tooltip=["Source:N", "Events:Q"],
                )
                .properties(height=250)
                .configure(background="#111e30")
                .configure_axis(labelColor="#94a3b8", titleColor="#94a3b8", gridColor="#25364b")
                .configure_view(stroke=None)
            )
            st.altair_chart(chart, use_container_width=True)
        else:
            st.info("No source distribution available.")

    lower_left, lower_right = st.columns([1, 1.15])
    with lower_left:
        st.subheader("Top source IPs")
        if metrics["top_source_ips"]:
            st.dataframe(
                [{"Source IP": address, "Events": count} for address, count in metrics["top_source_ips"]],
                hide_index=True,
                use_container_width=True,
            )
        else:
            st.info("No source IPs observed yet.")
    with lower_right:
        st.subheader("Detection history")
        incidents = store.list_incidents(limit=12)
        if incidents:
            st.dataframe(_incident_table(incidents), hide_index=True, use_container_width=True)
        else:
            st.info("No SentinelX detections yet.")

    st.subheader("Threat intelligence")
    if not settings.threat_intel_enabled or not settings.abuseipdb_api_key:
        st.info("External enrichment is disabled. No indicators are sent outside this system.")
    else:
        public_ips: list[str] = []
        for address, _ in metrics["top_source_ips"]:
            try:
                if ipaddress.ip_address(address).is_global:
                    public_ips.append(address)
            except ValueError:
                continue
        if not public_ips:
            st.info("No public source IPs are available to enrich.")
        else:
            selected_ip = st.selectbox("Public source IP", public_ips)
            cached = store.get_threat_intel(selected_ip)
            if st.button("Enrich selected IP"):
                if cached and cached["fetched_at"] > datetime.now(timezone.utc) - timedelta(hours=24):
                    st.info("Using the local enrichment result cached within the last 24 hours.")
                else:
                    try:
                        with AbuseIPDBClient(settings) as intel:
                            cached = intel.check_ip(selected_ip)
                        store.save_threat_intel(cached)
                        cached = store.get_threat_intel(selected_ip)
                    except (ValueError, ThreatIntelError):
                        logger.exception("Threat-intelligence lookup failed")
                        st.error("The selected IP could not be enriched. Check local logs for details.")
            if cached:
                score_col, report_col, country_col = st.columns(3)
                score_col.metric("Abuse confidence", f"{cached['abuse_confidence_score']}%")
                report_col.metric("Reports", cached["total_reports"])
                country_col.metric("Country", cached["country_code"] or "Unknown")
                st.caption(f"Provider: {cached['provider']} · Checked: {_format_time(cached['fetched_at'])}")

    st.subheader("Live event stream")
    events = store.list_events(limit=50)
    if events:
        st.dataframe(_event_table(events), hide_index=True, use_container_width=True)
    else:
        st.info("Waiting for genuine endpoint events from Wazuh.")


def _events_view(store: SentinelStore) -> None:
    st.subheader("Live Event Explorer")
    unfiltered = store.list_events(limit=1000)
    if not unfiltered:
        st.info("No events have been ingested.")
        return

    filter_col, search_col = st.columns([3, 2])
    with filter_col:
        severities = sorted({str(row["severity"]).upper() for row in unfiltered})
        selected_severities = st.multiselect("Severity", severities, default=[])
    with search_col:
        search = st.text_input("Search", placeholder="Host, IP, user, process, description")

    hosts = sorted({str(row["host"]) for row in unfiltered if row["host"]})
    categories = sorted({str(row["category"]) for row in unfiltered if row["category"]})
    event_ids = sorted({str(row["event_id"]) for row in unfiltered if row["event_id"]})
    source_ips = sorted({str(row["source_ip"]) for row in unfiltered if row["source_ip"]})
    processes = sorted({str(row["process_name"]) for row in unfiltered if row["process_name"]})
    usernames = sorted({str(row["username"]) for row in unfiltered if row["username"]})

    host_col, id_col, category_col = st.columns(3)
    selected_hosts = host_col.multiselect("Host", hosts)
    selected_event_ids = id_col.multiselect("Event ID", event_ids)
    selected_categories = category_col.multiselect("Category", categories)
    ip_col, process_col, time_col = st.columns(3)
    selected_source_ips = ip_col.multiselect("Source IP", source_ips)
    selected_processes = process_col.multiselect("Process", processes)
    time_range = time_col.selectbox("Time range", ["All", "15 minutes", "1 hour", "24 hours", "7 days"])
    username_col, sort_col, limit_col = st.columns(3)
    selected_usernames = username_col.multiselect("Username", usernames)
    sort_direction = sort_col.selectbox("Sort", ["Newest first", "Oldest first"])
    result_limit = limit_col.selectbox("Rows", [250, 500, 1000], index=1)
    range_minutes = {"15 minutes": 15, "1 hour": 60, "24 hours": 1440, "7 days": 10080}
    since = datetime.now(timezone.utc) - timedelta(minutes=range_minutes[time_range]) if time_range in range_minutes else None

    events = store.search_events(
        search=search,
        severities=selected_severities,
        hosts=selected_hosts,
        event_ids=selected_event_ids,
        source_ips=selected_source_ips,
        usernames=selected_usernames,
        processes=selected_processes,
        categories=selected_categories,
        since=since,
        limit=result_limit,
    )
    if not events:
        st.info("No events match the selected filters.")
        return
    if sort_direction == "Oldest first":
        events = list(reversed(events))

    page_size = 50
    page_count = max(1, (len(events) + page_size - 1) // page_size)
    page = st.number_input("Page", min_value=1, max_value=page_count, value=1)
    start = (int(page) - 1) * page_size
    paged = events[start:start + page_size]
    table_col, export_col = st.columns([4, 1])
    table_col.caption(f"{len(events)} matching events · Page {page} of {page_count}")
    export_col.download_button(
        "Export CSV",
        data=_event_csv(events),
        file_name="sentinelx-events.csv",
        mime="text/csv",
        use_container_width=True,
    )
    export_col.download_button(
        "Export JSON",
        data=json.dumps(events, indent=2, default=str),
        file_name="sentinelx-events.json",
        mime="application/json",
        use_container_width=True,
    )

    st.dataframe(_event_table(paged), hide_index=True, use_container_width=True)

    selected_key = st.selectbox(
        "Open event investigation",
        [f"{row['source_index']}:{row['source_document_id']}" for row in paged],
        format_func=lambda key: next(
            f"{row['occurred_at']} · {row['host']} · {row['description']}"
            for row in paged
            if f"{row['source_index']}:{row['source_document_id']}" == key
        ),
    )
    selected_event = next(
        row for row in paged
        if f"{row['source_index']}:{row['source_document_id']}" == selected_key
    )
    with st.expander("Event investigation panel", expanded=True):
        detail_left, detail_right = st.columns(2)
        detail_left.markdown(
            f"**Timestamp:** {_format_time(selected_event['occurred_at'])}<br>"
            f"**Host:** {selected_event['host']}<br>"
            f"**Severity:** {str(selected_event['severity']).upper()}<br>"
            f"**Event ID:** {selected_event['event_id'] or 'Unknown'}",
            unsafe_allow_html=True,
        )
        detail_right.markdown(
            f"**Source IP:** {selected_event['source_ip'] or 'Unknown'}<br>"
            f"**Destination IP:** {selected_event['destination_ip'] or 'Unknown'}<br>"
            f"**Username:** {selected_event['username'] or 'Unknown'}<br>"
            f"**Process:** {selected_event['process_name'] or 'Unknown'}",
            unsafe_allow_html=True,
        )
        st.markdown(f"**Category:** {selected_event['category']}  ·  **Description:** {selected_event['description']}")
        st.json(selected_event["raw_event"])


def _incidents_view(store: SentinelStore) -> None:
    st.subheader("Incidents")
    with st.expander("Create incident", expanded=False):
        with st.form("create-manual-incident"):
            title = st.text_input("Incident title")
            severity = st.selectbox("Severity", ["low", "medium", "high", "critical"])
            host = st.text_input("Affected endpoint")
            description = st.text_area("Description")
            analyst = st.text_input("Assigned analyst")
            notes = st.text_area("Initial analyst notes")
            submitted = st.form_submit_button("Create incident")
        if submitted:
            try:
                incident = store.create_manual_incident(
                    title=title,
                    severity=severity,
                    host=host,
                    description=description,
                    analyst_notes=notes,
                )
                if analyst.strip():
                    store.assign_incident(incident["fingerprint"], analyst)
                st.success("Incident created.")
                st.rerun()
            except (KeyError, ValueError) as error:
                st.error(str(error))

    incidents = store.list_incidents(limit=500)
    if not incidents:
        st.info("No incidents have been generated by SentinelX detections.")
        return
    selected_fingerprint = st.selectbox(
        "Incident",
        [row["fingerprint"] for row in incidents],
        format_func=lambda fingerprint: next(
            f"{row['severity'].upper()} · {row['title']} · {row['host']}"
            for row in incidents
            if row["fingerprint"] == fingerprint
        ),
    )
    incident = store.get_incident(selected_fingerprint)
    if incident is None:
        st.error("Incident no longer exists.")
        return
    st.markdown(f"### {incident['title']}")
    st.write(incident["description"])
    info_left, info_right = st.columns(2)
    info_left.write(f"**Severity:** {incident['severity'].upper()}  ·  **Confidence:** {incident['confidence']}%")
    info_right.write(f"**Host:** {incident['host']}  ·  **Created:** {_format_time(incident['created_at'])}")
    st.write(f"**MITRE ATT&CK:** {', '.join(incident['mitre_techniques']) or 'Not mapped'}")
    st.write(f"**Tactics:** {', '.join(incident['mitre_tactics']) or 'Not mapped'}")

    timeline_left, timeline_right = st.columns(2)
    timeline_left.markdown(
        f"**Created:** {_format_time(incident['created_at'])}<br>"
        f"**Updated:** {_format_time(incident['updated_at'])}",
        unsafe_allow_html=True,
    )
    timeline_right.markdown(
        f"**Assigned analyst:** {store.get_incident_assignment(selected_fingerprint)}<br>"
        f"**Resolution:** {_format_time(incident['resolved_at']) if incident['resolved_at'] else 'Open'}",
        unsafe_allow_html=True,
    )

    evidence = store.get_events(incident["evidence_keys"])
    st.subheader("Evidence")
    if evidence:
        st.dataframe(_event_table(evidence), hide_index=True, use_container_width=True)
        with st.expander("Raw source records"):
            for record in evidence:
                st.json(record["raw_event"])
    else:
        st.warning("The source evidence is no longer present in the SentinelX event store.")

    with st.form(f"incident-workflow-{selected_fingerprint}"):
        statuses = ["new", "open", "investigating", "contained", "resolved", "closed"]
        current_status = incident["status"] if incident["status"] in statuses else "open"
        status = st.selectbox("Investigation status", statuses, index=statuses.index(current_status))
        analyst = st.text_input("Assigned analyst", value=store.get_incident_assignment(selected_fingerprint))
        notes = st.text_area("Analyst notes", value=incident["analyst_notes"], height=130)
        submitted = st.form_submit_button("Save investigation")
    if submitted:
        store.update_incident(selected_fingerprint, status, notes)
        if analyst.strip():
            store.assign_incident(selected_fingerprint, analyst)
        st.success("Investigation updated.")
        st.rerun()

    st.divider()
    st.subheader("Response requests")
    st.caption("Approval is an audit record only. SentinelX does not execute endpoint or network actions.")
    action_labels = {
        "Escalate to SOC lead": "escalate_to_soc_lead",
        "Preserve source logs": "preserve_source_logs",
        "Request manual endpoint review": "request_manual_endpoint_review",
    }
    with st.form(f"response-request-{selected_fingerprint}"):
        action_label = st.selectbox("Requested action", list(action_labels))
        requester = st.text_input("Requested by")
        rationale = st.text_area("Rationale", height=90)
        request_submitted = st.form_submit_button("Submit response request")
    if request_submitted:
        try:
            store.create_response_request(
                selected_fingerprint,
                action_labels[action_label],
                rationale,
                requester,
            )
            st.success("Response request recorded for analyst review.")
            st.rerun()
        except (KeyError, ValueError) as error:
            st.error(str(error))

    for response_request in store.list_response_requests(selected_fingerprint):
        st.markdown(
            f"**{response_request['action'].replace('_', ' ').title()}** · "
            f"{response_request['status'].upper()} · requested by {response_request['requested_by']}"
        )
        st.write(response_request["rationale"])
        transitions = {
            "pending": ["approved", "rejected"],
            "approved": ["completed"],
        }.get(response_request["status"], [])
        if transitions:
            with st.form(f"response-review-{response_request['request_id']}"):
                decision = st.selectbox("Decision", transitions)
                reviewer = st.text_input("Reviewed by", key=f"reviewer-{response_request['request_id']}")
                decision_notes = st.text_input("Decision notes")
                review_submitted = st.form_submit_button("Record decision")
            if review_submitted:
                try:
                    store.update_response_request(
                        response_request["request_id"],
                        decision,
                        reviewer,
                        decision_notes,
                    )
                    st.success("Decision recorded. Any approved task must be carried out manually.")
                    st.rerun()
                except (KeyError, ValueError) as error:
                    st.error(str(error))


def _threat_hunting_view(store: SentinelStore) -> None:
    st.subheader("Threat Hunting")
    templates = {
        "Brute-force attempts": "failed login authentication password",
        "Failed logins": "failed login authentication failure",
        "Suspicious PowerShell": "powershell encodedcommand downloadstring invoke-expression",
        "Privilege escalation": "privilege escalation sudo administrator",
        "Suspicious process execution": "mimikatz mshta regsvr32 rundll32",
        "Persistence activity": "run startup cron systemd authorized_keys",
        "Unusual network connections": "connection destination network",
        "Account manipulation": "account useradd passwd groupadd",
    }
    template = st.selectbox("Investigation template", list(templates))
    custom_query = st.text_input("Additional query", placeholder="Optional literal text")
    query = f"{templates[template]} {custom_query}".strip()
    since_option = st.selectbox("Lookback", ["15 minutes", "1 hour", "24 hours", "7 days", "All"])
    range_minutes = {"15 minutes": 15, "1 hour": 60, "24 hours": 1440, "7 days": 10080}
    since = datetime.now(timezone.utc) - timedelta(minutes=range_minutes[since_option]) if since_option in range_minutes else None

    if st.button("Run hunt", type="primary"):
        terms = [term for term in custom_query.split() if term]
        rows = store.search_events(search=custom_query or templates[template].split()[0], since=since, limit=1000)
        if terms:
            terms_lower = [term.lower() for term in terms]
            rows = [
                row for row in rows
                if any(term in json.dumps(row, default=str).lower() for term in terms_lower)
            ]
        st.caption(f"{len(rows)} matching stored events")
        if rows:
            st.dataframe(_event_table(rows), hide_index=True, use_container_width=True)
            st.download_button("Export hunt results", json.dumps(rows, indent=2, default=str), "sentinelx-hunt.json", "application/json")
        else:
            st.info("No matching telemetry was found in the stored Wazuh events.")


def _endpoint_view(store: SentinelStore, settings: Settings) -> None:
    st.subheader("Endpoint Security")
    events = store.list_events(limit=5000)
    manager_agents: dict[str, Any] = {}
    manager_status: str = "Not configured"
    if settings.wazuh_api_configured:
        try:
            manager_status = "Verified"
            manager_agents = {agent.name: agent for agent in _manager_agents(settings)}
        except WazuhManagerError:
            manager_status = "Unavailable"
    st.caption(f"Wazuh Manager API: {manager_status}")
    endpoints: dict[str, dict[str, Any]] = {}
    for event in events:
        host = event["host"] or "Unknown"
        current = endpoints.setdefault(host, {"Host": host, "Events": 0, "Last event": event["occurred_at"], "Sources": set()})
        current["Events"] += 1
        current["Sources"].add(event["source"])
        if event["occurred_at"] > current["Last event"]:
            current["Last event"] = event["occurred_at"]
    if not endpoints:
        st.info("No endpoint telemetry has been stored.")
        return
    rows = [
        {
            "Hostname": host,
            "Agent ID": getattr(manager_agents.get(host), "agent_id", "N/A"),
            "IP address": getattr(manager_agents.get(host), "ip", "N/A"),
            "Operating system": " ".join(filter(None, (
                getattr(manager_agents.get(host), "os_name", None),
                getattr(manager_agents.get(host), "os_version", None),
            ))).strip() or "N/A",
            "Agent status": getattr(manager_agents.get(host), "status", "Not verified"),
            "Event count": item["Events"],
            "Last event": _format_time(item["Last event"]),
            "Sources": ", ".join(sorted(item["Sources"])),
            "Status": "Observed",
        }
        for host, item in sorted(endpoints.items())
    ]
    st.dataframe(rows, hide_index=True, use_container_width=True)
    selected_host = st.selectbox("Investigate endpoint", [row["Hostname"] for row in rows])
    host_events = [row for row in events if row["host"] == selected_host]
    st.caption(f"{len(host_events)} stored events for {selected_host}")
    st.dataframe(_event_table(host_events[:500]), hide_index=True, use_container_width=True)


def _network_field(raw_event: dict[str, Any], *paths: tuple[str, ...]) -> str:
    for path in paths:
        value: Any = raw_event
        for key in path:
            if not isinstance(value, dict):
                value = None
                break
            value = value.get(key)
        if value not in (None, ""):
            return str(value)
    return "N/A"


def _network_view(store: SentinelStore) -> None:
    st.subheader("Network Security")
    events = [row for row in store.list_events(limit=5000) if row["category"] == "network" or row["destination_ip"]]
    if not events:
        st.info("No destination-IP network telemetry is available in the stored events.")
        return
    st.dataframe(
        [
            {
                "Time": _format_time(row["occurred_at"]),
                "Host": row["host"],
                "Source IP": row["source_ip"] or "Unknown",
                "Destination IP": row["destination_ip"] or "Unknown",
                "Source port": _network_field(
                    row["raw_event"],
                    ("source", "port"),
                    ("data", "srcport"),
                    ("srcport",),
                ),
                "Destination port": _network_field(
                    row["raw_event"],
                    ("destination", "port"),
                    ("data", "dstport"),
                    ("dstport",),
                ),
                "Protocol": _network_field(
                    row["raw_event"],
                    ("network", "transport"),
                    ("protocol",),
                ),
                "Category": row["category"],
            }
            for row in events
        ],
        hide_index=True,
        use_container_width=True,
    )


def _detection_rules_view(store: SentinelStore) -> None:
    st.subheader("Detection Rules")
    rules = [
        ("SUSP-POWERSHELL", "Suspicious PowerShell command", "High", "T1059.001", "Encoded/download indicators in PowerShell command lines"),
        ("SUSP-UTILITY", "Sensitive utility execution", "High", "T1003/T1218", "Mimikatz, mshta, regsvr32, rundll32 process names"),
        ("AUTH-BRUTE-FORCE", "Repeated failed logins", "High/Critical", "T1110", "Threshold-based authentication failure correlation"),
        ("PRIV-ESCALATION", "Privilege escalation signal", "Medium+", "Mapped by event", "Wazuh privilege escalation category or groups"),
        ("PERSISTENCE", "Persistence activity", "High", "T1053/T1547/T1098", "Run keys, startup, cron, systemd, SSH keys"),
        ("NETWORK-NOVELTY", "New network destination", "Medium", "None", "Destination not seen after a 20-event host baseline"),
    ]
    st.dataframe(
        [{"Rule": r[0], "Description": r[1], "Severity": r[2], "MITRE": r[3], "Condition": r[4], "State": "Enabled"} for r in rules],
        hide_index=True,
        use_container_width=True,
    )
    st.caption("Enabled states reflect the current local DetectionEngine implementation. No rule is simulated or externally deployed.")


def _response_view(store: SentinelStore) -> None:
    st.subheader("Response Automation")
    st.warning("SentinelX response actions are audit-only. No endpoint isolation or network blocking is executed.")
    incidents = store.list_incidents(limit=500)
    if not incidents:
        st.info("No incidents are available for response requests.")
        return
    fingerprint = st.selectbox(
        "Incident",
        [row["fingerprint"] for row in incidents],
        format_func=lambda key: next(f"{row['severity'].upper()} · {row['title']} · {row['host']}" for row in incidents if row["fingerprint"] == key),
    )
    action = st.selectbox(
        "Requested action",
        ["Escalate to SOC lead", "Preserve source logs", "Request manual endpoint review"],
    )
    action_keys = {
        "Escalate to SOC lead": "escalate_to_soc_lead",
        "Preserve source logs": "preserve_source_logs",
        "Request manual endpoint review": "request_manual_endpoint_review",
    }
    requested_by = st.text_input("Requested by")
    rationale = st.text_area("Rationale")
    if st.button("Record response request", type="primary"):
        try:
            store.create_response_request(fingerprint, action_keys[action], rationale, requested_by)
            st.success("Response request recorded.")
            st.rerun()
        except (KeyError, ValueError) as error:
            st.error(str(error))


def _data_sources_view(store: SentinelStore, settings: Settings) -> None:
    st.subheader("Data Sources")
    last_success = store.get_value("wazuh_last_success")
    indexer_status, _ = _indexer_status(settings)
    manager_status, manager_evidence, agents = _manager_status(settings)
    st.dataframe(
        [
            {
                "Source": "Wazuh Indexer",
                "Type": "OpenSearch event stream",
                "Status": indexer_status,
                "Endpoint": settings.wazuh_indexer_url or "N/A",
                "Index": settings.wazuh_index_pattern,
                "Last success": _format_time(datetime.fromisoformat(last_success)) if last_success else "N/A",
            },
            {
                "Source": "Wazuh Manager",
                "Type": "Agent status API",
                "Status": manager_status,
                "Endpoint": settings.wazuh_api_url or "N/A",
                "Index": "N/A",
                "Last success": f"{len(agents)} registered agent(s)" if manager_status == "Connected" else manager_evidence,
            },
        ],
        hide_index=True,
        use_container_width=True,
    )
    st.caption("Live ingestion uses the Wazuh Indexer. The Manager API is used only for agent status.")


def _system_health_view(store: SentinelStore, settings: Settings) -> None:
    st.subheader("System Health")
    last_success = store.get_value("wazuh_last_success")
    last_error = store.get_value("wazuh_last_error")
    indexer_status, indexer_evidence = _indexer_status(settings)
    manager_status, manager_evidence, agents = _manager_status(settings)
    status_rows = [
        {"Component": "Wazuh Indexer", "Status": indexer_status, "Evidence": indexer_evidence},
        {"Component": "Wazuh Manager", "Status": manager_status, "Evidence": manager_evidence},
        {"Component": "Database", "Status": "Healthy", "Evidence": settings.database_url},
        {"Component": "Event ingestion", "Status": "Connected" if indexer_status == "Connected" and last_success and not last_error else "Degraded", "Evidence": _format_time(datetime.fromisoformat(last_success)) if last_success else "No successful ingestion"},
        {"Component": "SSH tunnel", "Status": "Required" if settings.wazuh_indexer_url.startswith("https://127.0.0.1") else "Not required", "Evidence": settings.wazuh_indexer_url},
        {"Component": "Threat intelligence", "Status": "Enabled" if settings.threat_intel_enabled and settings.abuseipdb_api_key else "Disabled", "Evidence": "AbuseIPDB integration" if settings.threat_intel_enabled else "Privacy-safe default"},
    ]
    st.dataframe(status_rows, hide_index=True, use_container_width=True)
    if last_error:
        st.error(f"Latest ingestion error: {last_error}")


def _alerts_view(store: SentinelStore) -> None:
    st.subheader("Security Alerts")
    incidents = store.list_incidents(limit=500)
    if not incidents:
        st.info("No SentinelX detections are currently available. Wazuh events are not automatically treated as alerts.")
        return

    severity_options = ["critical", "high", "medium", "low"]
    severity_filter = st.multiselect(
        "Severity",
        severity_options,
        default=st.session_state.pop("sentinelx_alert_severity", []),
        key="sentinelx_alert_severity_filter",
    )
    status_filter = st.multiselect(
        "Status",
        ["new", "open", "investigating", "contained", "resolved", "closed"],
        default=[],
        key="sentinelx_alert_status_filter",
    )
    filtered = [
        row for row in incidents
        if (not severity_filter or row["severity"] in severity_filter)
        and (not status_filter or row["status"] in status_filter)
    ]
    if not filtered:
        st.info("No alerts match the selected filters.")
        return

    rows = [
        {
            "Timestamp": _format_time(row["created_at"]),
            "Severity": str(row["severity"]).upper(),
            "Status": str(row["status"]).upper(),
            "Detection rule": row["title"],
            "Host": row["host"],
            "Confidence": f"{row['confidence']}%",
            "MITRE": ", ".join(row["mitre_techniques"]) or "N/A",
        }
        for row in filtered
    ]
    st.dataframe(rows, hide_index=True, use_container_width=True)

    fingerprints = [row["fingerprint"] for row in filtered]
    selected = st.selectbox(
        "Open alert",
        fingerprints,
        format_func=lambda key: next(
            f"{row['severity'].upper()} · {row['title']} · {row['host']} · {_format_time(row['created_at'])}"
            for row in filtered if row["fingerprint"] == key
        ),
    )
    incident = next(row for row in filtered if row["fingerprint"] == selected)
    with st.expander("Alert details", expanded=True):
        st.markdown(
            f"**Detection:** {incident['detection_type']}<br>"
            f"**Description:** {incident['description']}<br>"
            f"**Confidence:** {incident['confidence']}%<br>"
            f"**Assigned analyst:** {store.get_incident_assignment(selected)}",
            unsafe_allow_html=True,
        )
        evidence = store.get_events(incident["evidence_keys"])
        if evidence:
            st.dataframe(_event_table(evidence), hide_index=True, use_container_width=True)
            with st.expander("Evidence JSON"):
                for event in evidence:
                    st.json(event["raw_event"])
        else:
            st.info("No source event evidence is available.")


def _mitre_view(store: SentinelStore) -> None:
    st.subheader("MITRE ATT&CK coverage")
    incidents = store.list_incidents(limit=1000)
    technique_rows: dict[str, dict[str, Any]] = {}
    for incident in incidents:
        for technique in incident["mitre_techniques"]:
            row = technique_rows.setdefault(
                technique,
                {"Technique": technique, "Tactics": set(), "Detections": 0, "Hosts": set()},
            )
            row["Tactics"].update(incident["mitre_tactics"])
            row["Detections"] += 1
            row["Hosts"].add(incident["host"])
    if not technique_rows:
        st.info("No detections have ATT&CK mappings yet.")
        return
    rows = [
        {
            "Technique": item["Technique"],
            "Technique name": next(
                (tech.name for tech in map_techniques([item["Technique"]])),
                "Name unavailable",
            ),
            "Tactics": ", ".join(sorted(item["Tactics"])),
            "Detections": item["Detections"],
            "Hosts": ", ".join(sorted(item["Hosts"])),
        }
        for item in technique_rows.values()
    ]
    st.dataframe(rows, hide_index=True, use_container_width=True)


@st.fragment(run_every="5s")
def _live_overview(store: SentinelStore, settings: Settings) -> None:
    live_settings = Settings.from_environment()
    _overview(store, live_settings)


@st.fragment(run_every="5s")
def _live_sidebar_status(settings: Settings) -> None:
    live_settings = Settings.from_environment()
    indexer_status, _ = _indexer_status(live_settings)
    manager_status, _, _ = _manager_status(live_settings)
    indexer_symbol = "●" if indexer_status == "Connected" else "○"
    manager_symbol = "●" if manager_status == "Connected" else "○"
    st.caption(f"{indexer_symbol} Indexer: {indexer_status}")
    st.caption(f"{manager_symbol} Wazuh Server: {manager_status}")


@st.fragment(run_every="5s")
def _live_endpoint_status(store: SentinelStore, settings: Settings) -> None:
    _endpoint_view(store, Settings.from_environment())


@st.fragment(run_every="5s")
def _live_data_sources(store: SentinelStore, settings: Settings) -> None:
    _data_sources_view(store, Settings.from_environment())


@st.fragment(run_every="5s")
def _live_system_health(store: SentinelStore, settings: Settings) -> None:
    _system_health_view(store, Settings.from_environment())


@st.fragment(run_every="10s")
def _live_events(store: SentinelStore) -> None:
    _events_view(store)


@st.fragment(run_every="5s")
def _live_page(store: SentinelStore, settings: Settings, section: str) -> None:
    st.caption(f"Live refresh · {_format_time(datetime.now(timezone.utc))}")
    _live_page(store, settings, section)


def main() -> None:
    settings = Settings.from_environment()
    requested_page = st.query_params.get("sentinelx_page")
    requested_severity = st.query_params.get("sentinelx_alert_severity")
    if isinstance(requested_page, str) and requested_page:
        st.session_state["sentinelx_page"] = requested_page.replace("%20", " ")
        if requested_severity in {"critical", "high", "medium", "low"}:
            st.session_state["sentinelx_alert_severity"] = [requested_severity]
        try:
            del st.query_params["sentinelx_page"]
        except (KeyError, TypeError):
            pass
        if requested_severity:
            try:
                del st.query_params["sentinelx_alert_severity"]
            except (KeyError, TypeError):
                pass
    try:
        store = _store_for(settings.database_url)
        store.initialize()
    except Exception:
        logger.exception("SentinelX database is unavailable")
        st.error("Database unavailable. Check DATABASE_URL and database service logs.")
        st.stop()

    theme = apply_theme()

    with st.sidebar:
        render_sidebar_brand()
        section = render_sidebar_navigation()
        _live_sidebar_status(settings)
        st.markdown("---")
        st.markdown('<div class="sx-nav-section">ANALYST</div>', unsafe_allow_html=True)
        st.caption("Local SOC analyst")
        st.caption("Role: Analyst")

    subtitles = {
        "Overview": "Real endpoint telemetry · Wazuh-native collection",
        "Live Event Monitoring": "Search and investigate collected endpoint events",
        "Alerts": "SentinelX detection output",
        "Incidents": "Investigations and evidence workflow",
        "MITRE ATT&CK": "Verified mapping coverage",
    }
    open_incidents = [
        incident for incident in store.list_incidents(limit=500)
        if incident["status"] not in {"resolved", "closed"}
    ]
    render_header(
        section,
        subtitles.get(section, "Enterprise security operations"),
        theme,
        notification_count=len(open_incidents),
        notification_items=open_incidents,
    )

    if st.session_state.pop("sentinelx_notifications", False):
        last_success = store.get_value("wazuh_last_success")
        last_error = store.get_value("wazuh_last_error")
        indexer_status, indexer_evidence = _indexer_status(settings)
        if indexer_status == "Degraded":
            st.error(f"Indexer connection unavailable: {indexer_evidence}")
        elif last_error:
            st.error(f"Ingestion issue: {last_error}")
        elif last_success:
            st.success(f"Ingestion healthy at {_format_time(datetime.fromisoformat(last_success))}")
        else:
            st.info("No successful ingestion has been recorded.")

    global_query = st.session_state.get("global_search", "").strip()
    if global_query:
        with st.expander(f"Global results for '{global_query}'", expanded=True):
            event_matches = store.search_events(search=global_query, limit=100)
            incident_matches = [
                incident for incident in store.list_incidents(limit=500)
                if global_query.lower() in json.dumps(incident, default=str).lower()
            ]
            endpoint_matches = [
                {"Endpoint": host, "Last event": _format_time(last_seen)}
                for host, last_seen in store.dashboard_metrics()["endpoints"].items()
                if global_query.lower() in host.lower()
            ]
            if event_matches:
                st.caption(f"{len(event_matches)} event matches")
                st.dataframe(_event_table(event_matches), hide_index=True, use_container_width=True)
            if incident_matches:
                st.caption(f"{len(incident_matches)} incident matches")
                st.dataframe(_incident_table(incident_matches), hide_index=True, use_container_width=True)
            if endpoint_matches:
                st.caption(f"{len(endpoint_matches)} endpoint matches")
                st.dataframe(endpoint_matches, hide_index=True, use_container_width=True)
            if not event_matches and not incident_matches and not endpoint_matches:
                st.info("No matching stored events or incidents.")

    if section in {"Overview"}:
        _live_overview(store, settings)
    elif section in {"Events", "Live Event Monitoring"}:
        _live_events(store)
    elif section == "Alerts":
        _alerts_view(store)
    elif section == "Incidents":
        _incidents_view(store)
    elif section == "MITRE ATT&CK":
        _mitre_view(store)
    elif section == "Threat Hunting":
        _threat_hunting_view(store)
    elif section == "Network Security":
        _network_view(store)
    elif section in {"Endpoint Security", "Endpoint Inventory"}:
        _live_endpoint_status(store, settings)
    elif section == "Attack Timeline":
        st.subheader("Attack Timeline")
        events = store.list_events(limit=1000)
        if events:
            st.dataframe(
                [
                    {
                        "Time": _format_time(row["occurred_at"]),
                        "Host": row["host"],
                        "Severity": str(row["severity"]).upper(),
                        "Category": row["category"],
                        "Event": row["description"],
                        "MITRE": ", ".join(row["mitre_techniques"]) or "Not mapped",
                    }
                    for row in events
                ],
                hide_index=True,
                use_container_width=True,
            )
        else:
            st.info("No event timeline is available until telemetry is ingested.")
    elif section == "IOC Investigation":
        st.subheader(section)
        indicator = st.text_input("IP, domain, URL, or hash")
        if indicator.strip():
            matches = store.search_events(search=indicator.strip(), limit=1000)
            try:
                if ipaddress.ip_address(indicator.strip()).is_global:
                    st.caption("Public IP indicator · external reputation enrichment is optional")
            except ValueError:
                pass
            st.caption(f"{len(matches)} stored event references contain this indicator")
            if matches:
                st.dataframe(_event_table(matches), hide_index=True, use_container_width=True)
            else:
                st.info("No related stored event was found.")
        st.caption("External reputation providers are disabled unless explicitly configured.")
    elif section == "Threat Intelligence":
        st.subheader("Threat Intelligence")
        enabled = settings.threat_intel_enabled and bool(settings.abuseipdb_api_key)
        st.dataframe(
            [
                {
                    "Integration": "AbuseIPDB",
                    "Status": "Enabled" if enabled else "Disabled",
                    "Scope": "Analyst-selected public IP only",
                    "Cache": "24 hours",
                    "Privacy": "Event records and private IPs are not sent",
                }
            ],
            hide_index=True,
            use_container_width=True,
        )
        st.info("No enrichment result is displayed until an analyst performs an explicitly enabled lookup.")
    elif section == "Detection Rules":
        _detection_rules_view(store)
    elif section == "Reports & Analytics":
        _overview(store, settings)
    elif section == "Response Automation":
        _response_view(store)
    elif section == "Data Sources":
        _live_data_sources(store, settings)
    elif section == "Integrations":
        st.subheader("Integrations")
        st.dataframe(
            [
                {"Integration": "Wazuh Indexer", "State": "Configured" if settings.wazuh_configured else "Not configured", "Endpoint": settings.wazuh_indexer_url or "Not set"},
                {"Integration": "Wazuh Manager", "State": "Configured" if settings.wazuh_api_configured else "Not configured", "Endpoint": settings.wazuh_api_url or "Not set"},
                {"Integration": "AbuseIPDB", "State": "Enabled" if settings.threat_intel_enabled else "Disabled", "Endpoint": "api.abuseipdb.com"},
            ],
            hide_index=True,
            use_container_width=True,
        )
    elif section == "System Health":
        _live_system_health(store, settings)
    elif section == "Settings":
        st.subheader("Settings")
        st.info("SentinelX runtime settings are environment-driven. This workspace provides read-only operational status.")
        st.dataframe(
            [
                {"Setting": "Database", "Value": settings.database_url},
                {"Setting": "Poll interval", "Value": f"{settings.poll_interval_seconds}s"},
                {"Setting": "Lookback", "Value": f"{settings.lookback_minutes}m"},
                {"Setting": "Threat intelligence", "Value": "Enabled" if settings.threat_intel_enabled else "Disabled"},
                {"Setting": "TLS verification", "Value": "Enabled" if settings.wazuh_tls_verify else "Disabled"},
            ],
            hide_index=True,
            use_container_width=True,
        )


if __name__ == "__main__":
    main()