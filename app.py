"""Streamlit interface for the Agentic Analytics Engine."""

from __future__ import annotations

import json
from typing import Optional

import pandas as pd
import plotly.io as pio
import streamlit as st

from access import STORE, AccessDenied, has_permission, require_permission
from auth import (
    AuthError,
    add_share,
    create_session,
    create_user,
    get_config,
    get_identity_provider,
    init_identity_store,
    list_users,
    logout,
    read_audit,
    resolve_session,
    set_config,
    set_user_disabled,
    set_user_role,
)
from models import Permission, PipelineConfig, Role, UserRecord
from security import SecurityError, max_upload_bytes, safe_error_message
from workflow import ingest_uploads, run_workflow

st.set_page_config(page_title="Agentic Analytics Engine", layout="wide", page_icon="▣")

SECTIONS = [
    "Home",
    "Upload",
    "Configuration",
    "Pipeline status",
    "Data Quality",
    "Relationships",
    "Analytics",
    "AI Insights",
    "Downloads",
    "Administration",
]


def _init() -> None:
    init_identity_store()
    st.session_state.setdefault("token", "")
    st.session_state.setdefault("section", "Home")
    st.session_state.setdefault("last_execution_id", "")
    st.session_state.setdefault("config", PipelineConfig().model_dump())


def current_user() -> Optional[UserRecord]:
    token = st.session_state.get("token") or ""
    if not token:
        return None
    try:
        user, _session = resolve_session(token)
        return user
    except AuthError:
        st.session_state["token"] = ""
        return None


def login_view() -> None:
    st.title("Agentic Analytics Engine")
    st.write("Sign in to inspect, clean, and analyze tabular datasets. Processing stays in this application unless you later approve an external AI provider.")
    with st.form("login"):
        username = st.text_input("Username")
        password = st.text_input("Password", type="password")
        submitted = st.form_submit_button("Sign in")
    if submitted:
        try:
            user = get_identity_provider().authenticate(username, password)
            token, _session = create_session(user)
            st.session_state["token"] = token
            st.session_state["section"] = "Home"
            st.session_state["last_execution_id"] = ""
            st.rerun()
        except AuthError as exc:
            st.error(str(exc))
    st.caption("Local demo accounts are created on first start. Change the bootstrap passwords before any shared use.")


def sidebar(user: UserRecord) -> str:
    st.sidebar.markdown(f"**{user.username}**")
    st.sidebar.caption(user.role.value.title())
    visible = [name for name in SECTIONS if name != "Administration" or user.role == Role.ADMINISTRATOR]
    if user.role == Role.VIEWER:
        visible = [name for name in visible if name not in {"Upload", "Configuration"}]
    choice = st.sidebar.radio("Go to", visible, index=visible.index(st.session_state.get("section", "Home")) if st.session_state.get("section") in visible else 0)
    st.session_state["section"] = choice
    if st.sidebar.button("Sign out"):
        logout(st.session_state.get("token") or "")
        STORE.end_session(user.user_id)
        st.session_state["token"] = ""
        st.session_state["last_execution_id"] = ""
        st.session_state["section"] = "Home"
        st.session_state["approved_relationships"] = []
        st.rerun()
    return choice


def as_dict(item):
    if hasattr(item, "model_dump"):
        return item.model_dump()
    return item


def dataset_label(user: UserRecord, dataset_id: str, record=None) -> str:
    if record is not None and dataset_id in getattr(record, "dataset_names", {}):
        return record.dataset_names[dataset_id]
    try:
        return STORE.get_dataset(user, dataset_id).display_name
    except AccessDenied:
        return dataset_id


def latest_result(user: UserRecord):
    execution_id = st.session_state.get("last_execution_id") or ""
    if execution_id:
        try:
            record = STORE.get_execution(user, execution_id)
            return record
        except AccessDenied:
            st.session_state["last_execution_id"] = ""
    visible = [item for item in STORE.list_visible_executions(user) if item.result is not None]
    return visible[-1] if visible else None


def home_view(user: UserRecord) -> None:
    st.title("Home")
    st.write("Upload CSV or Excel files, review quality, approve sensitive steps, and download verified results.")
    cols = st.columns(3)
    cols[0].metric("Your datasets", len(STORE.list_datasets(user)) if has_permission(user, Permission.VIEW_DASHBOARD) else 0)
    cols[1].metric("Visible reports", len(STORE.list_visible_executions(user)))
    cols[2].metric("Role", user.role.value.title())
    st.subheader("What this workspace does")
    st.write(
        "The pipeline profiles each file, recommends cleaning, checks quality, compares schemas, "
        "suggests relationships, calculates statistics, and verifies any written findings against those calculations."
    )
    st.info("Uploaded values stay in this session unless you download them. Temporary processing files are removed after each run.")
    if user.role == Role.VIEWER:
        st.warning("Viewer accounts can open dashboards and reports that were shared with them. They cannot upload files or run the workflow.")


def upload_view(user: UserRecord) -> None:
    st.title("Upload")
    require_permission(user, Permission.UPLOAD)
    st.write(f"CSV and Excel (.xlsx) only. Maximum size per file: {max_upload_bytes() // (1024 * 1024)} MB.")
    files = st.file_uploader("Drop files here", type=["csv", "xlsx"], accept_multiple_files=True)
    if files and st.button("Add files to this workspace"):
        payload = []
        try:
            for uploaded in files:
                payload.append((uploaded.name, uploaded.getvalue()))
            ingest_uploads(user, payload)
            st.success(f"Added {len(payload)} file(s).")
        except (SecurityError, AccessDenied) as exc:
            st.error(str(exc) if isinstance(exc, (SecurityError, AccessDenied)) else safe_error_message(exc))
        except Exception as exc:
            st.error(safe_error_message(exc))
    datasets = STORE.list_datasets(user)
    if not datasets:
        st.caption("No files in this workspace yet. Sample files are in the sample_data folder for local trials.")
        return
    for item in datasets:
        with st.expander(f"{item.display_name} · {item.frame.shape[0]} rows · {item.frame.shape[1]} columns", expanded=True):
            st.dataframe(item.frame.head(20), use_container_width=True)
            if st.button("Remove", key=f"rm-{item.dataset_id}"):
                STORE.remove_dataset(user, item.dataset_id)
                st.rerun()


def configuration_view(user: UserRecord) -> None:
    st.title("Configuration")
    require_permission(user, Permission.RUN_WORKFLOW)
    datasets = STORE.list_datasets(user)
    if not datasets:
        st.warning("Upload at least one dataset before configuring a run.")
        return
    st.write("Choose how cleaning and optional AI should behave. Destructive cleaning and external AI stay off until you approve them.")
    selected = st.multiselect(
        "Datasets for this run",
        options=[item.dataset_id for item in datasets],
        default=[item.dataset_id for item in datasets],
        format_func=lambda dataset_id: next(item.display_name for item in datasets if item.dataset_id == dataset_id),
    )
    apply_basic = st.checkbox("Apply recommended non-destructive cleaning", value=True)
    apply_destructive = st.checkbox("Approve destructive cleaning (duplicates and missing-value fills)", value=False)
    allow_ai = st.checkbox("Allow an external AI provider for this run", value=False)
    approve_sensitive = False
    if allow_ai:
        approve_sensitive = st.checkbox("I approve sending masked summaries that may relate to sensitive columns", value=False)
        st.caption("Masking reduces exposure. It is not anonymization.")
    approved_relationships = st.session_state.get("approved_relationships") or []
    if st.button("Run analysis", type="primary"):
        if not selected:
            st.error("Select at least one dataset.")
            return
        config = PipelineConfig(
            apply_non_destructive_cleaning=apply_basic,
            apply_destructive_cleaning=apply_destructive,
            approved_relationship_ids=approved_relationships,
            allow_external_ai=allow_ai,
            approve_sensitive_external_ai=approve_sensitive,
        )
        st.session_state["config"] = config.model_dump()
        with st.spinner("Running the analysis pipeline..."):
            try:
                result = run_workflow(user, selected, config)
                st.session_state["last_execution_id"] = result.execution_id
                st.success(f"Run finished with status: {result.status}.")
            except (AccessDenied, SecurityError) as exc:
                st.error(str(exc))
            except Exception as exc:
                st.error(safe_error_message(exc))


def status_view(user: UserRecord) -> None:
    st.title("Pipeline status")
    record = latest_result(user)
    if record is None or record.result is None:
        st.caption("No run is available yet.")
        return
    result = record.result
    st.write(f"Latest status: **{result.status}**")
    if result.blocked_reason:
        st.warning(result.blocked_reason)
    for stage in result.stages:
        st.write(f"- {stage.name.replace('_', ' ').title()}: {stage.status.value.replace('_', ' ')}")
        if stage.message:
            st.caption(stage.message)


def quality_view(user: UserRecord) -> None:
    st.title("Data Quality")
    record = latest_result(user)
    if record is None or record.result is None:
        st.caption("Run an analysis to see quality findings.")
        return
    result = record.result
    for report in result.quality:
        payload = as_dict(report)
        st.subheader(dataset_label(user, str(payload.get("dataset_id")), record))
        st.write("Passed" if payload.get("passed") else "Needs attention")
        issues = payload.get("issues") or []
        if issues:
            st.dataframe(pd.DataFrame([as_dict(issue) for issue in issues]), use_container_width=True)
        else:
            st.write("No quality issues were recorded.")
    if result.schema_diffs:
        st.subheader("Schema comparison")
        diffs = []
        for item in result.schema_diffs:
            payload = as_dict(item)
            payload["left"] = dataset_label(user, str(payload.get("left_id")), record)
            payload["right"] = dataset_label(user, str(payload.get("right_id")), record)
            payload.pop("left_id", None)
            payload.pop("right_id", None)
            diffs.append(payload)
        st.dataframe(pd.DataFrame(diffs), use_container_width=True)


def relationships_view(user: UserRecord) -> None:
    st.title("Relationships")
    record = latest_result(user)
    if record is None or record.result is None:
        st.caption("Relationship suggestions appear after a multi-file run.")
        return
    relationships = [as_dict(item) for item in record.result.relationships]
    if not relationships:
        st.write("No relationships were evaluated. A single dataset skips this step.")
        return
    visible_cols = [
        "left_column",
        "right_column",
        "cardinality",
        "overlap_ratio",
        "confidence",
        "ambiguous",
        "recommendation",
        "reason",
    ]
    table = pd.DataFrame(relationships)
    st.dataframe(table[[col for col in visible_cols if col in table.columns]], use_container_width=True)
    if has_permission(user, Permission.APPROVE_RELATIONSHIPS):
        options = [item.get("relationship_id") for item in relationships if item.get("relationship_id")]
        chosen = st.multiselect("Approve relationship keys for a later run", options)
        if st.button("Save relationship approvals"):
            st.session_state["approved_relationships"] = chosen
            st.success("Approvals saved for the next run. Ambiguous joins are never applied automatically.")


def analytics_view(user: UserRecord) -> None:
    st.title("Analytics dashboard")
    record = latest_result(user)
    if record is None or record.result is None:
        st.caption("Run an analysis to populate this dashboard.")
        return
    result = record.result
    kpis = result.kpis or []
    if kpis:
        shown = kpis[:6]
        cols = st.columns(min(3, len(shown)))
        for index, kpi in enumerate(shown):
            payload = as_dict(kpi)
            cols[index % len(cols)].metric(str(payload.get("name")), payload.get("value"))
    dataset_ids = list((result.statistics or {}).keys())
    if not dataset_ids:
        st.write("No statistics were produced.")
        return
    selected = st.selectbox("Dataset", dataset_ids, format_func=lambda dataset_id: dataset_label(user, dataset_id, record))
    stats = result.statistics[selected]
    numeric_filter = st.text_input("Filter numeric column name", "")
    numeric = stats.get("numeric") or {}
    if numeric_filter:
        numeric = {key: value for key, value in numeric.items() if numeric_filter.lower() in key.lower()}
    if numeric:
        st.subheader("Numeric statistics")
        st.dataframe(pd.DataFrame(numeric).T, use_container_width=True)
    categorical = stats.get("categorical") or {}
    if categorical:
        st.subheader("Category counts")
        column = st.selectbox("Category column", list(categorical))
        st.bar_chart(pd.Series(categorical[column]))
    if stats.get("correlations"):
        st.subheader("Correlations")
        st.dataframe(pd.DataFrame(stats["correlations"]), use_container_width=True)
    st.subheader("Charts")
    for key, payload in (result.charts or {}).items():
        if key.startswith(selected):
            st.plotly_chart(pio.from_json(payload), use_container_width=True)


def insights_view(user: UserRecord) -> None:
    st.title("AI Insights")
    record = latest_result(user)
    if record is None or record.result is None or not record.result.insights:
        st.caption("Insights appear after a completed analysis. External AI is optional.")
        return
    insights = record.result.insights
    source = insights.get("source") if isinstance(insights, dict) else insights.source
    st.caption(f"Source: {source}. Findings are checked against calculated metrics.")
    summary = insights.get("executive_summary") if isinstance(insights, dict) else insights.executive_summary
    st.subheader("Executive summary")
    st.write(summary)
    verification = record.result.verification or {}
    accepted = verification.get("accepted_findings") if isinstance(verification, dict) else getattr(verification, "accepted_findings", [])
    st.subheader("Verified findings")
    for item in accepted or []:
        text = str(item)
        for dataset_id, name in (record.dataset_names or {}).items():
            text = text.replace(dataset_id, name)
        st.write(f"- {text}")
    rejected = verification.get("rejected_claims") if isinstance(verification, dict) else getattr(verification, "rejected_claims", [])
    if rejected:
        st.subheader("Rejected claims")
        st.dataframe(pd.DataFrame([as_dict(item) for item in rejected]), use_container_width=True)
    implications = insights.get("implications") if isinstance(insights, dict) else insights.implications
    recommendations = insights.get("recommendations") if isinstance(insights, dict) else insights.recommendations
    limitations = insights.get("limitations") if isinstance(insights, dict) else insights.limitations
    evidence = insights.get("evidence") if isinstance(insights, dict) else insights.evidence
    st.subheader("Implications")
    for item in implications or []:
        st.write(f"- {item}")
    st.subheader("Recommendations")
    for item in recommendations or []:
        st.write(f"- {item}")
    st.subheader("Evidence")
    for item in evidence or []:
        st.write(f"- {item}")
    st.subheader("Limitations")
    for item in limitations or []:
        st.write(f"- {item}")


def downloads_view(user: UserRecord) -> None:
    st.title("Downloads")
    record = latest_result(user)
    if record is None or record.result is None:
        st.caption("Downloads appear after a run, or after a report is shared with you.")
        return
    if record.owner_id == user.user_id and has_permission(user, Permission.SHARE_REPORT):
        viewers = [item for item in list_users() if item.role == Role.VIEWER and not item.disabled]
        if viewers:
            target = st.selectbox("Share this report with a viewer", viewers, format_func=lambda item: item.username)
            if st.button("Share report"):
                add_share(record.execution_id, user.user_id, target.user_id)
                st.success(f"Shared with {target.username}.")
    for name in sorted(record.artifacts):
        try:
            payload = STORE.get_artifact(user, record.execution_id, name)
        except AccessDenied:
            continue
        st.download_button(f"Download {name}", data=payload, file_name=name, key=f"dl-{name}")


def admin_view(user: UserRecord) -> None:
    st.title("Administration")
    require_permission(user, Permission.MANAGE_USERS)
    st.subheader("User access")
    users = list_users()
    st.dataframe(pd.DataFrame([{"username": item.username, "role": item.role.value, "disabled": item.disabled} for item in users]), use_container_width=True)
    with st.form("create-user"):
        username = st.text_input("New username")
        password = st.text_input("Temporary password", type="password")
        role = st.selectbox("Role", [item.value for item in Role])
        if st.form_submit_button("Create user"):
            try:
                create_user(username, password, Role(role))
                st.success("User created.")
            except AuthError as exc:
                st.error(str(exc))
    target = st.selectbox("Manage user", users, format_func=lambda item: item.username)
    new_role = st.selectbox("Assign role", [item.value for item in Role], key="role-assign")
    if st.button("Update role"):
        set_user_role(target.user_id, Role(new_role))
        st.success("Role updated.")
    if st.button("Disable user" if not target.disabled else "Enable user"):
        set_user_disabled(target.user_id, not target.disabled)
        st.success("Account status updated.")
    st.subheader("Approved AI provider")
    require_permission(user, Permission.CONFIGURE_AI)
    provider = st.text_input("Provider name", value=get_config("ai_provider", "openai"))
    if st.button("Save AI provider"):
        set_config("ai_provider", provider.strip().lower())
        st.success("Provider saved. External calls still require analyst approval and an environment key.")
    st.subheader("Security and operational log")
    require_permission(user, Permission.VIEW_AUDIT)
    st.dataframe(pd.DataFrame(read_audit()), use_container_width=True)
    st.caption("Logs record stage, agent, and outcome. They do not store raw dataset values.")


def main() -> None:
    _init()
    user = current_user()
    if user is None:
        login_view()
        return
    section = sidebar(user)
    try:
        if section == "Home":
            home_view(user)
        elif section == "Upload":
            upload_view(user)
        elif section == "Configuration":
            configuration_view(user)
        elif section == "Pipeline status":
            status_view(user)
        elif section == "Data Quality":
            quality_view(user)
        elif section == "Relationships":
            relationships_view(user)
        elif section == "Analytics":
            analytics_view(user)
        elif section == "AI Insights":
            insights_view(user)
        elif section == "Downloads":
            downloads_view(user)
        elif section == "Administration":
            admin_view(user)
    except AccessDenied as exc:
        st.error(str(exc))


if __name__ == "__main__":
    main()
