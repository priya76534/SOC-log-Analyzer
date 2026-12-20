import re
import os
import requests
import pandas as pd
import streamlit as st
from collections import defaultdict

# ============================================================================
# PAGE CONFIGURATION
# ============================================================================
st.set_page_config(
    page_title="SOC Log Analyzer & Threat Intel Dashboard",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Automated SOC Log Analyzer & Threat Intelligence Dashboard")
st.markdown(
    "Analyze authentication & web server logs for **Brute-Force Attacks**, **SQLi/XSS Probes**, "
    "and enrich suspicious IPs via the **AbuseIPDB Threat Intelligence API**."
)

# ============================================================================
# SIDEBAR: CONFIGURATION & API KEY
# ============================================================================
st.sidebar.header("⚙️ SOC Configuration")
api_key = st.sidebar.text_input(
    "AbuseIPDB API Key (Optional)",
    type="password",
    help="Get a free API key at abuseipdb.com. Leave blank to run in offline/mock enrichment mode."
)

brute_force_threshold = st.sidebar.slider(
    "Brute-Force Threshold (Failed Logins per IP)",
    min_value=3,
    max_value=20,
    value=5
)

uploaded_file = st.sidebar.file_uploader(
    "Upload Log File (.log / .txt)",
    type=["log", "txt"]
)

# ============================================================================
# REGEX PATTERNS FOR LOG PARSING
# ============================================================================
SSH_FAILED_PATTERN = re.compile(
    r"(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+).*Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)

WEB_ATTACK_PATTERN = re.compile(
    r'(?P<ip>\d+\.\d+\.\d+\.\d+).*\[(?P<timestamp>[^\]]+)\]\s+"(?P<method>GET|POST)\s+(?P<url>[^"]+)"\s+\d+\s+\d+\s+"[^"]*"\s+"(?P<ua>[^"]*)"'
)

SQLI_XSS_KEYWORDS = re.compile(
    r"(\bOR\b\s+['\"]?\d+['\"]?=['\"]?\d+|UNION\s+SELECT|<script>|%3Cscript%3E|\.\./|sqlmap|nikto)",
    re.IGNORECASE
)

# ============================================================================
# THREAT INTELLIGENCE ENRICHMENT (AbuseIPDB API)
# ============================================================================
@st.cache_data(ttl=3600)
def check_abuseipdb(ip_address: str, key: str) -> dict:
    """Queries AbuseIPDB v2 API for IP reputation or returns local private/demo info."""
    if ip_address.startswith(("10.", "192.168.", "127.")):
        return {"score": 0, "country": "Internal LAN", "isp": "Private Network", "reports": 0}

    if not key:
        return {"score": "N/A (No Key)", "country": "Add API Key", "isp": "Offline Mode", "reports": "-"}

    url = "https://abuseipdb.com"
    headers = {"Accept": "application/json", "Key": key}
    params = {"ipAddress": ip_address, "maxAgeInDays": "90"}

    try:
        resp = requests.get(url, headers=headers, params=params, timeout=5)
        if resp.status_code == 200:
            data = resp.json()["data"]
            return {
                "score": data.get("abuseConfidenceScore", 0),
                "country": data.get("countryCode", "Unknown"),
                "isp": data.get("isp", "Unknown"),
                "reports": data.get("totalReports", 0)
            }
        return {"score": f"Err {resp.status_code}", "country": "-", "isp": "-", "reports": "-"}
    except Exception:
        return {"score": "Timeout", "country": "-", "isp": "-", "reports": "-"}

# ============================================================================
# LOG ANALYSIS ENGINE
# ============================================================================
def analyze_logs(log_lines: list[str], threshold: int, key: str):
    failed_attempts = defaultdict(list)
    alerts = []

    for line in log_lines:
        # 1. Check SSH Failed Logins
        ssh_match = SSH_FAILED_PATTERN.search(line)
        if ssh_match:
            ip = ssh_match.group("ip")
            user = ssh_match.group("user")
            ts = ssh_match.group("timestamp")
            failed_attempts[ip].append((ts, user))
            continue

        # 2. Check Web Logs for SQLi / XSS / Scanner User-Agents
        web_match = WEB_ATTACK_PATTERN.search(line)
        if web_match:
            ip = web_match.group("ip")
            ts = web_match.group("timestamp")
            url = web_match.group("url")
            ua = web_match.group("ua")

            if SQLI_XSS_KEYWORDS.search(url) or SQLI_XSS_KEYWORDS.search(ua):
                intel = check_abuseipdb(ip, key)
                alerts.append({
                    "Timestamp": ts,
                    "Severity": "HIGH",
                    "Alert Type": "Web Exploit / Scanner Probe",
                    "Source IP": ip,
                    "Abuse Score (%)": intel["score"],
                    "Country": intel["country"],
                    "ISP": intel["isp"],
                    "Evidence": f"URL: {url} | UA: {ua}"
                })

    # 3. Evaluate SSH Brute-Force Thresholds
    for ip, events in failed_attempts.items():
        if len(events) >= threshold:
            intel = check_abuseipdb(ip, key)
            targeted_users = ", ".join(sorted(set(u for _, u in events)))
            alerts.append({
                "Timestamp": events[-1][0],
                "Severity": "CRITICAL" if len(events) >= threshold * 2 else "HIGH",
                "Alert Type": "SSH Brute-Force Attack",
                "Source IP": ip,
                "Abuse Score (%)": intel["score"],
                "Country": intel["country"],
                "ISP": intel["isp"],
                "Evidence": f"{len(events)} failed logins targeting users: [{targeted_users}]"
            })

    return pd.DataFrame(alerts), failed_attempts

# ============================================================================
# LOAD LOG DATA & RENDER DASHBOARD
# ============================================================================
if uploaded_file is not None:
    raw_lines = uploaded_file.getvalue().decode("utf-8", errors="ignore").splitlines()
    st.info(f"Loaded uploaded file: **{uploaded_file.name}** ({len(raw_lines)} lines)")
elif os.path.exists("sample_auth.log"):
    with open("sample_auth.log", "r", encoding="utf-8") as f:
        raw_lines = f.read().splitlines()
    st.info("Using built-in **sample_auth.log** for demonstration. Upload your own log file from the sidebar.")
else:
    st.warning("Please upload a `.log` or `.txt` file from the sidebar to begin analysis.")
    st.stop()

alerts_df, failed_map = analyze_logs(raw_lines, brute_force_threshold, api_key)

# Top KPI Metrics
col1, col2, col3, col4 = st.columns(4)
col1.metric("Total Log Lines Parsed", len(raw_lines))
col2.metric("Security Alerts Triggered", len(alerts_df))
col3.metric("Unique Suspicious IPs", alerts_df["Source IP"].nunique() if not alerts_df.empty else 0)
col4.metric("Total Failed SSH Attempts", sum(len(v) for v in failed_map.values()))

st.divider()

# Alerts Table & Export
if not alerts_df.empty:
    st.subheader("🚨 Detected Security Incidents")
    st.dataframe(alerts_df, use_container_width=True)

    # Bar Chart of Failed Logins by IP
    if failed_map:
        st.subheader("📊 Failed Login Attempts by Source IP")
        chart_df = pd.DataFrame(
            [{"Source IP": ip, "Failed Attempts": len(ev)} for ip, ev in failed_map.items()]
        ).set_index("Source IP")
        st.bar_chart(chart_df)

    # Download Incident Report
    csv_data = alerts_df.to_csv(index=False).encode("utf-8")
    st.download_button(
        label="📥 Download SOC Incident Report (CSV)",
        data=csv_data,
        file_name="soc_incident_report.csv",
        mime="text/csv"
    )
else:
    st.success("✅ No threats exceeded the configured detection thresholds.")
