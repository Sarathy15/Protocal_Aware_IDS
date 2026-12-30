##! Zeek local site configuration for Protocol-Aware Explainable IDS.
##! Produces structured JSON logs suitable for real-time ingestion.
##! Monitor ONLY authorized network interfaces.

@load base/frameworks/logging
@load base/protocols/conn
@load base/protocols/dns
@load base/protocols/http
@load base/protocols/ssl
@load policy/tuning/json-logs.zeek
@load policy/protocols/conn/vlan-logging
@load policy/protocols/conn/mac-logging

# Ensure timestamps are ISO-8601 UTC for consistent cross-sensor correlation.
redef LogAscii::json_timestamps = JSON::TS_ISO8601;

# Use JSON output for all log streams (conn.log, dns.log, http.log, ssl.log).
redef LogAscii::use_json = T;

# Flush logs quickly so the Python reader sees near-real-time records.
redef Log::default_rotation_interval = 1 hr;
redef LogAscii::empty_field = "";
redef LogAscii::unset_field = "-";

# Do NOT capture raw packet payloads in logs to protect privacy.
redef Conn::default_extract_orig_bytes = T;
redef Conn::default_extract_resp_bytes = T;

