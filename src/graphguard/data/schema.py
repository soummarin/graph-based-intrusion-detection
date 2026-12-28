"""CIC-IDS2017 schema, label taxonomy and the reasoned feature exclusion list."""
from __future__ import annotations

import re

SRC, DST, SPORT, DPORT = "source_ip", "destination_ip", "source_port", "destination_port"
PROTO, TS, LABEL, FLOW_ID = "protocol", "timestamp", "label", "flow_id"
IDENTIFIERS = [FLOW_ID, SRC, SPORT, DST, DPORT, TS]

#: Every raw CIC-IDS2017 label mapped to a family. Nothing is merged outside this table.
TAXONOMY = {
    "BENIGN": "Benign",
    "DoS slowloris": "DoS/DDoS",
    "DoS Slowhttptest": "DoS/DDoS",
    "DoS Hulk": "DoS/DDoS",
    "DoS GoldenEye": "DoS/DDoS",
    "DDoS": "DoS/DDoS",
    "FTP-Patator": "Brute Force",
    "SSH-Patator": "Brute Force",
    "Web Attack - Brute Force": "Web Attack",
    "Web Attack - XSS": "Web Attack",
    "Web Attack - Sql Injection": "Web Attack",
    "Infiltration": "Infiltration",
    "Bot": "Botnet",
    "PortScan": "Port Scan",
    "Heartbleed": "Heartbleed",
}
FAMILIES = ["Benign", "DoS/DDoS", "Brute Force", "Web Attack", "Infiltration", "Botnet", "Port Scan", "Heartbleed"]

#: Columns never given to a model, with the reason. Rendered into the audit report.
EXCLUDED = {
    FLOW_ID: "Identifier. Encodes both IPs, both ports and the protocol.",
    SRC: "Identifier. One address produces almost every attack, so it is a direct label shortcut.",
    DST: "Identifier. One address receives almost every attack.",
    SPORT: "Ephemeral and arbitrary; lets models memorise tool-specific port ranges.",
    DPORT: "Testbed shortcut (every web attack is port 80). Kept only as a coarse port class.",
    TS: "Attack schedule is fixed, so time of day reveals the label. Used only for splits and windows.",
    "fwd_header_length_1": "Exact duplicate column emitted by CICFlowMeter.",
}
CATEGORICAL = ["protocol", "port_class"]

_ALIASES = {
    "src_ip": SRC, "dst_ip": DST, "src_port": SPORT, "dst_port": DPORT, "fwd_header_length.1": "fwd_header_length_1",
}


def normalise_column(name: str) -> str:
    """' Flow Bytes/s' -> 'flow_bytes_s'."""
    raw = name.strip().lower()
    if raw in _ALIASES:
        return _ALIASES[raw]
    col = re.sub(r"[^a-z0-9]+", "_", raw).strip("_")
    return _ALIASES.get(col, col)


def normalise_label(value: str) -> str:
    """Repair the broken dash in 'Web Attack \\x96 XSS' and trim whitespace."""
    text = re.sub(r"\s*[\u2013\u2014\x96\ufffd-]\s*(?=(Brute Force|XSS|Sql Injection)$)", " - ", str(value).strip())
    return re.sub(r"\s+", " ", text)


REQUIRED = [SRC, DST, DPORT, PROTO, TS, "flow_duration", "total_fwd_packets", "total_backward_packets",
            "total_length_of_fwd_packets", "total_length_of_bwd_packets"]
