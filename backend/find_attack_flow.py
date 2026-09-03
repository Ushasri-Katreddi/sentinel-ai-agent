import json


DATASET_PATH = (
    r"C:\Users\KASI\EvidenceForge\output\data"
    r"\ZEEK-BO-CORE\conn.json"
)


SUSPICIOUS_PORTS = {
    21,      # FTP
    22,      # SSH
    23,      # Telnet
    25,      # SMTP
    135,     # RPC
    139,     # NetBIOS
    445,     # SMB
    1433,    # MSSQL
    2323,    # Telnet alternative
    3389,    # RDP
    8080,
}


print("=" * 90)
print("SENTINEL AI - FIND ATTACK-LIKE ZEEK FLOWS")
print("=" * 90)

print("\nLoading:")
print(DATASET_PATH)

with open(DATASET_PATH, "r", encoding="utf-8") as file:
    records = [
        json.loads(line)
        for line in file
        if line.strip()
    ]

print("\nTotal records:", len(records))


candidates = []


for record in records:

    source_ip = str(record.get("id.orig_h", ""))
    destination_ip = str(record.get("id.resp_h", ""))

    port = record.get("id.resp_p")
    state = record.get("conn_state")
    history = record.get("history", "")

    external_source = not source_ip.startswith(
        ("10.", "192.168.", "172.16.")
    )

    suspicious_state = state in {
        "S0",
        "REJ",
        "RSTR",
    }

    suspicious_port = port in SUSPICIOUS_PORTS

    if (
        external_source
        and suspicious_state
        and suspicious_port
    ):
        candidates.append(record)


print("\nAttack-like candidates found:", len(candidates))


print("\n" + "=" * 90)
print("TOP ATTACK-LIKE FLOWS")
print("=" * 90)

print(
    f"{'INDEX':<7}"
    f"{'SOURCE IP':<21}"
    f"{'DEST IP':<21}"
    f"{'PORT':<8}"
    f"{'STATE':<8}"
    f"{'HISTORY'}"
)

print("-" * 90)


for index, record in enumerate(candidates[:30], start=1):

    print(
        f"{index:<7}"
        f"{str(record.get('id.orig_h')):<21}"
        f"{str(record.get('id.resp_h')):<21}"
        f"{str(record.get('id.resp_p')):<8}"
        f"{str(record.get('conn_state')):<8}"
        f"{str(record.get('history'))}"
    )


print("\n" + "=" * 90)
print("SEARCH COMPLETE")
print("=" * 90)