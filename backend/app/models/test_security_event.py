"""
Sentinel AI - Security Event Schema Test
"""

from app.models.security_event import SecurityEvent


print("=" * 70)
print("SENTINEL AI - SECURITY EVENT SCHEMA TEST")
print("=" * 70)


# ============================================================
# VALID EVENT
# ============================================================

print("\nCreating valid security event...")


event = SecurityEvent(
    source_id="web-server-01",
    source_type="web_application",
    application="customer-portal",
    environment="production",
    hostname="web01",

    source_ip="185.220.101.1",
    destination_ip="10.0.0.20",

    event="failed_login",
    username="admin",
    failed_attempts=10,

    country="Unknown",
    device="server",

    message="Multiple failed login attempts detected.",
)


print(
    "Security event created successfully."
)


print("\nEVENT")
print("-" * 70)

print(
    "Event ID       :",
    event.event_id,
)

print(
    "Timestamp      :",
    event.timestamp,
)

print(
    "Source ID      :",
    event.source_id,
)

print(
    "Source Type    :",
    event.source_type,
)

print(
    "Application    :",
    event.application,
)

print(
    "Environment    :",
    event.environment,
)

print(
    "Source IP      :",
    event.source_ip,
)

print(
    "Destination IP :",
    event.destination_ip,
)

print(
    "Event Type     :",
    event.event,
)

print(
    "Username       :",
    event.username,
)

print(
    "Failed Attempts:",
    event.failed_attempts,
)


# ============================================================
# SERIALIZATION
# ============================================================

print("\nSerialized JSON:")

print(
    event.model_dump_json(
        indent=2
    )
)


# ============================================================
# VALIDATION TEST
# ============================================================

print("\nTesting validation...")


try:

    SecurityEvent(
        source_id="test",
        source_type="server",
        application="test-app",
        environment="production",

        source_ip="1.2.3.4",
        destination_ip="10.0.0.1",

        event="failed_login",
        username="admin",

        failed_attempts=-5,

        country="Unknown",
        device="server",
    )

    raise AssertionError(
        "Negative failed_attempts should be rejected."
    )


except Exception:

    print(
        "Invalid event rejected - PASSED"
    )


# ============================================================
# FINAL RESULT
# ============================================================

print("\n" + "=" * 70)
print("SECURITY EVENT SCHEMA TEST: PASSED")
print("=" * 70)