"""Run curated characterization tests without importing legacy script suites."""

import platform
import sys
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent


def deny_external_io(event: str, args: tuple[object, ...]) -> None:
    """Catch accidental network calls and subprocess launches, even during imports."""
    if event.startswith("socket.") or event in {"subprocess.Popen", "os.system"}:
        raise RuntimeError(f"Offline suite blocked {event}")


def main() -> int:
    # Cache local machine metadata before SQLAlchemy imports on Windows.
    platform.machine()
    sys.addaudithook(deny_external_io)
    sys.path.insert(0, str(TESTS.parent))
    suite = unittest.defaultTestLoader.discover(str(TESTS / "unit"), "test_offline_*.py")
    if not suite.countTestCases():
        raise RuntimeError("No offline tests discovered")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
