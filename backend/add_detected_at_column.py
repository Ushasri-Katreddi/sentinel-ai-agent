from sqlalchemy import text

from app.database.database import engine


def main():
    """
    Add the detected_at column to the existing threat_analyses table.

    detected_at records the actual time Sentinel AI processes
    and stores a threat.

    The original `timestamp` field is preserved because it
    represents the timestamp from the incoming security event.
    """

    print("Connecting to PostgreSQL...")

    with engine.begin() as connection:

        print("Adding detected_at column...")

        connection.execute(
            text(
                """
                ALTER TABLE threat_analyses
                ADD COLUMN IF NOT EXISTS detected_at
                TIMESTAMP DEFAULT CURRENT_TIMESTAMP;
                """
            )
        )

    print("detected_at column added successfully.")
    print("Table: threat_analyses")


if __name__ == "__main__":
    main()