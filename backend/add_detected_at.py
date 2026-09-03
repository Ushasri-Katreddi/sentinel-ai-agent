from sqlalchemy import text

from app.database.database import engine


def main():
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