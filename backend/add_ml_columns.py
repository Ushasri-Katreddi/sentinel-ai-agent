from sqlalchemy import text

from app.database.database import engine


ML_COLUMNS = {
    "ml_prediction": "VARCHAR(50)",
    "ml_attack_probability": "FLOAT",
    "ml_confidence": "FLOAT",
    "ml_model_version": "VARCHAR(50)",
    "ml_result_source": "VARCHAR(100)",
}


def add_ml_columns():
    print("=" * 70)
    print("SENTINEL AI - DATABASE ML COLUMN MIGRATION")
    print("=" * 70)

    with engine.begin() as connection:

        for column_name, column_type in ML_COLUMNS.items():

            query = text(
                f"""
                ALTER TABLE threat_analyses
                ADD COLUMN IF NOT EXISTS {column_name} {column_type};
                """
            )

            connection.execute(query)

            print(
                f"PASS: {column_name} added/verified"
            )

    print()
    print("=" * 70)
    print("DATABASE MIGRATION COMPLETE")
    print("=" * 70)


if __name__ == "__main__":
    add_ml_columns()