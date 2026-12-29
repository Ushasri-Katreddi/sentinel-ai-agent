"""Model metadata independent of credentials, environment files and connections."""
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass
