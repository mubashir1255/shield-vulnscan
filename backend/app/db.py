from datetime import UTC, datetime
import os
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, DeclarativeBase

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+psycopg://vulnscan:vulnscan@localhost:5432/vulnscan",
)

engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(bind=engine, autoflush=False)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def utc_now():
    """Legacy timestamp columns store UTC without a timezone offset."""
    return datetime.now(UTC).replace(tzinfo=None)
