from db.base import SessionLocal


def get_db():
    """One database session per request, always closed."""
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()
