import uuid
from datetime import datetime
from sqlalchemy import create_engine, Column, String, Integer, Float, Boolean, DateTime, JSON, Text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

DATABASE_URL = "sqlite:///./siem.db"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)


class Base(DeclarativeBase):
    pass


class ThreatRecord(Base):
    __tablename__ = "threats"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    url = Column(Text, nullable=False)
    domain = Column(String(255), nullable=False)
    attack_type = Column(String(64), nullable=False)
    severity = Column(String(20), nullable=False)
    risk_score = Column(Integer, nullable=False)
    confidence = Column(Float, nullable=False)
    reason = Column(Text, nullable=False)
    indicators = Column(JSON, nullable=False)
    blocked = Column(Boolean, default=False)
    timestamp = Column(DateTime, default=datetime.utcnow)


Base.metadata.create_all(bind=engine)


def get_db():
    db = Session()
    try:
        yield db
    finally:
        db.close()
