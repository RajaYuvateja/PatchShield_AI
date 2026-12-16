import json
from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, String, Text, create_engine, event
from sqlalchemy.orm import declarative_base, sessionmaker

from . import config

Base = declarative_base()
_is_sqlite = config.DATABASE_URL.startswith("sqlite")
_args = {"check_same_thread": False, "timeout": 30} if _is_sqlite else {}
engine = create_engine(config.DATABASE_URL, connect_args=_args, pool_pre_ping=True)

if _is_sqlite:
    @event.listens_for(engine, "connect")
    def _set_sqlite_pragmas(dbapi_conn, _conn_record):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA busy_timeout=30000")
        cur.close()

Session = sessionmaker(bind=engine, expire_on_commit=False)


class ScanJob(Base):
    __tablename__ = "scan_jobs"
    id = Column(String(32), primary_key=True)
    status = Column(String(24), index=True)
    source = Column(String(200))
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    result_json = Column(Text, default="{}")


def init_db():
    Base.metadata.create_all(engine)


def save(job_id, status, result, source=None):
    with Session() as s:
        row = s.get(ScanJob, job_id)
        if row is None:
            row = ScanJob(id=job_id, source=source or result.get("source", ""))
            s.add(row)
        row.status, row.updated_at = status, datetime.now(timezone.utc)
        row.result_json = json.dumps(result, default=str)
        s.commit()


def load(job_id):
    with Session() as s:
        row = s.get(ScanJob, job_id)
        return json.loads(row.result_json) if row else None


def summaries(limit=50):
    with Session() as s:
        rows = s.query(ScanJob).order_by(ScanJob.created_at.desc()).limit(limit).all()
    out = []
    for r in rows:
        d = json.loads(r.result_json or "{}")
        out.append({"job_id": r.id, "status": r.status, "source": r.source, "created_at": r.created_at.isoformat(),
                    "total_ms": d.get("timings", {}).get("total_ms"), "attempts": len(d.get("attempts", [])),
                    "findings": len(d.get("findings", [])), "patch_mode": d.get("mode", {}).get("patch_mode"),
                    "sandbox_mode": d.get("mode", {}).get("sandbox_mode")})
    return out
