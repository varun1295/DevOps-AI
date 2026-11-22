import uuid
from datetime import datetime

from sqlalchemy import DateTime, String, func
from sqlalchemy.orm import Mapped, mapped_column

from services.auth.db import Base


class User(Base):
    __tablename__ = "users"

    # UUIDv7: not guessable, safe to share across services, time-ordered (index-friendly).
    # Pass the function itself (no parentheses) so each new row gets its own id.
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid7)

    # unique=True makes Postgres reject duplicate emails, even when two signups race.
    email: Mapped[str] = mapped_column(String(320), unique=True)

    # Only the argon2 hash is stored, never the password. The hash carries its own salt and settings.
    password_hash: Mapped[str] = mapped_column(String(255))

    # Timezone-aware, and set by Postgres so every row's time comes from one clock.
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
