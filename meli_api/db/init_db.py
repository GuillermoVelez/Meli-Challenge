import logging

from sqlalchemy.ext.asyncio import create_async_engine

from meli_api.core.config import DATABASE_URL
from meli_api.db.models import Base

logger = logging.getLogger(__name__)


async def init_db() -> None:
    if not DATABASE_URL:
        logger.warning("DATABASE_URL no configurada. Las tablas no se crearán.")
        return
    try:
        engine = create_async_engine(DATABASE_URL, echo=False)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        await engine.dispose()
        logger.info("Tablas inicializadas correctamente.")
    except Exception as exc:
        logger.error("No se pudieron crear las tablas: %s", exc)
