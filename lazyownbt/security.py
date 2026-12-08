"""Filtros de seguridad y helpers criptográficos.

Contrato: SEC-001 — Manejo seguro de secretos.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable


class SecretsFilter(logging.Filter):
    """Filtro de logging que redacta valores de secretos.

    Cubre el contrato SEC-001.6.
    """

    REDACTED = "[REDACTED]"

    def __init__(self, env_keys: Iterable[str]):
        super().__init__()
        self._keys = tuple(k.upper() for k in env_keys)

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_secrets(record.msg, self._keys)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {
                    k: redact_secrets(str(v), self._keys) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
            elif isinstance(record.args, tuple):
                record.args = tuple(
                    redact_secrets(a, self._keys) if isinstance(a, str) else a
                    for a in record.args
                )
        return True


def redact_secrets(message: str, env_keys: Iterable[str] = ()) -> str:
    """Redacta apariciones ``KEY=valor`` / ``KEY: valor`` de los secretos dados.

    Se usa tanto en logs como antes de enviar telemetría a un modelo local
    (AI-001.5), para que un secreto nunca salga del proceso.
    """
    out = message
    for key in tuple(k.upper() for k in env_keys):
        pattern = re.compile(
            rf"({re.escape(key)}\s*[:=]\s*)([^\s,;]+)",
            flags=re.IGNORECASE,
        )
        out = pattern.sub(rf"\1{SecretsFilter.REDACTED}", out)
    return out


def install_secrets_filter(logger: logging.Logger, env_keys: Iterable[str]) -> None:
    """Instala el SecretsFilter en un logger."""
    flt = SecretsFilter(env_keys)
    logger.addFilter(flt)
    for handler in logger.handlers:
        handler.addFilter(flt)


def verify_password(plain: str, hashed: str) -> bool:
    """Compara una contraseña contra un hash bcrypt (SEC-001.4)."""
    import bcrypt

    try:
        return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))
    except (ValueError, TypeError):
        return False
