"""Tâches de fond « lancer et oublier » : garde une référence FORTE (asyncio ne garde que des références faibles : une tâche sans référence peut être
supprimée par le ramasse-miettes en plein travail) et journalise toute exception au lieu de la perdre."""
from __future__ import annotations

import asyncio
import logging

log = logging.getLogger("fond")
_EN_COURS: set[asyncio.Task] = set()


def lancer(coroutine) -> asyncio.Task:
    tache = asyncio.create_task(coroutine)
    _EN_COURS.add(tache)
    tache.add_done_callback(_terminee)
    return tache


def _terminee(tache: asyncio.Task) -> None:
    _EN_COURS.discard(tache)
    if not tache.cancelled() and tache.exception() is not None:
        log.error("Tâche de fond terminée par une erreur : %r", tache.exception(), exc_info=tache.exception())


def en_cours() -> int:
    return len(_EN_COURS)
