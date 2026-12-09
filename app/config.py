"""Monitoring PC installée seule : emplacements et écriture des fichiers (version réduite du config.py d'IA locale, sans config.yaml)."""
from __future__ import annotations

import json
import logging
import os
import threading
from datetime import datetime
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
DOSSIER_DONNEES = RACINE / "donnees"
DOSSIER_JOURNAUX = RACINE / "journaux"
for _d in (DOSSIER_DONNEES, DOSSIER_JOURNAUX):
    _d.mkdir(exist_ok=True)
log = logging.getLogger("console_pc.actions")
_VERROU = threading.Lock()


def ecrire_atomique(chemin: Path, texte: str) -> None:
    """Fichier temporaire voisin puis remplacement : une coupure de courant laisse l'ancien fichier intact."""
    chemin = Path(chemin)
    with _VERROU:
        tmp = chemin.with_name(chemin.name + ".tmp")
        tmp.write_text(texte, encoding="utf-8")
        os.replace(tmp, chemin)


def journaliser_action(utilisateur: str, action: str, detail: str = "") -> None:
    """Ce qui a été demandé depuis la page (journaux/actions.log, une ligne par action)."""
    with _VERROU, open(DOSSIER_JOURNAUX / "actions.log", "a", encoding="utf-8") as f:
        f.write(json.dumps({"temps": datetime.now().isoformat(timespec="seconds"), "action": action, "detail": detail}, ensure_ascii=False) + "\n")
