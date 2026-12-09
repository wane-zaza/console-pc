"""Monitoring PC : évolution de la note (un point par jour) et bilan des 30 derniers jours."""
from __future__ import annotations

import json
import time
from collections import Counter

import config

FICHIER_NOTES = config.DOSSIER_DONNEES / "console_pc_notes.json"
FICHIER_FAITS = config.DOSSIER_DONNEES / "console_pc_faits.json"          # mises à jour installées depuis la page


def _liste(fichier) -> list[dict]:
    try:
        x = json.loads(fichier.read_text(encoding="utf-8"))
        return [e for e in x if isinstance(e, dict)] if isinstance(x, list) else []
    except (OSError, ValueError):
        return []


def noter(score: dict, jour: str | None = None) -> None:
    """La note du jour (la dernière calculée remplace les précédentes)."""
    jour = jour or time.strftime("%Y-%m-%d")
    point = {"jour": jour, "score": score["score"], "materiel": score["materiel"]["score"], "logiciel": score["logiciel"]["score"]}
    notes = _liste(FICHIER_NOTES)
    if notes and notes[-1] == point:
        return
    config.ecrire_atomique(FICHIER_NOTES, json.dumps([n for n in notes if n.get("jour") != jour][-399:] + [point]))


def ajouter_fait(libelle: str, date: str | None = None) -> None:
    fait = {"date": date or time.strftime("%Y-%m-%d %H:%M"), "libelle": libelle}
    faits = _liste(FICHIER_FAITS)
    if fait not in faits:
        config.ecrire_atomique(FICHIER_FAITS, json.dumps(faits[-199:] + [fait], ensure_ascii=False))


def bilan(incidents: list[dict], mesures: list[dict], corrections: list[dict], maintenant: float | None = None) -> dict:
    maintenant = maintenant or time.time()
    limite = maintenant - 30 * 86400
    depuis = time.strftime("%Y-%m-%d", time.localtime(limite))
    notes = [n for n in _liste(FICHIER_NOTES) if isinstance(n.get("jour"), str) and isinstance(n.get("score"), int)]
    mois = [n for n in notes if n["jour"] >= depuis]
    faits = [f for f in _liste(FICHIER_FAITS) if str(f.get("date", "")) >= depuis]
    faits += [{"date": c.get("date"), "libelle": c.get("libelle")} for c in corrections if c.get("ok") and str(c.get("date", "")) >= depuis]
    recents = [m for m in mesures if isinstance(m, dict) and m.get("t", 0) >= limite]
    maxi = lambda k: max((m[k] for m in recents if m.get(k) is not None), default=None)
    compte = Counter(i.get("titre") for i in incidents if i.get("t", 0) >= limite)
    return {"notes": notes[-180:], "debut": mois[0]["score"] if mois else None, "fin": mois[-1]["score"] if mois else None, "jours": len(mois),
            "faits": sorted(faits, key=lambda f: str(f.get("date")), reverse=True)[:40], "nb_faits": len(faits),
            "incidents": [{"titre": t, "fois": n} for t, n in compte.most_common(8)], "cpu_max": maxi("cpu_c"), "gpu_max": maxi("gpu_c")}
