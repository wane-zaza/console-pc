"""Modes de ventilation de Monitoring PC (carte graphique + ventilateurs branchés sur la carte mère), via LibreHardwareMonitor.

- Standard : rien n'est piloté, BIOS et pilote NVIDIA gardent la main (réglage d'usine, choisi par défaut).
- Silencieux / Turbo : courbe température -> vitesse, recalculée toutes les 3 s (ventilateurs carte mère suivent le processeur, ceux de la carte graphique suivent le GPU).
- Pleine vitesse : 100 %.
Sécurités : 100 % dès qu'une température atteint son seuil d'alerte ; vitesse minimale ; température inconnue -> retour au BIOS ;
à l'arrêt de Monitoring PC (bouton, icône, gestionnaire), tous les ventilateurs pilotés sont rendus au BIOS. Un ventilateur décoché (pompe de
watercooling par exemple) n'est jamais touché. Réglage : donnees/console_pc_ventilateurs.json."""
from __future__ import annotations

import json
import logging

import aiohttp

import config

log = logging.getLogger("console_pc")
FICHIER = config.DOSSIER_DONNEES / "console_pc_ventilateurs.json"
MODES = {
    "standard": {"libelle": "Standard", "detail": "BIOS et pilote NVIDIA décident (réglage d'usine)."},
    "silencieux": {"libelle": "Silencieux", "detail": "Le plus lent possible tant que c'est frais ; accélère franchement au-delà de 70 °C.",
                   "carte": [(45, 30), (60, 40), (72, 65), (82, 100)], "gpu": [(55, None), (56, 35), (68, 50), (76, 75), (82, 100)]},
    "turbo": {"libelle": "Turbo", "detail": "Plus de souffle en permanence : composants plus frais, plus de bruit.",
              "carte": [(30, 55), (60, 80), (75, 100)], "gpu": [(35, 45), (60, 70), (72, 100)]},
    "max": {"libelle": "Pleine vitesse", "detail": "Tout à 100 % (bruyant) : pour un test ou une forte chaleur."},
}
DERNIER: dict = {}                 # id -> dernière consigne envoyée (None = rendu au BIOS)


def reglage() -> dict:
    try:
        r = json.loads(FICHIER.read_text(encoding="utf-8"))
        if isinstance(r, dict) and r.get("mode") in MODES and isinstance(r.get("exclus", []), list) and isinstance(r.get("inclus", []), list):
            return {"mode": r["mode"], "exclus": [str(x) for x in r.get("exclus", [])][:20], "inclus": [str(x) for x in r.get("inclus", [])][:20]}
    except (OSError, ValueError):
        pass
    return {"mode": "standard", "exclus": [], "inclus": []}


def enregistrer(corps) -> dict:
    if not isinstance(corps, dict) or corps.get("mode") not in MODES:
        raise ValueError("mode inconnu")
    r = {"mode": corps["mode"]}
    for cle in ("exclus", "inclus"):                    # inclus : pompe probable que tu as choisi de piloter quand même
        l = corps.get(cle, reglage()[cle])
        if not isinstance(l, list) or len(l) > 20 or not all(isinstance(x, str) and x.startswith("/") and len(x) < 80 for x in l):
            raise ValueError("liste de ventilateurs invalide")
        r[cle] = l
    config.ecrire_atomique(FICHIER, json.dumps(r))
    return r


def _courbe(points: list, t: float):
    if t <= points[0][0]:
        return points[0][1]
    for (t1, v1), (t2, v2) in zip(points, points[1:]):
        if t <= t2:
            if v1 is None or v2 is None:
                return v2 if t > t1 else v1
            return v1 + (v2 - v1) * (t - t1) / (t2 - t1)
    return points[-1][1]


def pilote(c: dict, r: dict) -> bool:
    """Décoché = jamais touché ; pompe probable = laissée au BIOS sauf si tu l'as cochée toi-même."""
    return c["id"] not in r.get("exclus", []) and (not c.get("pompe") or c["id"] in r.get("inclus", []))


def consignes(controles: list[dict], mode: str, exclus: list, cpu_c, gpu_c, seuils: dict, inclus: list = ()) -> dict:
    """{id: % ou None (= BIOS)} pour chaque ventilateur piloté. Fonction pure (testée)."""
    res = {}
    for c in controles:
        if not pilote(c, {"exclus": exclus, "inclus": list(inclus)}):
            continue
        gpu = c["id"].startswith("/gpu")
        t = gpu_c if gpu else (max(cpu_c, (gpu_c or 0) - 10) if cpu_c is not None else None)
        if mode == "standard":
            v = None
        elif t is not None and ((gpu and t >= seuils["gpu_c"]) or (not gpu and cpu_c is not None and cpu_c >= seuils["cpu_c"])):
            v = 100                                     # sécurité : seuil d'alerte atteint
        elif mode == "max":
            v = 100
        elif t is None:
            v = None                                    # température inconnue : le BIOS reprend la main
        else:
            v = _courbe(MODES[mode]["gpu" if gpu else "carte"], t)
        res[c["id"]] = None if v is None else round(max(30, min(100, v)))
    return res


async def _envoyer(ident: dict, id_: str, valeur) -> bool:
    url = f"http://127.0.0.1:{ident['port']}/Sensor"
    try:
        async with aiohttp.ClientSession(auth=aiohttp.BasicAuth(ident["utilisateur"], ident["mot_de_passe"]), timeout=aiohttp.ClientTimeout(total=4)) as s:
            async with s.post(url, params={"action": "Set", "id": id_, "value": "null" if valeur is None else str(valeur)}) as r:
                return r.status == 200 and (await r.json(content_type=None)).get("result") == "ok"
    except (aiohttp.ClientError, TimeoutError, ValueError):
        return False


async def piloter(ident: dict | None, controles: list[dict], cpu_c, gpu_c, seuils: dict) -> None:
    if not ident or not controles:
        return
    r = reglage()
    voulu = consignes(controles, r["mode"], r["exclus"], cpu_c, gpu_c, seuils, r["inclus"])
    for id_ in [i for i in DERNIER if i not in voulu]:      # décoché depuis : rendu au BIOS
        voulu[id_] = None
    for id_, v in voulu.items():
        if v is None and id_ not in DERNIER:            # jamais touché : déjà au BIOS
            continue
        avant = DERNIER.get(id_)
        if v is not None and avant is not None and abs(v - avant) < 3:
            continue
        if await _envoyer(ident, id_, v):
            if v is None:
                DERNIER.pop(id_, None)
            else:
                DERNIER[id_] = v


async def rendre_au_bios(ident: dict | None) -> None:
    """À l'arrêt : chaque ventilateur que Monitoring PC a touché revient au BIOS / pilote."""
    if ident:
        for id_ in list(DERNIER):
            if await _envoyer(ident, id_, None):
                DERNIER.pop(id_, None)
