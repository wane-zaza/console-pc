"""Monitoring PC : les trous de l'historique. Pour chaque période sans mesure, le journal Windows (allumages, extinctions, veilles) dit si le PC était
« eteint » (courbes à 0) ou allumé « sans_mesure » (courbes coupées). Lecture seule."""
from __future__ import annotations

import json
import time

# Extinction : Kernel-General 13, mise en veille Kernel-Power 42. Allumage : Kernel-General 12, Kernel-Boot 27 (démarrage rapide), sortie de veille Kernel-Power 107.
SCRIPT = r"""
$f = "<QueryList><Query Id='0' Path='System'><Select Path='System'>*[System[TimeCreated[timediff(@SystemTime) &lt;= 2678400000] and (
(Provider[@Name='Microsoft-Windows-Kernel-General'] and (EventID=12 or EventID=13)) or (Provider[@Name='Microsoft-Windows-Kernel-Boot'] and EventID=27) or
(Provider[@Name='Microsoft-Windows-Kernel-Power'] and (EventID=42 or EventID=107)))]]</Select></Query></QueryList>"
$l = @(Get-WinEvent -FilterXml $f | ForEach-Object { @{ t = [int][DateTimeOffset]::new($_.TimeCreated).ToUnixTimeSeconds(); m = ($_.Id -in 12, 27, 107) } })
ConvertTo-Json -InputObject $l -Compress
"""
CACHE: dict = {"t": 0.0, "evenements": []}


async def evenements(ps) -> list[tuple[float, bool]]:
    """[(heure, True = allumage / False = extinction)] des 31 derniers jours, trié ; relu au plus toutes les 10 min (échec : dernière lecture gardée)."""
    if time.time() - CACHE["t"] > 600:
        CACHE["t"] = time.time()
        try:
            CACHE["evenements"] = sorted((float(e["t"]), bool(e["m"])) for e in json.loads(await ps(SCRIPT, 40)))
        except (ValueError, KeyError, TypeError, RuntimeError, OSError):
            CACHE["t"] -= 540            # nouvel essai dans une minute
    return CACHE["evenements"]


def decouper(debut: float, fin: float, evts: list[tuple[float, bool]], tolerance: float) -> list[dict]:
    """Un trou [debut, fin] -> segments {"debut", "fin", "type"}. Un allumage sans extinction juste avant = arrêt brutal : le PC était éteint depuis
    le dernier signe de vie. Les petits restes (« sans mesure » plus courts que la tolérance) sont rattachés à l'extinction voisine."""
    segs: list[dict] = []
    curseur, allume = debut, True

    def ajouter(jusqu: float, type_: str) -> None:
        nonlocal curseur
        if jusqu > curseur:
            if segs and segs[-1]["type"] == type_:
                segs[-1]["fin"] = jusqu
            else:
                segs.append({"debut": curseur, "fin": jusqu, "type": type_})
            curseur = jusqu

    demarrage = None                     # dernier allumage vu dans le trou
    for t, marche in evts:
        if not debut <= t <= fin:
            continue
        if marche:
            if demarrage is not None and t - demarrage < 60:          # Kernel-General 12 et Kernel-Boot 27 : le même allumage
                continue
            ajouter(t, "eteint")         # extinction notée, ou arrêt brutal (heure inconnue : compté depuis le dernier signe de vie)
            allume, demarrage = True, t
        elif allume:
            ajouter(t, "sans_mesure")
            allume = False
    ajouter(fin, "sans_mesure" if allume else "eteint")
    if any(s["type"] == "eteint" for s in segs):
        propres: list[dict] = []
        for s in segs:
            if s["type"] == "sans_mesure" and s["fin"] - s["debut"] < tolerance:
                s = {**s, "type": "eteint"}
            if propres and propres[-1]["type"] == s["type"]:
                propres[-1]["fin"] = s["fin"]
            else:
                propres.append(s)
        segs = propres
    return segs


def trous(temps: list[float], debut: float, fin: float, evts: list[tuple[float, bool]], seuil: float, tolerance: float) -> list[dict]:
    """Tous les trous de plus de `seuil` secondes entre les mesures (bords de la période compris)."""
    bornes = [debut, *sorted(t for t in temps if debut < t < fin), fin]
    return [s for a, b in zip(bornes, bornes[1:]) if b - a > seuil for s in decouper(a, b, evts, tolerance)]
