"""Monitoring PC : ce que l'utilisateur a acquitté faute de mise à jour (vieux pilotes) ou choisi de ne plus compter (failles, disque mourant déjà connu).
Un acquittement vaut pour la version (et les failles) vues ce jour-là : tout changement le fait tomber."""
from __future__ import annotations

import json
from datetime import datetime, timedelta

import config

FICHIER = config.DOSSIER_DONNEES / "console_pc_acquits.json"


def _lire() -> dict:
    try:
        d = json.loads(FICHIER.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        d = {}
    d = d if isinstance(d, dict) else {}
    return {k: d[k] if isinstance(d.get(k), dict) else {} for k in ("pilotes", "failles", "disques")}


DISQUE_JOURS = 30


def cle_disque(i: str, a: dict) -> str:
    return f"{i}|{a.get('nom')}"                        # numéro + modèle : deux disques du même modèle restent distincts


def disques_acquittes(avis: dict) -> dict:
    """{numéro: acquittement} encore valables. Un disque revient s'il s'abîme encore (secteurs en hausse de plus d'un quart), si Windows se met
    à le signaler, ou au bout de 30 jours (« je m'en occupe » ne doit pas devenir « oublié »)."""
    acquits, res = _lire()["disques"], {}
    limite = (datetime.now() - timedelta(days=DISQUE_JOURS)).strftime("%Y-%m-%d")
    for i, a in avis.items():
        r = acquits.get(cle_disque(i, a))
        if isinstance(r, dict) and str(r.get("date", "")) >= limite and (a.get("secteurs") or 0) <= (r.get("secteurs") or 0) * 1.25 + 20 and (r.get("windows") or not a.get("windows")):
            res[i] = r
    return res


def _hwid(p: dict) -> str:
    return str(p.get("hwid") or "").lower()


def annoter_pilotes(pilotes: list[dict], proposes: list[dict] | None) -> list[dict]:
    """Ajoute « suivi » : maj (Windows Update en propose un), acquitte, rien (cherché, rien trouvé), inconnu (pas encore cherché)."""
    acquits, res = _lire()["pilotes"], []
    for p in pilotes:
        nom, hwid = str(p.get("appareil") or "").lower(), _hwid(p)
        maj = next((w for w in proposes or [] if (w.get("modele") or "").lower() == nom or (hwid and _hwid(w) and hwid.startswith(_hwid(w)))), None)
        suivi = "maj" if maj else "acquitte" if nom and acquits.get(p["appareil"]) == p.get("version") else "inconnu" if proposes is None else "rien"
        res.append({**p, "suivi": suivi, "maj": maj})
    return res


def _proposee(f: dict) -> str | None:
    """Mise à jour proposée pour cette faille (sa version, « ? » si inconnue), None s'il n'y en a pas."""
    return (f.get("disponible") or "?") if f.get("maj_disponible") else None


def separer_failles(failles: list[dict]) -> tuple[list[dict], list[dict]]:
    """(à traiter, acquittées). Une mise à jour parue après l'acquittement fait revenir la faille ; celle qui existait déjà ce jour-là, non."""
    acquits, reste, faites = _lire()["failles"], [], []
    for f in failles:
        a = acquits.get(f.get("logiciel")) or {}
        ok = a.get("version") == f.get("version") and f.get("cve") in (a.get("cves") or []) and _proposee(f) in (None, a.get("proposee"))
        (faites if ok else reste).append(f)
    return reste, faites


def acquitter(genre: str, nom: str, oui: bool, pilotes: list[dict], failles: list[dict], avis: dict | None = None) -> list[str]:
    """Acquitte (ou annule) un élément, ou tous les pilotes sans mise à jour avec le nom « tout ». `pilotes` déjà annotés. -> noms touchés."""
    d = _lire()
    noms: list[str] = []
    if genre == "pilote":
        for p in pilotes:
            if p.get("ancien") and nom in ("tout", p["appareil"]) and p["suivi"] == ("rien" if oui else "acquitte"):
                noms.append(p["appareil"])
                if oui:
                    d["pilotes"][p["appareil"]] = p.get("version")
                else:
                    d["pilotes"].pop(p["appareil"], None)
    elif genre == "faille":
        groupe = [f for f in failles if f.get("logiciel") == nom]
        if groupe:
            noms = [nom]
            if oui:
                d["failles"][nom] = {"version": groupe[0].get("version"), "cves": sorted(f["cve"] for f in groupe), "proposee": _proposee(groupe[0])}
            else:
                d["failles"].pop(nom, None)
    elif genre == "disque":
        i, a = next(((i, a) for i, a in (avis or {}).items() if cle_disque(i, a) == nom), (None, None))
        if oui and a and a.get("niveau") in ("critique", "surveiller"):
            d["disques"][nom] = {"date": datetime.now().strftime("%Y-%m-%d %H:%M"), "secteurs": a.get("secteurs") or 0, "windows": bool(a.get("windows"))}
            noms = [str(a.get("nom"))]
        elif not oui and nom in d["disques"]:
            d["disques"].pop(nom)
            noms = [nom.split("|", 1)[-1]]
    if not noms:
        raise ValueError("Rien à acquitter : lance d'abord la recherche, ou une mise à jour est disponible.")
    config.ecrire_atomique(FICHIER, json.dumps(d, ensure_ascii=False))
    return noms
