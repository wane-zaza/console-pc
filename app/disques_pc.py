"""Monitoring PC : disques qui vont lâcher. Deux sources, car Windows affiche « en bonne santé » jusqu'au bout :

- le journal Windows (toujours lu) : erreurs signalées par un disque ces 7 derniers jours ;
- les compteurs d'usure du disque (SMART), lus avec les droits administrateur quand l'utilisateur le demande
  (install/console_pc_eleve.ps1 -Action disques -> donnees/console_pc_smart.json)."""
from __future__ import annotations

import json
import re
from datetime import datetime

import config

FICHIER = config.DOSSIER_DONNEES / "console_pc_smart.json"
PERIME_JOURS = 30


def lire() -> dict:
    """{"date": ..., "disques": {numéro: mesures}} ; vide si jamais lus."""
    try:
        d = json.loads(FICHIER.read_text(encoding="utf-8-sig"))
        return {"date": str(d["date"]), "disques": {str(x["id"]): x for x in d["disques"] if isinstance(x, dict)}}
    except (OSError, ValueError, KeyError, TypeError):
        return {"date": None, "disques": {}}


def _smart(m: dict, ssd: bool) -> list[tuple[str, str]]:
    """Mesures d'un disque -> [(niveau, raison)]."""
    res = []
    a = m.get("attributs") if isinstance(m.get("attributs"), dict) else {}
    n = lambda k: int(a.get(k) or 0)
    if m.get("predit"):
        res.append(("critique", "le disque annonce lui-même une panne prochaine"))
    # Un SSD remplace quelques cellules en temps normal : seuils plus hauts que pour un disque à plateaux
    for cle, libelle, surveiller, critique in (("5", "secteur(s) déjà remplacé(s)", 50 if ssd else 1, 1000 if ssd else 100),
                                               ("197", "secteur(s) illisible(s) en attente", 10 if ssd else 1, 100 if ssd else 10),
                                               ("198", "secteur(s) perdu(s)", 10 if ssd else 1, 100 if ssd else 10), ("187", "erreur(s) non corrigée(s)", 1, 10 ** 12)):
        if n(cle) >= surveiller:
            res.append(("critique" if n(cle) >= critique else "surveiller", f"{n(cle)} {libelle}"))
    usure = m.get("usure")
    if isinstance(usure, (int, float)) and 80 <= usure <= 255:
        res.append(("critique" if usure >= 95 else "surveiller", f"usé à {usure:.0f} %"))
    if (m.get("erreurs_lecture") or 0) > 0:
        res.append(("surveiller", f"{m['erreurs_lecture']} erreur(s) de lecture non corrigée(s)"))
    return res


def avis(disques: list[dict], journal: dict | None, smart: dict | None = None) -> dict:
    """{numéro: {"nom", "niveau": ok | surveiller | critique | inconnu, "raisons", "smart": critique ou surveiller d'après les compteurs seuls, "heures"}}."""
    smart = lire() if smart is None else smart
    g = next((x for x in (journal or {}).get("categories", []) if x["categorie"] == "disque"), None)
    erreurs = {}
    traite = bool(g) and not g.get("nouveaux", g["nombre"])            # « marqué comme traité » : plus d'urgence, mais le disque reste à surveiller
    for o in (g or {}).get("objets", []):
        if m := re.fullmatch(r"Disque n°(\d+)", o["nom"]):
            erreurs[m.group(1)] = o["fois"] if traite else min(o["fois"], g.get("nouveaux", o["fois"]))
    pire = lambda motifs: "critique" if any(x == "critique" for x, _ in motifs) else "surveiller" if motifs else None
    res = {}
    for d in disques or []:
        i = str(d.get("id"))
        mesures = smart["disques"].get(i)
        if mesures and mesures.get("nom") and mesures["nom"] != d.get("nom"):          # numéro réattribué (disque changé)
            mesures = None
        motifs = _smart(mesures, d.get("type") == "SSD") if mesures else []
        tout = ([("critique" if erreurs[i] >= 20 and not traite else "surveiller", f"{erreurs[i]} erreur(s) signalée(s) par Windows en 7 jours{', marquées comme traitées' if traite else ''}")] if i in erreurs else []) + motifs
        if le := (g or {}).get("pannes", {}).get(f"Disque n°{i}"):
            vu = le <= (g.get("traite_le") or "")
            tout.insert(0, ("surveiller" if vu else "critique", f"a annoncé sa panne à Windows le {le}"))
        if d.get("sante") not in (None, "", "Healthy", "Unknown"):
            tout.insert(0, ("critique", f"Windows le signale « {d['sante']} »"))
        lu = bool(mesures and (mesures.get("attributs") or mesures.get("predit") is not None or mesures.get("usure") is not None))
        attributs = (mesures or {}).get("attributs") if isinstance((mesures or {}).get("attributs"), dict) else {}
        res[i] = {"nom": d.get("nom"), "niveau": pire(tout) or ("ok" if lu else "inconnu"), "raisons": [r for _, r in tout], "smart": pire(motifs), "lu": lu,
                  "heures": (mesures or {}).get("heures"), "secteurs": sum(int(attributs.get(k) or 0) for k in ("5", "197", "198")),
                  "windows": d.get("sante") not in (None, "", "Healthy", "Unknown")}
    return res


def a_relire(smart: dict | None = None) -> bool:
    d = (lire() if smart is None else smart)["date"]
    try:
        return not d or (datetime.now() - datetime.strptime(d[:10], "%Y-%m-%d")).days >= PERIME_JOURS
    except ValueError:
        return True


def pertes(les_avis: dict) -> list[dict]:
    """Points perdus d'après les compteurs (les erreurs du journal et l'état de Windows sont déjà comptés ailleurs)."""
    res = []
    for a in les_avis.values():
        if a["smart"]:
            grave = a["smart"] == "critique"
            res.append({"points": 15 if grave else 4, "categorie": "matériel", "critere": "Santé des disques", "onglet": "disques", "cle": f"disque_{'panne' if grave else 'use'}:{a['nom']}",
                        "texte": f"Disque « {a['nom']} » {'près de la panne : sauvegarde-le maintenant' if grave else 'à surveiller'} ({', '.join(a['raisons'])})."})
    return res
