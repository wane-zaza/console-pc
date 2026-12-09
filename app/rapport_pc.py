"""Monitoring PC : rapport à envoyer quand quelque chose ne va pas. Anonymisé ici, relu par l'utilisateur dans la page, jamais envoyé tout seul."""
from __future__ import annotations

import os
import re
import socket
import time

import config


def anonymiser(texte: str, noms: list[str] | None = None) -> str:
    """Retire ce qui désigne la personne ou son PC : nom de compte, nom du PC, dossiers personnels, adresses, identifiants."""
    for motif, remplace in ((r"([A-Z]:\\{1,2}Users\\{1,2})[^\\\r\n\"'<>|]+", r"\1(compte)"), (r"/Users/[^/\r\n\"'<>|]+", "/Users/(compte)"),
                            (r"[\w.+-]+@[\w-]+\.[\w.-]+", "(adresse mail)"), (r"(?<![\w:\\])\\\\[^\\\s\"']+\\[^\s\"']*", "(dossier réseau)"),
                            (r"\bS-1-\d+(?:-\d+)+\b", "(identifiant)"), (r"\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b", "(identifiant)"),
                            (r"\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b", "(adresse réseau)"), (r"\b(?!127\.0\.0\.1\b)(?:\d{1,3}\.){3}\d{1,3}\b", "(adresse IP)"),
                            (r"\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b", "(adresse IP)")):
        texte = re.sub(motif, remplace, texte, flags=re.I)
    if noms is None:
        noms = [os.environ.get(v, "") for v in ("USERNAME", "COMPUTERNAME", "USERDOMAIN", "USERDNSDOMAIN")] + [socket.gethostname(), socket.getfqdn()]
    for n in sorted({n for n in noms if len(n) > 2 and n.lower() not in ("workgroup", "localhost")}, key=len, reverse=True):
        texte = re.sub(rf"(?<!\w){re.escape(n)}(?!\w)", "(nom masqué)", texte, flags=re.I)
    return texte


def erreurs_recentes(lignes_max: int = 40) -> str:
    """Dernières alertes du journal de l'application (avec le détail technique qui suit chacune)."""
    res: list[str] = []
    try:
        texte = (config.RACINE / "journaux" / "console_pc.log").read_text(encoding="utf-8", errors="replace")[-200_000:]
    except OSError:
        return ""
    garder = False
    for ligne in texte.splitlines():
        if m := re.match(r"\d{4}-\d\d-\d\d \S+ (\w+) ", ligne):
            garder = m.group(1) in ("WARNING", "ERROR", "CRITICAL")
        if garder:
            res.append(ligne[:300])
    return "\n".join(res[-lignes_max:])


def rapport(inv: dict | None, maj: dict | None, eleves: list[dict], version: str | None, capteurs: bool) -> str:
    inv, maj = inv or {}, maj or {}
    s, c = inv.get("systeme") or {}, inv.get("carte_mere") or {}
    noms = lambda cle: ", ".join(str(x.get("nom")) for x in inv.get(cle) or []) or "inconnu"
    oui = lambda x: "oui" if x else "non"
    lignes = [f"Monitoring PC {version or '(projet IA locale)'} — {time.strftime('%Y-%m-%d %H:%M')}",
              f"Windows : {s.get('nom')} {s.get('version')} (build {s.get('build')})", f"Processeur : {noms('cpu')}", f"Carte graphique : {noms('gpu')}",
              f"Carte mère : {c.get('fabricant')} {c.get('modele')}", f"Mémoire : {inv.get('ram_totale_go')} Go",
              f"Portable : {oui(inv.get('batterie'))} ; géré par une entreprise : {oui((inv.get('machine') or {}).get('gere'))} ; capteurs actifs : {oui(capteurs)}",
              f"Dernière recherche de mises à jour : {maj.get('date') or 'jamais'}"]
    lignes += [f"  échec « {k} » : {v}" for k, v in (maj.get("erreurs") or {}).items()]
    lignes += [f"Action « {e.get('action')} » : échec — {e.get('detail')}" for e in eleves if e.get("etat") == "echec"]
    return anonymiser("\n".join(lignes) + "\n\nDernières erreurs :\n" + (erreurs_recentes() or "aucune"))
