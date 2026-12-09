"""Supervision du PC (Monitoring PC) : ce que console_pc.py ne mesurait pas encore.

- disques : place de chaque lecteur, activité par disque physique ;
- réseau : latence et pertes vers Internet (connexions TCP, sans droits administrateur), cartes réseau actives, programmes connectés ;
- programmes : les plus gourmands en processeur ;
- journal Windows (7 jours) : écrans bleus, arrêts brutaux, erreurs matérielles (WHEA), erreurs disque, pilote graphique, services et applications plantés ;
- seuils réglables, incidents (début, fin, durée) avec notification Windows, et trois scores : matériel, logiciel, global.

Tout est en LECTURE : aucune action sur le PC."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import statistics
import time
from collections import Counter, deque
from datetime import datetime

import psutil

import config

log = logging.getLogger("supervision_pc")
D = config.DOSSIER_DONNEES
FICHIER_SEUILS = D / "console_pc_seuils.json"
FICHIER_INCIDENTS = D / "console_pc_incidents.json"
FICHIER_TRAITES = D / "console_pc_traites.json"        # « Marquer comme traité » : {catégorie du journal: date} ; seuls les événements plus récents comptent
FICHIER_APP = D / "console_pc_app.json"              # application à part en marche : {pid, port}

# nom : (défaut, minimum, maximum, unité, libellé)
SEUILS = {
    "cpu_c": (90, 60, 105, "°C", "Processeur trop chaud"),
    "gpu_c": (85, 60, 100, "°C", "Carte graphique trop chaude"),
    "carte_mere_c": (70, 40, 95, "°C", "Carte mère trop chaude"),
    "disque_c": (60, 40, 80, "°C", "Disque trop chaud"),
    "ram_pct": (92, 60, 100, "%", "Mémoire presque pleine"),
    "disque_plein_pct": (90, 50, 99, "%", "Lecteur presque plein"),
    "ssd_vie_pct": (20, 5, 50, "%", "Usure d'un SSD (vie restante sous)"),
    "latence_ms": (150, 20, 2000, "ms", "Internet lent (latence au-dessus de)"),
    "perte_pct": (30, 5, 100, "%", "Coupures Internet (pertes au-dessus de)"),
}
CIBLES_INTERNET = (("1.1.1.1", 443), ("8.8.8.8", 443), ("9.9.9.9", 443))


def _lire(fichier, defaut):
    try:
        return json.loads(fichier.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return defaut


def _maintenant() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M")


# ------------------------------------------------------------------ seuils
def seuils() -> dict:
    enr = _lire(FICHIER_SEUILS, {})
    enr = enr if isinstance(enr, dict) else {}
    res = {}
    for nom, (defaut, mini, maxi, *_r) in SEUILS.items():
        v = enr.get(nom, defaut)
        res[nom] = min(maxi, max(mini, v)) if isinstance(v, (int, float)) and not isinstance(v, bool) else defaut
    return res


def description_seuils() -> list[dict]:
    s = seuils()
    return [{"nom": n, "valeur": s[n], "defaut": d, "min": mi, "max": ma, "unite": u, "libelle": l} for n, (d, mi, ma, u, l) in SEUILS.items()]


def enregistrer_seuils(corps) -> dict:
    """Valeurs numériques dans leurs bornes, noms connus uniquement ; renvoie les seuils retenus."""
    if not isinstance(corps, dict) or not corps:
        raise ValueError("Seuils invalides.")
    s = seuils()
    for nom, v in corps.items():
        if nom not in SEUILS or isinstance(v, bool) or not isinstance(v, (int, float)):
            raise ValueError(f"Seuil inconnu ou non numérique : {nom}")
        _d, mini, maxi, *_r = SEUILS[nom]
        if not mini <= v <= maxi:
            raise ValueError(f"{SEUILS[nom][4]} : entre {mini} et {maxi} {SEUILS[nom][3]}.")
        s[nom] = round(v)
    config.ecrire_atomique(FICHIER_SEUILS, json.dumps(s))
    return s


# ------------------------------------------------------------------ réseau
SONDES: deque = deque(maxlen=20)          # 10 min de sondes (une toutes les 30 s) : {t, latence_ms | None, pertes}


JOIGNABLE = {"vu": False}                 # au moins une sonde a réussi depuis le démarrage


async def _connexion(hote: str, port: int) -> float | None:
    t = time.perf_counter()
    try:
        _r, w = await asyncio.wait_for(asyncio.open_connection(hote, port), timeout=2)
        w.close()
        return round((time.perf_counter() - t) * 1000, 1)
    except (OSError, asyncio.TimeoutError):
        return None


async def sonder_internet() -> dict:
    """Trois connexions TCP (Cloudflare, Google, Quad9) : latence médiane et pertes."""
    r = await asyncio.gather(*(_connexion(h, p) for h, p in CIBLES_INTERNET))
    ok = [x for x in r if x is not None]
    s = {"t": time.time(), "latence_ms": round(statistics.median(ok), 1) if ok else None, "pertes": len(r) - len(ok), "essais": len(r)}
    SONDES.append(s)
    return s


def etat_internet() -> dict:
    if any(s["latence_ms"] is not None for s in SONDES):
        JOIGNABLE["vu"] = True
    sondes = list(SONDES) if JOIGNABLE["vu"] else []             # jamais joint : réseau d'entreprise qui filtre ces adresses, pas une coupure
    essais = sum(s["essais"] for s in sondes)
    lat = [s["latence_ms"] for s in sondes if s["latence_ms"] is not None]
    return {"derniere": sondes[-1] if sondes else None, "perte_pct": round(100 * sum(s["pertes"] for s in sondes) / essais) if essais else None,
            "latence_moy_ms": round(sum(lat) / len(lat), 1) if lat else None, "coupe": bool(sondes) and sondes[-1]["pertes"] == sondes[-1]["essais"],
            "historique": [{"t": s["t"], "latence_ms": s["latence_ms"], "pertes": s["pertes"]} for s in sondes]}


def cartes_reseau() -> list[dict]:
    stats, adresses = psutil.net_if_stats(), psutil.net_if_addrs()
    res = []
    for nom, st in stats.items():
        if not st.isup or nom.lower().startswith(("loopback", "vethernet", "bluetooth")) or "pseudo" in nom.lower():
            continue
        ipv4 = next((a.address for a in adresses.get(nom, []) if a.family == 2 and not a.address.startswith("169.254.")), None)
        if not ipv4:
            continue
        type_ = "Wi-Fi" if any(m in nom.lower() for m in ("wi-fi", "wifi", "wlan", "sans fil")) else "VPN" if "tailscale" in nom.lower() else "Câble"
        res.append({"nom": nom, "type": type_, "vitesse_mbps": st.speed or None, "ipv4": ipv4})
    return res


def programmes_connectes(debits: dict | None = None) -> list[dict]:
    """Un programme = une ligne, échanges internes au PC exclus. `debits` : {pid: [octets/s reçus, envoyés]} (debit_pc.py)."""
    debits = debits or {}
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.Error, OSError):
        return []
    interne = lambda ip: ip.startswith(("127.", "::ffff:127.")) or ip == "::1"
    compte = Counter(c.pid for c in conns if c.status == psutil.CONN_ESTABLISHED and c.raddr and c.pid and not interne(c.raddr.ip))
    res: dict = {}
    for pid in {*compte, *debits}:
        try:
            nom = psutil.Process(pid).name()
        except (psutil.Error, ValueError):
            continue
        p = res.setdefault(nom, {"nom": nom, "connexions": 0, "recu": 0, "envoye": 0})
        p["connexions"] += compte[pid]
        recu, envoye = debits.get(pid, (0, 0))
        p["recu"] += recu
        p["envoye"] += envoye
    return sorted(res.values(), key=lambda p: (-p["recu"] - p["envoye"], -p["connexions"], p["nom"].lower()))[:40]


# ------------------------------------------------------------------ disques
ACTIVITE: dict = {"t": 0.0, "compteurs": None}


def activite_disques() -> dict:
    """Mo/s lus et écrits par disque physique depuis l'appel précédent ({'PhysicalDrive0': {...}})."""
    t = time.time()
    try:
        c = psutil.disk_io_counters(perdisk=True) or {}
    except (OSError, RuntimeError):
        return {}
    res = {}
    if ACTIVITE["compteurs"] and t > ACTIVITE["t"]:
        dt = t - ACTIVITE["t"]
        for nom, x in c.items():
            a = ACTIVITE["compteurs"].get(nom)
            if a:
                res[nom] = {"lu": round((x.read_bytes - a.read_bytes) / dt / 1024**2, 1), "ecrit": round((x.write_bytes - a.write_bytes) / dt / 1024**2, 1),
                            "occupe_pct": min(100, round((getattr(x, "busy_time", 0) - getattr(a, "busy_time", 0)) / dt / 10)) if hasattr(x, "busy_time") else None}
    ACTIVITE.update(t=t, compteurs=c)
    return res


def lecteurs() -> list[dict]:
    res = []
    for p in psutil.disk_partitions(all=False):
        if "cdrom" in p.opts:                # un DVD est toujours « plein »
            continue
        try:
            u = psutil.disk_usage(p.mountpoint)
        except OSError:
            continue
        res.append({"lecteur": p.mountpoint.rstrip("\\"), "fs": p.fstype, "total_go": round(u.total / 1024**3), "libre_go": round(u.free / 1024**3, 1), "pct": round(u.percent)})
    return res


# ------------------------------------------------------------------ programmes : processeur et mémoire en UN passage, dans un fil à part, au plus toutes les 8 s
# Sous Windows, ~160 processus protégés coûtent ~15 ms chacun (psutil relit toute la table) : ~3 s par passage. Jamais sur la boucle du serveur,
# et seulement quand la page est ouverte (rien n'est mesuré quand personne ne regarde).
PROCESSUS: dict = {"t": 0.0, "temps": {}, "donnees": None, "tache": None}
VALIDITE_PROCESSUS_S = 8


def _passage_processus() -> dict:
    t, coeurs = time.time(), psutil.cpu_count() or 1
    dt, avant = t - PROCESSUS["t"], PROCESSUS["temps"]
    temps, cpu, ram, nb = {}, {}, {}, Counter()
    for p in psutil.process_iter(["name", "memory_info", "cpu_times"]):
        nom, mem, ct = p.info["name"], p.info["memory_info"], p.info["cpu_times"]
        if not nom or p.pid == 0:
            continue
        if mem:
            ram[nom] = ram.get(nom, 0) + mem.rss
            nb[nom] += 1
        if ct:
            temps[p.pid] = ct.user + ct.system
            if p.pid in avant and dt > 0:
                g = cpu.setdefault(nom, {"nom": nom, "cpu_pct": 0.0, "instances": 0})       # chrome.exe ×30 -> une ligne
                g["cpu_pct"] += max(0.0, temps[p.pid] - avant[p.pid]) / dt / coeurs * 100
                g["instances"] += 1
    PROCESSUS.update(t=t, temps=temps)
    cpus = {n: round(g["cpu_pct"], 1) for n, g in cpu.items()}
    tous = [{"nom": n, "cpu_pct": cpus.get(n, 0), "ram_mo": round(o / 1024**2), "instances": nb[n]} for n, o in ram.items()]
    top = [dict(g, cpu_pct=round(g["cpu_pct"], 1)) for g in sorted(cpu.values(), key=lambda g: -g["cpu_pct"]) if g["cpu_pct"] >= 0.1]
    return {"top_cpu": top[:8], "nb_processus": len(temps), "programmes": sorted(tous, key=lambda p: (-p["cpu_pct"], -p["ram_mo"]))[:60],
            "top_ram": [{"nom": n, "ram_mo": round(o / 1024**2)} for n, o in sorted(ram.items(), key=lambda x: -x[1])[:8]]}


async def programmes() -> dict:
    """Dernière mesure ; relance un passage en fond si elle a plus de 8 s (attendu seulement la toute première fois)."""
    tache = PROCESSUS["tache"]
    if (tache is None or tache.done()) and time.time() - PROCESSUS["t"] > VALIDITE_PROCESSUS_S:
        async def passer():
            PROCESSUS["donnees"] = await asyncio.to_thread(_passage_processus)
        tache = PROCESSUS["tache"] = asyncio.ensure_future(passer())
    if PROCESSUS["donnees"] is None and tache:
        await tache
    return PROCESSUS["donnees"] or {"top_cpu": [], "top_ram": [], "nb_processus": 0}


# ------------------------------------------------------------------ journal Windows (7 jours, cache 10 min ; lecture sans droits administrateur)
SCRIPT_JOURNAL = r"""
$debut = (Get-Date).AddDays(-7)
$x = "(Level=1 or Level=2 or Level=3) and TimeCreated[timediff(@SystemTime) <= 604800000]"
# Les erreurs de disque à part : un disque mourant en écrit des milliers et cacherait tout le reste
$sys = @(Get-WinEvent -LogName System -FilterXPath "*[System[Provider[@Name!='disk'] and $x]]" -MaxEvents 4000) + @(Get-WinEvent -LogName System -FilterXPath "*[System[Provider[@Name='disk'] and $x]]" -MaxEvents 12000) |
  Where-Object { ($_.ProviderName -eq 'Microsoft-Windows-Kernel-Power' -and $_.Id -eq 41) -or ($_.ProviderName -eq 'EventLog' -and $_.Id -eq 6008) -or
    ($_.ProviderName -match 'WER-SystemErrorReporting' -and $_.Id -eq 1001) -or $_.ProviderName -eq 'Microsoft-Windows-WHEA-Logger' -or
    ($_.ProviderName -in @('disk','Ntfs','stornvme','storahci','Microsoft-Windows-Ntfs') -and $_.Level -le 3) -or ($_.ProviderName -in @('Display','nvlddmkm') -and $_.Level -le 2) -or
    ($_.ProviderName -eq 'Service Control Manager' -and $_.Id -in @(7031,7034,7000,7009,7023,7024)) }
$app = Get-WinEvent -FilterHashtable @{LogName='Application'; StartTime=$debut; Level=2; ProviderName=@('Application Error','Application Hang')} -MaxEvents 500 -ErrorAction SilentlyContinue
@($sys) + @($app) | Where-Object { $_ } | ForEach-Object { @{ t = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm'); id = $_.Id; source = $_.ProviderName; niveau = $_.Level;
  p = @($_.Properties | Select-Object -First 2 | ForEach-Object { "$($_.Value)" }) } } | ConvertTo-Json -Depth 3 -Compress
"""
# catégorie : (libellé, matériel ? , points par événement, plafond, conseil)
CATEGORIES = {
    "ecran_bleu": ("Écrans bleus", True, 8, 20, "Le PC a planté (écran bleu) : pilotes, mémoire ou surchauffe. Regarde la date et ce que tu faisais."),
    "arret_brutal": ("Arrêts brutaux", True, 3, 10, "Arrêt sans passer par « Arrêter » : coupure de courant, plantage ou bouton maintenu."),
    "materiel": ("Erreurs matérielles (WHEA)", True, 5, 20, "Le processeur, la mémoire ou une carte a signalé une erreur : surveille la stabilité et les températures."),
    "disque": ("Erreurs disque", True, 5, 20, "Un disque a signalé des erreurs de lecture ou d'écriture : sauvegarde son contenu."),
    "pilote_graphique": ("Plantages du pilote graphique", True, 2, 10, "Le pilote de la carte graphique a redémarré : mets-le à jour (onglet Mises à jour)."),
    "service": ("Services Windows plantés ou bloqués", False, 1, 8, "Un service s'est arrêté anormalement ou n'a pas démarré."),
    "application": ("Applications plantées", False, 0.5, 8, "Une application s'est fermée sur une erreur ou a cessé de répondre."),
}
JOURNAL: dict = {"t": 0.0, "donnees": None, "en_cours": False}
IDS_SERVICES = (7031, 7034, 7000, 7009, 7023, 7024)        # arrêté anormalement, n'a pas démarré, délai dépassé (7036 = simple changement d'état : ignoré)


def classer(evenement: dict) -> str | None:
    s, i = evenement.get("source", ""), evenement.get("id")
    if "SystemErrorReporting" in s and i == 1001:
        return "ecran_bleu"
    if (s == "Microsoft-Windows-Kernel-Power" and i == 41) or (s == "EventLog" and i == 6008):
        return "arret_brutal"
    if s == "Microsoft-Windows-WHEA-Logger":
        return "materiel"
    if s in ("disk", "Ntfs", "stornvme", "storahci", "Microsoft-Windows-Ntfs"):
        return "disque"
    if s in ("Display", "nvlddmkm"):
        return "pilote_graphique"
    if s == "Service Control Manager" and i in IDS_SERVICES:
        return "service"
    if s in ("Application Error", "Application Hang"):
        return "application"
    return None


def objet_evenement(c: str, e: dict) -> str:
    """Ce que l'événement concerne : service, programme, ou disque (« Disque n°N » = PhysicalDriveN, nommé par la page)."""
    p = [str(x) for x in (e.get("p") or [])] + ["", ""]
    if c == "service":
        return p[1] if p[0].isdigit() else p[0]          # 7009 : délai (ms) puis nom du service
    if c == "application":
        return p[0]
    if c == "disque":
        m = re.search(r"Harddisk(\d+)", p[0])
        return f"Disque n°{m.group(1)}" if m else (p[0] if re.fullmatch(r"[A-Z]:", p[0]) else "")
    return ""


def traites() -> dict:
    t = _lire(FICHIER_TRAITES, {})
    return {k: v for k, v in t.items() if k in CATEGORIES and isinstance(v, str)} if isinstance(t, dict) else {}


def traiter(categorie: str) -> dict | None:
    """« Marquer comme traité » : les événements déjà vus de cette catégorie ne comptent plus dans le score (les nouveaux, si)."""
    if categorie not in CATEGORIES:
        raise ValueError("catégorie inconnue")
    config.ecrire_atomique(FICHIER_TRAITES, json.dumps({**traites(), categorie: _maintenant()}))
    if JOURNAL.get("brut") is not None:
        JOURNAL["donnees"] = resumer_journal(JOURNAL["brut"])
    return JOURNAL["donnees"]


def resumer_journal(evenements: list[dict]) -> dict:
    cats: dict = {}
    deja = traites()
    for e in sorted(evenements, key=lambda e: e.get("t", ""), reverse=True):
        c = classer(e)
        if not c:
            continue
        g = cats.setdefault(c, {"categorie": c, "libelle": CATEGORIES[c][0], "materiel": CATEGORIES[c][1], "conseil": CATEGORIES[c][4], "nombre": 0, "nouveaux": 0,
                                "traite_le": deja.get(c), "dernier": e.get("t"), "exemples": [], "objets": Counter(), "pannes": {}})
        g["nombre"] += 1
        g["nouveaux"] += e.get("t", "") > deja.get(c, "")
        objet = objet_evenement(c, e)
        if objet:
            g["objets"][str(objet)[:60]] += 1
            if c == "disque" and e.get("source") == "disk" and e.get("id") == 52:      # le disque annonce lui-même sa panne (date la plus récente)
                g["pannes"].setdefault(objet, e.get("t", ""))
        if len(g["exemples"]) < 5:
            g["exemples"].append({"t": e.get("t"), "source": e.get("source"), "id": e.get("id"), "objet": str(objet)[:60]})
    for g in cats.values():
        g["objets"] = [{"nom": n, "fois": f} for n, f in g["objets"].most_common(6)]
    ordre = list(CATEGORIES)
    return {"date": _maintenant(), "categories": sorted(cats.values(), key=lambda g: ordre.index(g["categorie"])), "total": sum(g["nombre"] for g in cats.values())}


async def lire_journal(ps) -> dict | None:
    """Résumé des 7 derniers jours (cache 10 min). `ps` : la fonction PowerShell de console_pc (sans fenêtre, UTF-8)."""
    if JOURNAL["donnees"] is not None and time.time() - JOURNAL["t"] < 600:
        return JOURNAL["donnees"]
    if JOURNAL["en_cours"]:
        return JOURNAL["donnees"]
    JOURNAL["en_cours"] = True
    try:
        brut = (await ps(SCRIPT_JOURNAL, delai=120)).strip()
        donnees = json.loads(brut) if brut else []
        donnees = [donnees] if isinstance(donnees, dict) else donnees or []
        JOURNAL.update(brut=donnees, donnees=resumer_journal(donnees), t=time.time())
    except Exception:
        log.info("Monitoring PC : journal Windows illisible", exc_info=True)
    finally:
        JOURNAL["en_cours"] = False
    return JOURNAL["donnees"]


# ------------------------------------------------------------------ scores : matériel, logiciel, global
CRITERES_SUPERVISION = [("Journal Windows (matériel)", "journal"), ("Journal Windows (logiciel)", "journal"), ("Internet", "reseau"), ("Mémoire", "programmes")]


def pertes_supervision(journal: dict | None, internet: dict | None, d: dict | None, s: dict) -> list[dict]:
    pertes = []
    for g in (journal or {}).get("categories", []):
        _l, materiel, points, plafond, conseil = CATEGORIES[g["categorie"]]
        nb = g.get("nouveaux", g["nombre"])
        perte = min(plafond, round(points * nb))
        if perte:
            pertes.append({"points": perte, "categorie": "matériel" if materiel else "logiciel", "critere": "Journal Windows (matériel)" if materiel else "Journal Windows (logiciel)",
                           "onglet": "journal", "cle": f"journal:{g['categorie']}",
                           "texte": f"{g['libelle']} : {nb} en 7 jours{' depuis que tu l’as marqué traité' if g.get('traite_le') else ''} (dernier le {g['dernier']}). {conseil}"})
    if internet and internet.get("perte_pct") is not None and len(internet.get("historique") or []) >= 4:
        if internet["perte_pct"] >= s["perte_pct"]:
            pertes.append({"points": 5, "categorie": "logiciel", "critere": "Internet", "onglet": "reseau", "cle": "internet_instable", "texte": f"Connexion Internet instable : {internet['perte_pct']} % d'échecs sur 10 min (box, câble ou Wi-Fi)."})
        elif (internet.get("latence_moy_ms") or 0) >= s["latence_ms"]:
            pertes.append({"points": 2, "categorie": "logiciel", "critere": "Internet", "onglet": "reseau", "cle": "internet_lent", "texte": f"Internet lent : {internet['latence_moy_ms']:.0f} ms de latence en moyenne."})
    if d and (d.get("ram_pct") or 0) >= s["ram_pct"]:
        pertes.append({"points": 3, "categorie": "logiciel", "critere": "Mémoire", "onglet": "programmes", "cle": "memoire_pleine", "texte": f"Mémoire pleine à {d['ram_pct']:.0f} % : regarde les programmes les plus gourmands."})
    return pertes


def niveau(score: int) -> str:
    return "excellent" if score >= 90 else "bon" if score >= 75 else "moyen" if score >= 50 else "à reprendre"


def trois_scores(pertes: list[dict]) -> dict:
    """Matériel = santé physique (températures, disques, erreurs matérielles) ; logiciel = tout le reste (sécurité, mises à jour, plantages, place, réseau)."""
    mat = max(0, 100 - sum(p["points"] for p in pertes if p["categorie"] == "matériel"))
    logi = max(0, 100 - sum(p["points"] for p in pertes if p["categorie"] != "matériel"))
    glob = round((mat + logi) / 2)
    return {"score": glob, "niveau": niveau(glob), "materiel": {"score": mat, "niveau": niveau(mat)}, "logiciel": {"score": logi, "niveau": niveau(logi)}}


# ------------------------------------------------------------------ incidents : une condition qui commence ouvre un incident (notification), elle se referme quand elle cesse
OUVERTS: dict = {}
NOTIFIER = None                              # fonction (titre, message) fournie par l'application (icône près de l'horloge)
_SUITES: dict = {}


def _incidents() -> list:
    x = _lire(FICHIER_INCIDENTS, [])
    return x if isinstance(x, list) else []


def _sauver(liste: list) -> None:
    limite = time.time() - 90 * 86400
    config.ecrire_atomique(FICHIER_INCIDENTS, json.dumps([i for i in liste if i.get("t", 0) > limite][-500:], ensure_ascii=False))


def incidents(jours: int = 90) -> list:
    limite = time.time() - jours * 86400
    return [i for i in reversed(_incidents()) if i.get("t", 0) > limite]


def _ouvrir(cle: str, niveau_: str, titre: str, detail: str, valeur=None, ponctuel: bool = False) -> None:
    liste = _incidents()
    inc = {"cle": cle, "niveau": niveau_, "titre": titre, "detail": detail, "t": time.time(), "debut": _maintenant(),
           "fin": _maintenant() if ponctuel else None, "duree_min": 0 if ponctuel else None, "valeur_max": valeur}
    liste.append(inc)
    _sauver(liste)
    if not ponctuel:
        OUVERTS[cle] = inc["t"]
    log.warning("Monitoring PC : %s — %s", titre, detail)
    if NOTIFIER:
        try:
            NOTIFIER(f"Monitoring PC : {titre}", detail)
        except Exception:
            log.debug("notification impossible", exc_info=True)


def _maj(cle: str, valeur) -> None:
    if valeur is None:
        return
    liste = _incidents()
    for i in reversed(liste):
        if i["cle"] == cle and i["t"] == OUVERTS.get(cle) and i["fin"] is None:
            if isinstance(valeur, (int, float)) and (i.get("valeur_max") is None or valeur > i["valeur_max"]):
                i["valeur_max"] = valeur
                _sauver(liste)
            return


def _fermer(cle: str) -> None:
    t = OUVERTS.pop(cle, None)
    liste = _incidents()
    for i in reversed(liste):
        if i["cle"] == cle and i["t"] == t and i["fin"] is None:
            i["fin"] = _maintenant()
            i["duree_min"] = round((time.time() - i["t"]) / 60)
            _sauver(liste)
            return


def condition(cle: str, vraie: bool, niveau_: str, titre: str, detail: str, valeur=None, suite: int = 3) -> None:
    """Ouvre l'incident après `suite` mesures consécutives vraies (30 s chacune), le ferme dès que la condition cesse."""
    _SUITES[cle] = _SUITES.get(cle, 0) + 1 if vraie else 0
    if vraie and cle in OUVERTS:
        _maj(cle, valeur)
    elif vraie and _SUITES[cle] >= suite:
        _ouvrir(cle, niveau_, titre, detail, valeur)
    elif not vraie and cle in OUVERTS:
        _fermer(cle)


def reprendre_ouverts() -> None:
    """Au démarrage : les incidents laissés ouverts par un arrêt du programme sont refermés (fin inconnue = heure de reprise)."""
    liste = _incidents()
    for i in liste:
        if i.get("fin") is None:
            i["fin"], i["duree_min"], i["detail"] = _maintenant(), round((time.time() - i["t"]) / 60), i["detail"] + " (fin estimée : programme redémarré)"
    if liste:
        _sauver(liste)


def verifier(m: dict, lhm: dict | None, internet: dict, lecteurs_: list[dict], s: dict) -> None:
    """Appelée toutes les 30 s par la boucle de mesures."""
    if m.get("cpu_c") is not None:
        condition("cpu_chaud", m["cpu_c"] >= s["cpu_c"], "grave", "Processeur trop chaud", f"{m['cpu_c']:.0f} °C (seuil {s['cpu_c']} °C) : vérifie le refroidissement.", m["cpu_c"])
    if m.get("gpu_c") is not None:
        condition("gpu_chaud", m["gpu_c"] >= s["gpu_c"], "grave", "Carte graphique trop chaude", f"{m['gpu_c']:.0f} °C (seuil {s['gpu_c']} °C) : vérifie la ventilation.", m["gpu_c"])
    if lhm and lhm.get("carte_mere_c") is not None:
        condition("carte_mere_chaude", lhm["carte_mere_c"] >= s["carte_mere_c"], "moyen", "Carte mère trop chaude", f"{lhm['carte_mere_c']:.0f} °C (seuil {s['carte_mere_c']} °C).", lhm["carte_mere_c"])
    for dq in (lhm or {}).get("disques") or []:
        if dq.get("temp_c") is not None:
            condition("disque_chaud:" + dq["nom"], dq["temp_c"] >= s["disque_c"], "moyen", "Disque trop chaud", f"{dq['nom']} à {dq['temp_c']:.0f} °C (seuil {s['disque_c']} °C).", dq["temp_c"])
        if dq.get("vie_pct") is not None:
            condition("ssd_use:" + dq["nom"], dq["vie_pct"] < s["ssd_vie_pct"], "grave", "SSD usé", f"{dq['nom']} : {dq['vie_pct']:.0f} % de vie restante : prévois son remplacement.", suite=1)
    condition("ram_pleine", (m.get("ram_pct") or 0) >= s["ram_pct"], "moyen", "Mémoire presque pleine", f"{m.get('ram_pct', 0):.0f} % utilisés (seuil {s['ram_pct']} %).", m.get("ram_pct"), suite=4)
    for v in lecteurs_:
        condition("plein:" + v["lecteur"], v["pct"] >= s["disque_plein_pct"], "moyen", f"Lecteur {v['lecteur']} presque plein",
                  f"{v['pct']} % utilisés, {v['libre_go']} Go libres (seuil {s['disque_plein_pct']} %).", v["pct"], suite=1)
    if internet.get("derniere"):
        condition("internet_coupe", internet["coupe"], "grave", "Internet coupé", "Aucune des 3 adresses de test ne répond (box, câble ou Wi-Fi).", suite=2)
        lat = internet["derniere"].get("latence_ms")
        condition("internet_lent", lat is not None and lat >= s["latence_ms"], "info", "Internet lent", f"{lat or 0:.0f} ms de latence (seuil {s['latence_ms']} ms).", lat, suite=4)


GRAVES_JOURNAL = ("ecran_bleu", "arret_brutal", "materiel", "disque")
VUS_JOURNAL: dict = {}


def verifier_journal(journal: dict | None) -> None:
    """Nouvel écran bleu, arrêt brutal, erreur matérielle ou disque depuis la dernière lecture : incident ponctuel (et notification)."""
    if not journal:
        return
    premier = not VUS_JOURNAL
    for g in journal.get("categories", []):
        if g["categorie"] not in GRAVES_JOURNAL:
            continue
        avant = VUS_JOURNAL.get(g["categorie"])
        VUS_JOURNAL[g["categorie"]] = g["dernier"]
        if not premier and g["dernier"] and g["dernier"] != avant:
            _ouvrir("journal:" + g["categorie"], "grave", g["libelle"], f"Le {g['dernier']}. {g['conseil']}", ponctuel=True)
    for c in GRAVES_JOURNAL:
        VUS_JOURNAL.setdefault(c, None)


# ------------------------------------------------------------------ application à part : en marche ?
def app_active() -> dict | None:
    info = _lire(FICHIER_APP, None)
    if not isinstance(info, dict) or not isinstance(info.get("pid"), int):
        return None
    try:
        p = psutil.Process(info["pid"])
        return info if "python" in p.name().lower() and p.pid != os.getpid() else None
    except psutil.Error:
        return None
