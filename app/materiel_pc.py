"""Monitoring PC : ce qui change d'un PC à l'autre (marque de la carte graphique, du PC, présence de l'IA locale)."""
from __future__ import annotations

import re
from urllib.parse import quote

import config

IA_LOCALE = (config.RACINE / "config.yaml").is_file()           # Monitoring PC du projet IA locale, ou installée seule sur un autre PC
URL_CARTES_NVIDIA = "https://www.nvidia.com/Download/API/lookupValueSearch.aspx?TypeID=3"
URL_PILOTE_NVIDIA = ("https://gfwsl.geforce.com/services_toolkit/services/com/nvidia/services/AjaxDriverService.php?func=DriverManualLookup"
                     "&psid={psid}&pfid={pfid}&osID=57&languageCode=1033&isWHQL=1&dch=1&sort1=0&numberOfResults=1")


def reference_nvidia(xml: str, nom: str) -> dict | None:
    """Catalogue NVIDIA + nom de la carte -> {"psid", "pfid"} ; None si la carte n'y est pas, ou si le nom désigne plusieurs cartes (PC fixe et portable)."""
    net = lambda n: re.sub(r"^nvidia\s+", "", n.strip().lower())
    trouves = {(int(s), int(v)) for s, n, v in re.findall(r'<LookupValue ParentID="(\d+)"[^>]*>\s*<Name>([^<]*)</Name>\s*<Value>(\d+)', xml) if net(n) == net(nom)}
    if len(trouves) != 1:
        return None
    psid, pfid = trouves.pop()
    return {"psid": psid, "pfid": pfid}


def gpu_lhm(capteurs: list[dict]) -> dict | None:
    """Carte graphique AMD ou Intel d'après LibreHardwareMonitor, même forme que gpu_nvidia(). Plusieurs : celle qui a le plus de mémoire."""
    cartes: dict = {}
    for c in capteurs:
        if (m := re.match(r"/gpu-[^/]+/[^/]+", c.get("id") or "")) and c["valeur"] is not None:
            cartes.setdefault(m.group(0), []).append(c)

    def lire(l, type_, *noms):
        return next((c["valeur"] for n in noms for c in l if c["type"] == type_ and c["nom"].lower() == n), None)

    res = []
    for l in cartes.values():
        utilise, total = lire(l, "SmallData", "gpu memory used", "d3d dedicated memory used"), lire(l, "SmallData", "gpu memory total", "d3d dedicated memory total")
        charge, temp = lire(l, "Load", "gpu core", "d3d 3d"), lire(l, "Temperature", "gpu core", "gpu hot spot")
        if charge is None and temp is None:
            continue
        res.append({"nom": l[0]["materiel"], "charge_pct": charge, "temp_c": temp, "vram_go": round((utilise or 0) / 1024, 1), "vram_totale_go": round((total or 0) / 1024, 1),
                    "watts": lire(l, "Power", "gpu package", "gpu core", "gpu power"), "ventilo_pct": lire(l, "Control", "gpu fan"), "mhz": lire(l, "Clock", "gpu core"), "pilote": None})
    return max(res, key=lambda g: g["vram_totale_go"], default=None)


def est_processeur(c: dict) -> bool:
    """Capteur du processeur ? (l'identifiant d'abord : un SSD ou une puce graphique Intel n'est pas un processeur)"""
    if c.get("id"):
        return "cpu" in c["id"].split("/")[1] if c["id"].startswith("/") else False
    return bool(re.search(r"ryzen|intel|core i|cpu|processor", c["materiel"], re.I))


SITES = (("dell", "https://www.dell.com/support/home/fr-fr"), ("alienware", "https://www.dell.com/support/home/fr-fr"), ("hp", "https://support.hp.com/fr-fr/drivers"),
         ("hewlett", "https://support.hp.com/fr-fr/drivers"), ("lenovo", "https://pcsupport.lenovo.com/fr/fr"), ("acer", "https://www.acer.com/fr-fr/support"),
         ("micro-star", "https://www.msi.com/support/download"), ("msi", "https://www.msi.com/support/download"), ("gigabyte", "https://www.gigabyte.com/fr/Support"),
         ("asrock", "https://www.asrock.com/support/index.fr.asp"), ("microsoft", "https://support.microsoft.com/surface"), ("asus", "https://www.asus.com/fr/support/download-center/"))


def lien_bios(fabricant: str, modele: str, marque_pc: str = "", modele_pc: str = "") -> str:
    """Page d'assistance du fabricant (PC de marque d'abord, sinon carte mère) ; sinon une recherche web."""
    if "asus" in fabricant.lower() and modele.lower().startswith("rog strix"):
        return f"https://rog.asus.com/fr/motherboards/rog-strix/{re.sub(r'[^a-z0-9]+', '-', modele.lower()).strip('-')}-model/helpdesk_bios/"
    for texte in (marque_pc, fabricant):
        mots = re.findall(r"[a-z-]+", texte.lower())
        if site := next((url for cle, url in SITES if any(m.startswith(cle) for m in mots)), None):
            return site
    return "https://www.google.com/search?q=" + quote(f"{marque_pc or fabricant} {modele_pc or modele} BIOS")
