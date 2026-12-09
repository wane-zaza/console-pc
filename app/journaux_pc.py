"""Monitoring PC : lecture de TOUS les journaux Windows, expliqués en français simple.

- `lister()` : les journaux qui contiennent quelque chose, avec un nom compréhensible.
- `lire()` : leurs événements, regroupés (« 4 833 fois le même » = une ligne), chacun avec un titre, une explication et un verdict :
  agir (à traiter), surveiller, rien (sans gravité, fréquent sous Windows), inconnu (message de Windows nettoyé, faute d'explication connue)."""
from __future__ import annotations

import asyncio
import json
import re
import time
from collections import Counter

TOUS = "*"
NOMS = {"System": "Windows (système)", "Application": "Programmes", "Security": "Sécurité (connexions)", "Setup": "Installation de Windows", "HardwareEvents": "Matériel",
        "Windows PowerShell": "PowerShell (ancien)"}
NOMS_MODULES = {"Windows Defender": "Antivirus Defender", "WindowsUpdateClient": "Windows Update", "TaskScheduler": "Tâches planifiées", "Bits-Client": "Téléchargements en arrière-plan",
                "Store": "Microsoft Store", "PowerShell": "PowerShell", "WMI-Activity": "Requêtes système (WMI)", "NetworkProfile": "Réseaux utilisés", "NCSI": "Accès à Internet",
                "WLAN-AutoConfig": "Wi-Fi", "Dhcp-Client": "Adresse réseau (DHCP)", "DNS-Client": "Noms de sites (DNS)", "Kernel-PnP": "Périphériques branchés", "Ntfs": "Fichiers et disques",
                "CodeIntegrity": "Pilotes et programmes bloqués", "PrintService": "Imprimante", "Diagnostics-Performance": "Lenteurs au démarrage", "Kernel-WHEA": "Erreurs matérielles",
                "Audio": "Son", "Hyper-V-VmSwitch": "Réseau virtuel (Docker, WSL)", "RemoteDesktopServices-RdpCoreTS": "Bureau à distance", "TerminalServices-RDPClient": "Bureau à distance (sortant)",
                "TerminalServices-LocalSessionManager": "Ouvertures de session", "Winlogon": "Ouverture de session", "User Profile Service": "Profil utilisateur", "AppLocker": "Programmes bloqués (AppLocker)",
                "GroupPolicy": "Stratégies d'entreprise", "Windows Firewall With Advanced Security": "Pare-feu", "StorageManagement": "Gestion des disques", "Storage-ClassPnP": "Disques (détail)",
                "AppXDeploymentServer": "Installation des applications du Store", "AppReadiness": "Préparation des applications", "Partition": "Partitions", "Crypto-DPAPI": "Mots de passe protégés",
                "WebAuthN": "Clés de connexion (Windows Hello)", "HelloForBusiness": "Windows Hello", "Shell-Core": "Bureau Windows", "Kernel-Power": "Alimentation", "BitLocker": "Chiffrement BitLocker",
                "VolumeSnapshot-Driver": "Points de restauration", "DeviceSetupManager": "Installation des périphériques", "MemoryDiagnostics-Results": "Test de la mémoire", "Wcmsvc": "Choix de la connexion"}

# (source, numéros ou None = tous, verdict, titre, explication). Première règle qui correspond.
REGLES = [(re.compile(s, re.I), set(i) if i else None, v, t, e) for s, i, v, t, e in [
    # --- disques
    (r"^disk$", [52], "agir", "Un disque annonce sa panne", "Le disque a lui-même prévenu Windows qu'il va lâcher. Copie tes fichiers maintenant, puis remplace-le."),
    (r"DiskDiagnostic", [1], "agir", "Windows a détecté un disque défaillant", "Les compteurs internes du disque (S.M.A.R.T.) sont mauvais. Copie tes fichiers maintenant, puis remplace-le."),
    (r"^disk$", [7], "agir", "Zone abîmée sur un disque", "Le disque n'arrive plus à lire une partie de sa surface. Sauvegarde son contenu : cela s'aggrave avec le temps."),
    (r"^disk$", [51, 153], "surveiller", "Disque lent à répondre", "Une lecture ou une écriture a dû être refaite. Isolé, c'est sans gravité ; répété, vérifie le câble puis le disque."),
    (r"^disk$", [11, 15, 154], "agir", "Erreur de disque", "Le disque ou son câble a refusé une opération. Sauvegarde, puis vérifie le branchement."),
    (r"^(Microsoft-Windows-)?Ntfs$", [55, 98, 137, 140], "agir", "Fichiers abîmés sur un lecteur", "Le classement des fichiers d'un lecteur est endommagé. Onglet Journal, « Analyser et réparer » ; si le disque a aussi des erreurs, sauvegarde d'abord."),
    (r"storahci|stornvme|iaStor", [129], "surveiller", "Un disque ne répondait plus, Windows l'a relancé", "Souvent un câble mal branché, l'économie d'énergie, ou un disque fatigué."),
    (r"^(Microsoft-Windows-)?Ntfs$", [148], "surveiller", "Lecture ratée sur un disque", "Le disque n'a pas su relire un fichier. Regarde l'onglet Disques : c'est souvent le signe d'un disque fatigué."),
    (r"StorDiag", None, "surveiller", "Lecture ratée sur un disque", "Une lecture n'a pas abouti. Regarde l'onglet Disques : c'est souvent le signe d'un disque fatigué."),
    (r"Storage-ClassPnP", None, "rien", "Détail technique d'un disque", "Trace interne de Windows. Les vraies erreurs de disque apparaissent dans « Windows (système) »."),
    (r"^volsnap$|^VSS$", None, "rien", "Point de restauration non créé", "Windows ou un programme n'a pas pu créer une copie de secours instantanée. Gênant seulement si tu utilises les points de restauration."),
    # --- plantages et arrêts
    (r"SystemErrorReporting|BugCheck", None, "agir", "Écran bleu", "Windows a planté. Regarde ce que tu faisais, mets à jour les pilotes, surveille les températures."),
    (r"Kernel-Power", [41], "surveiller", "PC coupé brutalement", "Arrêt sans passer par Windows : coupure de courant, bouton maintenu, plantage ou alimentation trop faible."),
    (r"^EventLog$", [6008], "surveiller", "Arrêt inattendu", "La fois précédente, le PC ne s'est pas arrêté normalement."),
    (r"^EventLog$", [6005, 6006, 6009, 6013], "rien", "Démarrage ou arrêt du PC", "Trace normale d'un démarrage ou d'un arrêt."),
    (r"WHEA", None, "agir", "Erreur du processeur, de la mémoire ou d'une carte", "Le matériel a signalé une erreur. Retire tout overclocking et surveille les températures."),
    (r"^Display$|nvlddmkm|amdkmdag", None, "surveiller", "Pilote de la carte graphique planté", "L'écran a pu se figer un instant. Mets à jour le pilote ; si cela revient en jeu, surveille la température."),
    (r"Application Error", None, "surveiller", "Un programme a planté", "Il s'est fermé sur une erreur. Isolé : rien à faire. Répété : mets-le à jour ou réinstalle-le."),
    (r"Application Hang", None, "surveiller", "Un programme ne répondait plus", "Il s'est bloqué et Windows l'a fermé. Répété : mets-le à jour."),
    (r"Windows Error Reporting", None, "rien", "Rapport de plantage", "Windows a noté le plantage d'un programme. Le plantage lui-même est listé à part."),
    (r"\.NET Runtime", [1026], "surveiller", "Un programme a planté", "Programme écrit en .NET fermé sur une erreur. Mets-le à jour s'il recommence."),
    (r"\.NET Runtime", None, "rien", "Message d'un programme .NET", "Détail technique d'un programme. Sans effet pour toi."),
    # --- services
    (r"Service Control Manager", [7031, 7034, 7023, 7024], "surveiller", "Un service Windows s'est arrêté tout seul", "Un programme d'arrière-plan s'est arrêté. Windows le relance en général seul ; répété, réinstalle le logiciel concerné."),
    (r"Service Control Manager", [7000, 7009, 7011, 7022], "surveiller", "Un service n'a pas démarré à temps", "Souvent au démarrage, quand le PC est chargé. Sans conséquence si le logiciel marche ensuite."),
    (r"Service Control Manager", [7045], "surveiller", "Nouveau service installé", "Un programme a ajouté un service Windows. Normal après une installation ; méfie-toi si tu n'as rien installé."),
    (r"Service Control Manager", None, "rien", "Changement d'état d'un service", "Un service Windows a démarré, s'est arrêté ou a changé de réglage."),
    (r"DistributedCOM|^DCOM$", None, "rien", "Message interne de Windows (DCOM)", "Très fréquent et connu de Microsoft : à ignorer, rien n'est cassé."),
    (r"RestartManager", None, "rien", "Programme non relancé après une mise à jour", "Un installateur n'a pas su redémarrer un programme ouvert. Relance-le toi-même s'il le faut."),
    (r"Perflib|LoadPerf", None, "rien", "Compteur de performances illisible", "Un compteur de mesure de Windows est mal installé. Aucun effet sur le PC."),
    (r"Microsoft-Windows-Search|Windows Search", None, "rien", "La recherche Windows a relancé un morceau bloqué", "L'indexation des fichiers s'est relancée seule."),
    (r"ESENT", None, "rien", "Base de données interne de Windows", "Entretien ou petit incident d'une base interne, corrigé tout seul."),
    (r"SideBySide", None, "rien", "Composant manquant pour un programme", "Un programme cherche une bibliothèque absente. À réinstaller seulement s'il ne se lance pas."),
    # --- installations, mises à jour
    (r"WindowsUpdateClient", [20], "surveiller", "Une mise à jour Windows a échoué", "Relance-la depuis l'onglet Mises à jour. Si elle échoue encore, « Réparer Windows » aide souvent."),
    (r"WindowsUpdateClient", None, "rien", "Mise à jour Windows", "Recherche, téléchargement ou installation d'une mise à jour."),
    (r"MsiInstaller", [1033, 1034, 1035, 1040, 1042, 11707, 11724, 11728], "rien", "Logiciel installé, modifié ou retiré", "Trace normale d'une installation."),
    (r"MsiInstaller", None, "surveiller", "Une installation s'est mal passée", "Un logiciel n'a pas pu s'installer ou se retirer correctement. Relance son installation s'il te manque."),
    (r"AppXDeployment|AppxPackaging|AppReadiness|StateRepository|Windows-Store|Install-Agent|ApplicationModel|CloudRestore|LessPrivilegedAppContainer", None, "rien", "Application du Store", "Installation ou mise à jour d'une application du Microsoft Store. Les avertissements y sont courants."),
    (r"UserPnp|DeviceSetupManager|Kernel-PnP|DriverFrameworks", None, "rien", "Périphérique branché ou reconnu", "Un appareil a été branché, retiré ou configuré."),
    # --- réseau
    (r"Tcpip", [4231, 4266], "surveiller", "Trop de connexions réseau à la fois", "Le PC a manqué de « portes » pour de nouvelles connexions. Cherche un programme qui en ouvre beaucoup (onglet Réseau)."),
    (r"Tcpip", [4199], "surveiller", "Conflit d'adresse réseau", "Un autre appareil utilise la même adresse. Redémarre ta box."),
    (r"e2f|e1|rt640|RTL|Netwtw|Intel.*Ethernet", [27, 32, 10400], "surveiller", "Câble réseau débranché ou coupure", "La liaison réseau est tombée un instant. Répété : change le câble ou vérifie la box."),
    (r"DNS Client|DNS-Client", None, "rien", "Un site n'a pas répondu à temps", "Un nom de site n'a pas pu être trouvé. Courant ; vérifie ta box si Internet coupe."),
    (r"Dhcp", None, "rien", "Adresse réseau", "Le PC a demandé ou renouvelé son adresse à la box."),
    (r"NetworkProfile|NCSI|Wcmsvc|WLAN-AutoConfig", None, "rien", "Connexion au réseau", "Connexion, déconnexion ou changement de réseau."),
    (r"VmSwitch|Hyper-V|^WSL$|Hyper-V-Compute", None, "rien", "Machine virtuelle (Docker, WSL)", "Activité du réseau virtuel de Docker ou de WSL."),
    (r"Windows Firewall", None, "rien", "Pare-feu", "Changement ou lecture des règles du pare-feu. L'onglet Sécurité dit s'il est bien actif."),
    # --- sécurité
    (r"Windows Defender", [1006, 1015, 1116, 1117], "agir", "L'antivirus a trouvé une menace", "Ouvre « Sécurité Windows » pour voir ce qu'il a bloqué, puis lance une analyse complète."),
    (r"Windows Defender", [1008, 1119, 2001, 2003, 5001, 5008, 5010, 5012], "agir", "L'antivirus a un problème", "Une protection est coupée ou une mise à jour a échoué. Vérifie l'onglet Sécurité."),
    (r"Windows Defender", [1121, 1122, 5007, 1123, 1124], "surveiller", "Réglage ou blocage de l'antivirus", "Defender a bloqué une action ou vu l'un de ses réglages changer. Normal si tu viens d'installer quelque chose."),
    (r"Windows Defender", None, "rien", "Activité de l'antivirus", "Analyse ou mise à jour de Defender."),
    (r"Security-Auditing", [4625], "surveiller", "Connexion refusée (mauvais mot de passe)", "Quelques-unes : faute de frappe. Beaucoup : quelqu'un essaie peut-être d'entrer, coupe le Bureau à distance."),
    (r"Security-Auditing", [4720, 4732, 4728], "surveiller", "Compte Windows créé ou droits ajoutés", "Normal si c'est toi ou une installation. Sinon, vérifie les comptes du PC."),
    (r"Security-Auditing|^Eventlog$", [1102], "agir", "Le journal de sécurité a été effacé", "Quelqu'un ou un logiciel de nettoyage l'a vidé. Suspect si ce n'est pas toi."),
    (r"Security-Auditing", None, "rien", "Contrôle de sécurité", "Connexion, droit utilisé ou vérification : trace normale."),
    (r"CodeIntegrity", None, "rien", "Fichier non signé vérifié", "Windows a refusé ou contrôlé un fichier sans signature. Souvent un jeu, un anti-triche ou un antivirus."),
    (r"Security-Mitigations", None, "rien", "Protection de Windows appliquée", "Windows a appliqué une protection à un programme."),
    (r"DPAPI|WebAuthN|HelloForBusiness|AAD$|User Device Registration|CertificateServicesClient", None, "rien", "Connexion et mots de passe Windows", "Tentative liée à Windows Hello ou à un compte professionnel. Sans effet si tu arrives à te connecter."),
    # --- divers
    (r"PowerShell", None, "rien", "Commande PowerShell exécutée", "Windows garde la trace des scripts, y compris ceux de Monitoring PC."),
    (r"WMI-Activity|^Microsoft-Windows-WMI$", None, "rien", "Requête système refusée ou mal écrite", "Un programme a demandé une information à Windows sans l'obtenir. Sans effet."),
    (r"TaskScheduler", None, "rien", "Tâche planifiée", "Une tâche automatique s'est lancée, terminée ou a échoué."),
    (r"Diagnostics-Performance", None, "surveiller", "Démarrage ou arrêt lent", "Windows a mesuré une lenteur. Regarde les programmes lancés au démarrage."),
    (r"Time-Service|W32Time", None, "rien", "Mise à l'heure", "Le PC vérifie l'heure sur Internet."),
    (r"Kernel-Processor-Power", None, "rien", "Vitesse du processeur limitée", "Économie d'énergie normale. Si le PC rame branché au secteur, regarde les températures."),
    (r"Kernel-Boot|Kernel-General|Kernel-Power|Power-Troubleshooter", None, "rien", "Démarrage, veille ou réveil", "Trace normale de l'alimentation du PC."),
    (r"Bits-Client", None, "rien", "Téléchargement en arrière-plan", "Windows ou un logiciel a téléchargé, ou n'a pas pu télécharger, un fichier."),
    (r"GroupPolicy", None, "rien", "Réglages d'entreprise", "Application des réglages imposés par un service informatique."),
    (r"VSTO|Office", None, "rien", "Message d'Office", "Un complément d'Office a signalé quelque chose."),
    (r"TerminalServices|RemoteDesktop", None, "rien", "Session Windows ou Bureau à distance", "Ouverture ou fermeture de session."),
    (r"WinRM", None, "rien", "Administration à distance", "Un programme a essayé de piloter Windows à distance sans y arriver. Normal sur un PC personnel."),
    (r"WFP|BFE", None, "rien", "Filtrage réseau", "Le filtre réseau de Windows a été lent un instant. Sans effet si Internet marche."),
    (r"Diagnosis|CoworkVMService", None, "rien", "Entretien ou service d'un logiciel", "Windows ou un logiciel a noté un détail de fonctionnement."),
    (r"CloudStore|Known ?Folders|Kernel-EventTracing|SettingsBackup|Shell-Core|StorageManagement|UserSettings", None, "rien", "Message interne de Windows", "Entretien de Windows, sans effet pour toi."),
]]
CODES = {"0x80070005": "accès refusé", "0x80070002": "fichier introuvable", "0x80070003": "dossier introuvable", "0x80070020": "fichier déjà utilisé", "0x800705b4": "délai dépassé",
         "0x80070422": "service désactivé", "0x80073d02": "application ouverte", "0x80240017": "mise à jour non applicable", "0x80004005": "erreur non précisée", "0x80040154": "composant non installé",
         "0xc0000005": "accès mémoire interdit", "0xc0000409": "plantage de sécurité", "0xe0434352": "erreur .NET", "0x80072ee7": "site introuvable", "0x80072ee2": "délai réseau dépassé"}
ORDRE = ("agir", "surveiller", "inconnu", "rien")


def nom_journal(nom: str) -> str:
    if nom in NOMS:
        return NOMS[nom]
    module = re.sub(r"^Microsoft-(Windows-)?|[-/](Operational|Admin|Diagnostic|Debug|Analytic)$|/.*$", "", nom)
    return NOMS_MODULES.get(module) or re.sub(r"(?<=[a-z])(?=[A-Z])", " ", module.replace("-", " "))


def nettoyer(message: str) -> str:
    """Message de Windows -> une ou deux phrases lisibles."""
    m = re.sub(r"\s+", " ", message or "").strip()
    m = re.sub(r"\{?\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b\}?", "(identifiant)", m, flags=re.I)
    m = re.sub(r"\bS-1-\d+(?:-\d+)+\b", "un compte", m)
    m = re.sub(r"\\Device\\Harddisk(\d+)\\DR\d+", r"disque n°\1", m)
    m = re.sub(r"\\Device\\HarddiskVolume\d+", "un lecteur", m)
    m = re.sub(r"\b0x[0-9a-f]{8}\b", lambda x: CODES.get(x[0].lower(), x[0]), m, flags=re.I)
    phrases = re.split(r"(?<=[.!?])\s+(?=[A-ZÉÈÀÇ«])", m)
    court = " ".join(phrases[:2])
    return court if len(court) <= 260 else court[:257].rsplit(" ", 1)[0] + "…"


def expliquer(source: str, identifiant: int, niveau: int, message: str) -> dict:
    for motif, ids, verdict, titre, explication in REGLES:
        if (ids is None or identifiant in ids) and motif.search(source):
            return {"verdict": verdict if niveau in (1, 2, 3) or verdict == "rien" or ids else "rien", "titre": titre, "explication": explication, "connu": True}
    grave = niveau in (1, 2, 3)
    return {"verdict": "inconnu" if grave else "rien", "titre": nettoyer(message) or f"Événement n° {identifiant}", "connu": False,
            "explication": "Message de Windows sans explication connue. " + ("Un seul : à ignorer. S'il se répète et que quelque chose marche mal, cherche son numéro." if grave else "Simple information.")}


def presenter(groupes: list[dict]) -> list[dict]:
    res = []
    for g in groupes:
        x = expliquer(str(g["source"]), int(g["id"]), int(g["niveau"] or 4), str(g.get("message") or ""))
        res.append({**x, "source": g["source"], "id": g["id"], "niveau": g["niveau"], "fois": g["fois"], "dernier": g["dernier"], "premier": g["premier"], "journal": nom_journal(str(g["journal"])),
                    "detail": nettoyer(str(g.get("message") or "")), "brut": str(g.get("message") or "")[:1500]})
    # Plusieurs numéros, même explication, même journal : une seule ligne
    fusion: dict = {}
    for r in res:
        cle = (r["titre"], r["journal"], r["verdict"]) if r["connu"] else (r["source"], r["id"], r["journal"])
        if cle in fusion:
            f = fusion[cle]
            f["fois"] += r["fois"]
            if r["dernier"] > f["dernier"]:
                f.update(dernier=r["dernier"], detail=r["detail"], brut=r["brut"], id=r["id"], source=r["source"])
            f["premier"] = min(f["premier"], r["premier"])
        else:
            fusion[cle] = dict(r)
    return sorted(sorted(fusion.values(), key=lambda r: r["dernier"], reverse=True), key=lambda r: ORDRE.index(r["verdict"]))


# ------------------------------------------------------------------ lecture (PowerShell)
SCRIPT_LISTE = r"""
$l = @(Get-WinEvent -ListLog * | Where-Object { $_.RecordCount -gt 0 -and $_.LogType -in 'Administrative','Operational' } | ForEach-Object { @{ nom = $_.LogName; nombre = [long]$_.RecordCount } })
$refus = $false; try { $null = Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop } catch { $refus = $true }
@{ journaux = $l; refus = $refus } | ConvertTo-Json -Depth 3 -Compress
"""
SCRIPT_LIRE = r"""
$noms = @(%NOMS%)
# Journal par journal, et les erreurs de disque à part : un bavard (des milliers de lignes) ne cache pas les autres
$e = foreach ($n in $noms) {
  $x = "%NIVEAU%TimeCreated[timediff(@SystemTime) <= " + (%JOURS% * 86400000) + "]"
  if ($n -eq 'System') {
    Get-WinEvent -LogName $n -FilterXPath "*[System[Provider[@Name='disk'] and $x]]" -MaxEvents 12000
    $x = "Provider[@Name!='disk'] and $x"
  }
  Get-WinEvent -LogName $n -FilterXPath "*[System[$x]]" -MaxEvents %MAXI%
}
@($e | Where-Object { $_ } | Group-Object { "$($_.LogName)|$($_.ProviderName)|$($_.Id)" } | ForEach-Object {
  $g = $_.Group; $p = $g[0]
  @{ journal = $p.LogName; source = $p.ProviderName; id = $p.Id; niveau = [int]$p.Level; fois = $_.Count; message = "$($p.Message)";
     dernier = $p.TimeCreated.ToString('yyyy-MM-dd HH:mm'); premier = $g[-1].TimeCreated.ToString('yyyy-MM-dd HH:mm') } }) | ConvertTo-Json -Depth 3 -Compress
"""
CACHE: dict = {"liste": None, "t": 0.0}
VERROU = asyncio.Lock()


async def lister(ps) -> dict:
    if CACHE["liste"] and time.time() - CACHE["t"] < 600:
        return CACHE["liste"]
    d = json.loads((await ps(SCRIPT_LISTE, 60)).strip() or "{}")
    l = d.get("journaux") or []
    l = [l] if isinstance(l, dict) else l
    principaux = ["System", "Application", "Security", "Setup"]
    rang = lambda j: (principaux.index(j["nom"]) if j["nom"] in principaux else 9, j["titre"].lower())
    l = [{**j, "titre": nom_journal(j["nom"])} for j in l]
    fois = Counter(j["titre"] for j in l)
    for j in l:
        if fois[j["titre"]] > 1:                                  # deux journaux, même nom : on ajoute ce qui les distingue
            j["titre"] += f" ({re.split('[/-]', j['nom'])[-1]})"
    CACHE.update(t=time.time(), liste={"refus": bool(d.get("refus")), "journaux": sorted(l, key=rang)})
    return CACHE["liste"]


async def lire(ps, nom: str, jours: int, tout: bool) -> dict:
    """`nom` : un journal de la liste, ou « * » pour tous. ValueError si le nom n'est pas dans la liste (rien de la page n'arrive dans la commande sans ce contrôle)."""
    noms = [j["nom"] for j in (await lister(ps))["journaux"]]
    if nom != TOUS:
        if nom not in noms:
            raise ValueError("Journal inconnu.")
        noms = [nom]
    if not isinstance(jours, int) or not 1 <= jours <= 90:
        raise ValueError("Période invalide.")
    citer = lambda n: "'" + re.sub("(['‘’‚‛])", r"\1\1", n) + "'"
    script = (SCRIPT_LIRE.replace("%NOMS%", ",".join(map(citer, noms))).replace("%JOURS%", str(jours)).replace("%MAXI%", "500" if nom == TOUS and not tout else "150" if nom == TOUS else "3000")
              .replace("%NIVEAU%", "" if tout else "(Level=1 or Level=2 or Level=3) and "))
    async with VERROU:
        brut = (await ps(script, 120)).strip()
    try:
        g = json.loads(brut) if brut else []
    except ValueError:
        raise ValueError("Windows n'a pas rendu ce journal lisible.")
    return {"evenements": presenter([g] if isinstance(g, dict) else g)}
