"""Une solution pour chaque point perdu de Monitoring PC : des boutons (action directe) et/ou une mini-procédure (étapes).

`ajouter(pertes, journal, constats)` complète chaque perte (clé `cle`) avec {"etapes": [...], "boutons": [...]}.
Boutons, exécutés par la page :
  aller (onglet) · installer (corps de /api/pc/installer) · rechercher · traiter (catégorie du journal) · corriger (identifiants de correction,
  fenêtre UAC) · vider_temp · ventilation (mode)."""
from __future__ import annotations

import re


def _b(libelle: str, type_: str, **kw) -> dict:
    return {"libelle": libelle, "type": type_, **kw}


def _corrections(constats: list | None, prefixe: str) -> list[str]:
    return [k["id"] for c in constats or [] if c["id"] == prefixe or c["id"].startswith(prefixe + ":") for k in c["corrections"]]


def _lettres_journal(journal: dict | None) -> list[str]:
    g = next((x for x in (journal or {}).get("categories", []) if x["categorie"] == "disque"), None)
    return sorted({o["nom"] for o in (g or {}).get("objets", []) if re.fullmatch(r"[A-Z]:", o["nom"])})


def sans_traiter(s: dict | None) -> dict | None:
    """Solution d'un problème déjà marqué comme traité : on ne repropose pas de le marquer."""
    return s and {**s, "boutons": [b for b in s.get("boutons") or [] if b.get("type") != "traiter"]}


def pour(cle: str, journal: dict | None, constats: list | None) -> dict:
    traiter = lambda cat: _b("Marquer comme traité", "traiter", cle=cat, detail="Les événements déjà vus ne comptent plus ; les nouveaux, si.")
    if cle.startswith("secu:"):
        c = next((x for x in constats or [] if x["id"] == cle[5:]), None)
        if not c:
            return {"etapes": [], "boutons": [_b("Voir l'onglet Sécurité", "aller", onglet="securite")]}
        return {"etapes": c["etapes"], "boutons": [_b(k["libelle"], "corriger", ids=[k["id"]], uac=True) for k in c["corrections"]]}
    if cle.startswith("journal:"):
        cat = cle[8:]
        if cat == "arret_brutal":
            return {"etapes": ["Si c'était une coupure de courant ou si tu as maintenu le bouton d'alimentation : rien à faire, marque-le comme traité.",
                               "Sinon, regarde la date : le PC était-il en jeu, en veille, en mise à jour ?",
                               "Plusieurs arrêts en jeu : regarde les températures (onglet Capteurs) et passe en mode ventilateur Turbo pour tester ; une alimentation fatiguée donne aussi ces symptômes.",
                               "Pendant les orages, une multiprise parafoudre ou un onduleur évite ces arrêts."],
                    "boutons": [traiter(cat), _b("Voir les températures", "aller", onglet="capteurs"), _b("Mode ventilateur Turbo", "ventilation", mode="turbo")]}
        if cat == "disque":
            lettres = _lettres_journal(journal)
            return {"etapes": ["1. Copie tout de suite ce qui compte sur ce disque vers un autre disque ou le cloud : un disque qui signale des blocs défectueux peut lâcher sans prévenir.",
                               "2. Seulement APRÈS cette copie, lance l'analyse et la réparation (bouton) : elle fait beaucoup travailler le disque et peut durer des heures s'il est très abîmé. Elle tourne à part, avec un bouton Arrêter.",
                               "3. Regarde l'onglet Disques : si Windows le dit « Warning » ou « Unhealthy », ou si les erreurs reviennent après réparation, remplace le disque.",
                               "4. Marque comme traité après la réparation : seules les NOUVELLES erreurs compteront, tu sauras si ça continue."],
                    "boutons": [_b(f"Analyser et réparer {l}", "corriger", ids=[f"disque_analyser:{l}"], uac=True) for l in lettres]
                               + [_b("Voir les disques", "aller", onglet="disques"), traiter(cat)]}
        if cat == "ecran_bleu":
            return {"etapes": ["Mets à jour Windows (bouton) et le pilote de la carte graphique : c'est la cause n°1.", "Teste la mémoire (bouton) : Windows la vérifie au prochain redémarrage (~15 min).",
                               "Répare les fichiers de Windows (bouton, 10 à 20 min).", "Si ça continue, note ce que tu faisais et regarde les températures."],
                    "boutons": [_b("Installer les mises à jour Windows", "installer", corps={"type": "windows_update"}, uac=True), _b("Tester la mémoire", "corriger", ids=["memoire_tester"], uac=True),
                                _b("Réparer Windows", "corriger", ids=["systeme_reparer"], uac=True), traiter(cat)]}
        if cat == "materiel":
            return {"etapes": ["Erreur signalée par le processeur, la mémoire ou une carte : souvent une surchauffe ou un réglage d'overclocking (XMP/EXPO, PBO) trop agressif.",
                               "Regarde les températures ; si tu as activé un overclocking dans le BIOS, remets-le par défaut pour tester.", "Teste la mémoire (bouton)."],
                    "boutons": [_b("Tester la mémoire", "corriger", ids=["memoire_tester"], uac=True), _b("Voir les températures", "aller", onglet="capteurs"), traiter(cat)]}
        if cat == "pilote_graphique":
            return {"etapes": ["Le pilote de la carte graphique a redémarré (écran noir quelques secondes).", "Installe le dernier pilote (bouton si ta carte est une NVIDIA, sinon site d'AMD ou d'Intel).",
                               "Si ça arrive en jeu, regarde la température du GPU et passe en mode ventilateur Turbo."],
                    "boutons": [_b("Installer le pilote NVIDIA", "installer", corps={"type": "nvidia"}, uac=True), _b("Mode ventilateur Turbo", "ventilation", mode="turbo"), traiter(cat)]}
        if cat == "service":
            return {"etapes": ["Regarde dans l'onglet Journal Windows quels services plantent.", "Un service d'un logiciel (mise à jour Google, pilote…) : mets ce logiciel à jour ou désinstalle-le.",
                               "Un service de Windows : répare les fichiers de Windows (bouton)."],
                    "boutons": [_b("Voir les services", "aller", onglet="journal"), _b("Réparer Windows", "corriger", ids=["systeme_reparer"], uac=True), traiter(cat)]}
        if cat == "application":
            return {"etapes": ["Une application qui plante souvent : mets-la à jour (onglet Mises à jour) ou réinstalle-la.", "Un plantage isolé n'est pas grave : marque-le comme traité."],
                    "boutons": [_b("Voir les mises à jour", "aller", onglet="maj"), traiter(cat)]}
    simple = {
        "antivirus_off": (["Un autre antivirus est peut-être installé (il remplace Defender) : c'est normal dans ce cas.",
                           "Sinon : Sécurité Windows → Protection contre les virus et menaces → active la protection."], []),
        "temps_reel_off": (["Le bouton la réactive."], [("Réactiver", "defender_temps_reel")]),
        "pare_feu_off": (["Le bouton réactive le pare-feu sur les profils coupés."], [("Réactiver le pare-feu", "pare_feu")]),
        "uac_off": (["Le bouton rétablit le contrôle de compte (redémarrage nécessaire)."], [("Rétablir l'UAC", "uac")]),
        "signatures": (["Windows Update met aussi à jour l'antivirus."], [("Installer les mises à jour Windows", None)]),
    }
    if cle in simple:
        etapes, boutons = simple[cle]
        res = []
        for libelle, prefixe in boutons:
            ids = _corrections(constats, prefixe) if prefixe else []
            if ids:
                res.append(_b(libelle, "corriger", ids=ids, uac=True))
            elif prefixe is None:
                res.append(_b(libelle, "installer", corps={"type": "windows_update"}, uac=True))
        return {"etapes": etapes, "boutons": res}
    if cle == "logiciels":
        return {"etapes": ["Le bouton met à jour tous les logiciels suivis par winget, un par un (ferme-les avant)."], "boutons": [_b("Tout mettre à jour", "installer", corps={"type": "winget", "ids": "tout"})]}
    if cle == "windows_update":
        return {"etapes": ["Le bouton télécharge et installe les mises à jour (fenêtre UAC) ; redémarre quand tu veux ensuite."],
                "boutons": [_b("Installer les mises à jour Windows", "installer", corps={"type": "windows_update"}, uac=True)]}
    if cle == "failles":
        return {"etapes": ["Ces logiciels ont une faille utilisée en ce moment par des pirates : mets-les à jour en premier.", "Le détail par logiciel est dans l'onglet Mises à jour : tu peux aussi y acquitter une faille."],
                "boutons": [_b("Tout mettre à jour", "installer", corps={"type": "winget", "ids": "tout"}), _b("Voir le détail", "aller", onglet="maj")]}
    if cle == "nvidia":
        return {"etapes": ["Le bouton télécharge le pilote officiel (signature vérifiée) et l'installe ; l'écran clignote."],
                "boutons": [_b("Installer le pilote NVIDIA", "installer", corps={"type": "nvidia"}, uac=True)]}
    if cle == "bios":
        return {"etapes": ["Un BIOS ne se met jamais à jour depuis ici (une coupure pendant l'opération rend la carte mère inutilisable).",
                           "1. Télécharge le fichier sur le site du fabricant (lien dans l'onglet Mises à jour) et copie-le sur une clé USB en FAT32.",
                           "2. Redémarre, ouvre le BIOS (Suppr, F2 ou F10 selon la marque), lance son outil de mise à jour (EZ Flash, M-Flash, Q-Flash…) et choisis le fichier.", "3. Ne coupe surtout pas le courant ; tes réglages (XMP…) seront à refaire.",
                           "Pas urgent : si tout marche bien, tu peux ignorer."], "boutons": [_b("Voir le lien du fabricant", "aller", onglet="maj")]}
    if cle == "recherche":
        return {"etapes": ["La recherche prend 1 à 3 minutes, rien n'est installé sans toi."], "boutons": [_b("Rechercher maintenant", "rechercher")]}
    if cle == "pilotes_anciens":
        return {"etapes": ["Un vieux pilote n'est pas un problème s'il marche bien (beaucoup de périphériques n'ont plus de mise à jour).",
                           "Onglet Matériel : « Chercher des pilotes », puis « Mettre à jour » s'il y en a un, sinon « Acquitter »."],
                "boutons": [_b("Voir les pilotes", "aller", onglet="materiel")]}
    if cle.startswith("lecteur_plein:"):
        return {"etapes": ["Vide les fichiers temporaires (bouton).", "Regarde l'onglet Nettoyage : Téléchargements, corbeille, gros jeux que tu n'utilises plus.",
                           "Au-delà de 90 % un disque ralentit (surtout un SSD)."], "boutons": [_b("Vider les fichiers temporaires", "vider_temp"), _b("Voir le nettoyage", "aller", onglet="nettoyage")]}
    if cle in ("gpu_chaud", "cpu_chaud"):
        return {"etapes": ["Passe en mode ventilateur Turbo (bouton) et regarde si la température baisse.", "Vérifie la poussière (filtres, radiateurs) et que les ventilateurs tournent (onglet Capteurs).",
                           "Pâte thermique de plus de 4-5 ans : à refaire."], "boutons": [_b("Mode ventilateur Turbo", "ventilation", mode="turbo"), _b("Voir les capteurs", "aller", onglet="capteurs")]}
    if cle.startswith("disque_chaud:"):
        return {"etapes": ["Un disque au-dessus de 55-60 °C s'use plus vite : vérifie qu'il est dans le flux d'air (ventilateur avant).", "Le mode ventilateur Turbo aide."],
                "boutons": [_b("Mode ventilateur Turbo", "ventilation", mode="turbo")]}
    if cle.startswith(("disque_sante:", "ssd_use:", "disque_panne:")):
        return {"etapes": ["1. Sauvegarde son contenu dès maintenant.", "2. Prévois son remplacement : copie ensuite tout sur le nouveau disque (logiciel gratuit du fabricant, ex. Samsung Data Migration, Acronis pour WD/Crucial).",
                           "3. Garde l'ancien pour des données sans importance seulement.",
                           "Tu es déjà au courant ? Onglet Disques, « Acquitter » : il ne baissera plus la note tant qu'il ne s'abîme pas davantage."], "boutons": [_b("Voir les disques", "aller", onglet="disques")]}
    if cle.startswith("disque_use:"):
        return {"etapes": ["Il marche encore, mais garde une copie de ce qui compte dessus.", "Relis ses compteurs dans un mois : si les chiffres montent, remplace-le."],
                "boutons": [_b("Voir les disques", "aller", onglet="disques")]}
    if cle == "internet_instable":
        return {"etapes": ["Redémarre la box (débranche 30 s).", "En Wi-Fi : rapproche-toi ou passe en câble Ethernet pour les jeux.", "Si ça continue, regarde l'onglet Réseau aux heures où ça coupe et appelle ton opérateur."],
                "boutons": [_b("Voir le réseau", "aller", onglet="reseau")]}
    if cle == "internet_lent":
        return {"etapes": ["Regarde dans l'onglet Réseau quel programme utilise la connexion (mises à jour de jeux, OneDrive, Google Drive…).", "En Wi-Fi, le 5 GHz est plus rapide de près ; un câble reste le mieux pour jouer."],
                "boutons": [_b("Voir le réseau", "aller", onglet="reseau")]}
    if cle == "memoire_pleine":
        return {"etapes": ["Regarde les programmes les plus gourmands (onglet Programmes) et ferme ceux qui ne servent pas.", "Navigateur avec beaucoup d'onglets : c'est souvent lui.",
                           "Docker, s'il est installé, peut garder beaucoup de mémoire : redémarre-le."], "boutons": [_b("Voir les programmes", "aller", onglet="programmes")]}
    return {"etapes": [], "boutons": []}


def ajouter(pertes: list[dict], journal: dict | None, constats: list | None) -> list[dict]:
    for p in pertes:
        p["solution"] = pour(p.get("cle") or "", journal, constats)
    return pertes
