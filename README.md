# Monitoring PC

**Le tableau de bord de ton PC Windows** : sa santé, ses mises à jour et sa sécurité, avec une note sur 100 et des boutons pour corriger ce qui ne va pas.

### [⬇ Télécharger Monitoring PC](https://github.com/wane-zaza/monitoring-pc/archive/refs/heads/main.zip)

Gratuit, en français, pour Windows 10 et 11.

![Vue d'ensemble : la note du PC, les jauges et les points à corriger](captures/apercu.png)

*Les captures montrent un PC inventé.*

## Installer en 2 minutes

1. [Télécharge le zip](https://github.com/wane-zaza/monitoring-pc/archive/refs/heads/main.zip).
2. Clic droit dessus, **Extraire tout**.
3. Double-clique sur **Installer.cmd**.
4. Appuie sur **Entrée** pour le dossier habituel, ou tape **2** pour en choisir un autre.

L'application s'ouvre toute seule. Ensuite, utilise l'icône **Monitoring PC** du Bureau.

> Windows peut afficher « Windows a protégé votre ordinateur » parce que le fichier n'est pas signé. Clique sur **Informations complémentaires**, puis **Exécuter quand même**.

Il faut Windows en 64 bits et Internet, mais pas de droits administrateur. **PC du travail :** demande d'abord à ton service informatique.

## Ce que ça fait

| | Fonction |
|---|---|
| 🎯 | **Note sur 100** et la chose à faire en premier ; ce qui est urgent passe avant le confort |
| 📈 | **Évolution** de la note et bilan des 30 derniers jours |
| 🔄 | **Mises à jour** des logiciels, de Windows, de la carte graphique NVIDIA et de l'application elle-même |
| 🌡️ | **Températures** et historique sur 30 jours, avec alertes |
| 🌀 | **Ventilateurs** : standard, silencieux, turbo ou pleine vitesse |
| 🛡️ | **Sécurité** : réglages risqués, pare-feu, antivirus, failles exploitées par des pirates |
| 💾 | **Disques** : place libre, et alerte avant la panne (usure lue sur le disque, erreurs signalées par Windows) |
| 🖥️ | **Matériel** : tous les composants et l'âge des pilotes |
| 🌐 | **Réseau** : latence, coupures, programmes connectés |
| 📋 | **Plantages** : ce que Windows a enregistré, trié par cause |
| 🧹 | **Nettoyage** et programmes lancés au démarrage |

Les mesures s'adaptent au PC : fixe ou portable, carte NVIDIA, AMD ou Intel. Certaines, comme les ventilateurs, dépendent du matériel.

## En images

### Mises à jour
Tout en un clic, ou logiciel par logiciel. Tu peux aussi en ignorer.

![Onglet Mises à jour](captures/maj.png)

### Températures, historique et ventilateurs
![Onglet Capteurs](captures/capteurs.png)

### Disques
Windows dit souvent « tout va bien » jusqu'à la panne. Ici, l'usure est lue sur le disque lui-même.

![Onglet Disques](captures/disques.png)

### Sécurité
Chaque problème est expliqué, avec une case à cocher pour le corriger.

![Onglet Sécurité](captures/securite.png)

### Matériel
![Onglet Matériel](captures/materiel.png)

### Nettoyage et démarrage
![Onglet Nettoyage](captures/nettoyage.png)

### Journaux Windows
Les messages de Windows traduits en français simple, du plus grave au plus banal.

![Onglet Journal Windows](captures/journal.png)

### Six thèmes
Aurore, Matrix, Terminal, Cyberpunk, Red Team et Jour : bouton **Thème**, en haut.

![Thème Matrix](captures/theme-matrix.png)
![Thème Cyberpunk](captures/theme-cyberpunk.png)

## Ce que ça ne fait pas sans toi

- **Aucune mise à jour ni correction sans un clic.** Ce qui touche à Windows demande en plus ton accord dans la fenêtre habituelle.
- **Tes données restent sur ton PC.** La page n'est visible que de lui. Internet sert aux recherches de mises à jour et au test de connexion.
- **Le BIOS n'est jamais modifié** : l'application donne seulement le lien du fabricant.

## Activer les températures

Windows ne les donne pas seul. Dans **Capteurs**, clique sur **Activer les capteurs** : cela installe LibreHardwareMonitor, un logiciel libre.

## Mettre à jour ou désinstaller

- **Mettre à jour** : clique sur **Mettre à jour Monitoring PC**, en haut. L'application compare ta version avec celle d'ici, te montre ce qui change et te demande avant d'installer. Le dossier, tes réglages et ton historique sont gardés.
- **Désinstaller** : Paramètres de Windows, **Applications installées**, **Monitoring PC**.

## Un souci ?

- **« Un autre programme utilise déjà le port 8095 »** : ferme ce programme, puis relance Monitoring PC.
- **Le téléchargement échoue** : le réseau bloque peut-être GitHub ou PyPI. Essaie depuis une autre connexion.
- **Autre chose** : en bas de la page, clique sur **Signaler un problème**. Le rapport ne contient ni ton nom ni celui de ton PC, et c'est toi qui l'envoies.
- **L'application ne s'ouvre plus** : regarde `journaux\console_pc.log` dans le dossier d'installation (dossier habituel : `%LOCALAPPDATA%\Programs\ConsolePC`).

Polices : Archivo et Martian Mono, sous licence libre SIL Open Font License 1.1.
