# Console PC

Le tableau de bord de ton PC Windows : sa santé, ses mises à jour et sa sécurité, avec une note sur 100 et un bouton pour corriger chaque problème.

## Installer

1. Télécharge le projet : bouton vert **Code**, puis **Download ZIP**.
2. Clic droit sur le zip, **Extraire tout**.
3. Double-clique sur **Installer.cmd**. Compte 2 minutes.

La Console s'ouvre toute seule. Ensuite, utilise l'icône **Console PC** du Bureau.

> Windows peut afficher « Windows a protégé votre ordinateur » parce que le fichier n'est pas signé. Clique sur **Informations complémentaires**, puis **Exécuter quand même**.

Il faut Windows 10 ou 11 (64 bits) et Internet. Les droits administrateur ne sont pas nécessaires pour installer.

**PC du travail :** demande d'abord à ton service informatique.

## Ce qu'elle fait

| Onglet | Contenu |
|---|---|
| Aperçu | La note sur 100 et ce qui la fait baisser |
| Matériel | Composants, disques, batterie, pilotes |
| Capteurs | Températures, ventilateurs, historique sur 30 jours |
| Mises à jour | Logiciels, Windows, carte graphique, BIOS, failles connues |
| Sécurité | Pare-feu, antivirus, réglages risqués |
| Réseau, programmes, journal | Ce qui ralentit ou plante |
| Nettoyage | Place à récupérer, programmes au démarrage |

Elle fonctionne avec les cartes graphiques NVIDIA, AMD et Intel, sur PC fixe ou portable.

## Ce qu'elle ne fait pas sans toi

- **Rien n'est installé ni modifié sans un clic.** Ce qui touche à Windows demande en plus ton accord dans la fenêtre habituelle.
- **Tes données restent sur ton PC.** La page n'est visible que de lui. Internet sert aux recherches de mises à jour et au test de connexion.
- **Le BIOS n'est jamais modifié** : elle donne seulement le lien du fabricant.

## Températures

Windows ne les donne pas seul. Dans **Capteurs**, clique sur **Activer les capteurs** : la Console installe LibreHardwareMonitor, un logiciel libre.

## Mettre à jour

Télécharge le nouveau zip et relance **Installer.cmd**. Tes réglages et ton historique sont gardés.

## Désinstaller

Paramètres de Windows, **Applications installées**, **Console PC**, **Désinstaller**.

## Un souci ?

- **« Un autre programme utilise déjà le port 8095 »** : ferme ce programme, puis relance la Console.
- **Le téléchargement échoue** : le réseau bloque peut-être GitHub ou PyPI. Essaie depuis une autre connexion.
- **Autre chose** : regarde `%LOCALAPPDATA%\Programs\ConsolePC\journaux\console_pc.log`.

Polices : Archivo et Martian Mono, sous licence libre SIL Open Font License 1.1.
