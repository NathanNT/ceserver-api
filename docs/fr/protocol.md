# Notes sur le protocole et limites

[English](../en/protocol.md)

Tiré des sources de `ceserver` : `cheat-engine/cheat-engine`, commit `ec45d5f47f92a239ba0bf51ec5d04a7509c3fd37` (19 avril 2025), dossier `Cheat Engine/ceserver`. Le dernier changement y date d'août 2023. Le serveur annonce la version 6 du protocole et `CHEATENGINE Network 2.3`.

## Format

Une requête est un octet de commande, puis une structure sans remplissage, en petit-boutiste. Les réponses n'ont ni en-tête ni numéro de requête : le client doit connaître leur longueur exacte, et un octet de trop ou de moins décale tout ce qui suit. Les structures sont dans [`structs.py`](../../ceserver_api/structs.py).

| Commande | Requête | Réponse |
| --- | --- | --- |
| `READPROCESSMEMORY` (9) | handle u32, adresse u64, taille u32, niveau u8 | niveau 0 : taille i32, données. Sinon : taille u32, taille compressée u32, flux zlib (présent même pour une taille de 0) |
| `VIRTUALQUERYEXFULL` (31) | handle i32, filtres u8 | nombre u32, puis base u64, taille u64, protection u32, type u32 |
| `VIRTUALQUERYEX` (8) | handle i32, adresse u64 | résultat u8, protection u32, type u32, base u64, taille u64 |
| `CREATETOOLHELP32SNAPSHOTEX` (35) | filtres u32, pid u32 | threads : nombre i32, identifiants i32. Modules : des entrées jusqu'à celle dont le résultat est 0. Processus : un handle |
| `AOBSCAN` (200) | handle u32, début u64, fin u64, pas i32, protection i32, longueur i32, motif, masque | nombre i32, adresses u64 |
| `WAITFORDEBUGEVENT` (13) | handle u32, millisecondes i32 | résultat i32, puis s'il n'est pas nul : événement i32, thread i64, adresse u64 |

## CMD_AOBSCAN

- Un octet de masque `?` accepte tout. Toute autre valeur compare.
- Le serveur prend la longueur du motif dans `strlen(mask)`, alors qu'il n'ajoute pas de terminateur, et lit donc au-delà de son tampon. Le client envoie un octet de plus, pour que le masque finisse par un zéro.
- `pas` est la distance entre deux essais. Il doit diviser 4096.
- `protection` est un masque : une région est parcourue si elle a au moins un de ces bits.
- La mémoire est parcourue par blocs séparés de 4096 octets. **Une occurrence à cheval sur deux blocs est ratée**, ou comparée à des octets sans rapport. Le client ignore ce que le serveur trouve là et vérifie lui-même ces endroits.
- La recherche va toujours jusqu'au bout de la dernière région, au-delà de `fin`. Elle renvoie au plus 5 000 000 d'adresses, et -1 si elle tombe sur une région vide.

## Autres comportements pris en compte

| En amont | Client |
| --- | --- |
| `ceserver.h` déclare les entrées de `VIRTUALQUERYEXFULL` dans un autre ordre que celui envoyé | suit ce qui est envoyé |
| `VIRTUALQUERYEXFULL` n'envoie rien du tout en cas d'échec | envoie derrière une demande de version, dont la réponse révèle l'échec |
| les options sont introuvables par leur nom tant qu'elles n'ont pas été listées une fois | les liste d'abord |
| `CMD_STOPDEBUG` existe mais ne fait rien ; fermer poliment la connexion d'un débogueur laisse la cible tracée pour de bon | coupe la connexion |
| le détachement ne finit jamais si un thread est déjà arrêté | relance tout d'abord |
| il ne finit jamais non plus si un thread s'est terminé pendant la session (constaté sur un vrai serveur) | ne peut qu'avertir : relancez `ceserver`, ou utilisez la [version corrigée](../../patches/README.md) |
| l'attente d'un événement fait oublier au serveur les threads suspendus | refuse d'attendre tant qu'ils ne sont pas relancés |
| `GETTHREADCONTEXT` s'attache à n'importe quel thread du système, pas seulement à ceux du processus ouvert | vérifie d'abord le thread |
| seul le point d'arrêt du thread courant est retiré quand plusieurs sont arrêtés, et ce qui reste tuerait le programme | recommence jusqu'à ce que plus rien ne se déclenche |
| `CHANGEMEMORYPROTECTION` répond 0 en cas de succès comme en l'absence de l'extension | vérifie ensuite la région |
| par ptrace, `WRITEPROCESSMEMORY` compte des octets qu'il n'a pas écrits : 8 sur 16 à une adresse sans mémoire | `verify=True` |
| les modules liés à une adresse fixe, et les fichiers qu'il ne peut pas ouvrir, reçoivent une taille fausse | les mesure d'après leurs en-têtes en mémoire |
| les commandes inconnues sont ignorées, et les octets qui suivent pris pour des commandes | n'envoie `AOBSCAN` qu'à partir de la version 6 |

## Limites

- Testé seulement sous Linux x86-64, avec une cible 64 bits, et une cible 32 bits pour l'architecture et les pointeurs. **Android, ARM et ARM64 ne sont pas testés**, y compris la disposition des registres et les pointeurs étiquetés.
- Écrit pour la version 6 du protocole, celle de Cheat Engine 7.6. Une autre version (la 7.5 annonce 5) déclenche un avertissement, et peut ne pas marcher.
- Les noms de processus arrivent sous la forme d'un chemin et de `argv[0]`, séparés par une espace. Quand ils contiennent eux-mêmes des espaces, les distinguer relève de la supposition.
- Une zone sans aucun droit (`---p`) est annoncée comme lisible. La recherche du serveur s'arrête à la première page illisible d'une région. Celle du client avance par mégaoctet, et abandonne la région quand un tel pas commence par une page illisible. Ce qui est connu comme illisible est compté dans `unreadable_bytes` ; un trou rencontré par le serveur au milieu d'une région ne l'est pas.
- Les lignes décrivant les zones sont coupées à 200 caractères par le serveur.
- Le programme continue de tourner pendant une recherche : une valeur peut changer entre sa lecture et son usage.
