# API

[English](../en/api.md)

Tout ce qui suit s'importe depuis `ceserver_api`.

## Connexion

```python
CEServerClient(host="127.0.0.1", port=52736, timeout=10.0, connect_timeout=5.0)
```

`timeout` est le temps pendant lequel le client attend sans rien recevoir. Utilisez le client comme gestionnaire de contexte, ou appelez `connect()` et `disconnect()`.

| Membre | Résultat |
| --- | --- |
| `connected` | la connexion est-elle ouverte |
| `server_version`, `server_version_string` | version du protocole et texte de version |
| `get_version()`, `is_android()`, `get_abi()` | le même texte, un booléen, une `ABI` |
| `get_options()`, `get_option_value(nom)`, `set_option_value(nom, valeur)` | réglages du serveur, communs à tous ses clients |

Un client peut servir à plusieurs threads : un verrou met les échanges l'un après l'autre. Si un échange est interrompu (délai dépassé, déconnexion, réponse mal formée), la connexion est fermée, car une réponse tardive serait prise pour la suivante. Rappelez alors `connect()` puis `open_process()`.

### Erreurs

Toutes dérivent de `CEServerError`.

| Exception | Sens |
| --- | --- |
| `CEConnectionError` (aussi une `ConnectionError`) | connexion refusée ou perdue |
| `NotConnectedError` | une `CEConnectionError` : `connect()` n'a pas été appelé, ou la connexion a été perdue auparavant |
| `CETimeoutError` (aussi une `TimeoutError`) | pas de réponse à temps |
| `ProtocolError` | la réponse n'a pas de sens |
| `ProcessNotFoundError`, `OpenProcessError` | aucun processus ne porte ce nom ; aucun processus n'est ouvert, ou il ne peut pas l'être |
| `OperationFailedError` | le serveur a signalé un échec |

Une mémoire illisible n'est pas une erreur : les lectures renvoient `None`.

## Processus

| Méthode | Résultat |
| --- | --- |
| `enumerate_processes()` | liste de `ProcessInfo(pid, name, raw_name, path)` |
| `get_handle(texte)` | ouvre le premier processus dont le nom contient `texte` |
| `open_process(pid)` | ouvre un processus ; sans argument, celui de `client.pid` |
| `close_process()` | le libère ; `disconnect()` le fait aussi |
| `enumerate_modules()` | liste de `ModuleInfo(base, part, size, file_offset, name, path)` |
| `get_module_base(texte)` | base du premier module dont le nom contient `texte`, ou `None` |
| `enumerate_threads()` | liste d'identifiants de threads |
| `get_architecture()`, `pointer_size` | une `Architecture` ; 4 ou 8 |

Le serveur ouvre tout processus qui existe. S'il n'a pas le droit de le lire, toutes les lectures renvoient `None`.

## Régions

`enumerate_regions(flags=RegionFlags.NONE)` renvoie des objets `MemoryRegion` avec `base`, `size`, `end`, `protection`, `type`, `writable`, `executable` et `shared`. Filtres : `PAGED_ONLY`, `DIRTY_ONLY`, `NO_SHARED`.

`query_region(adresse)` renvoie la région, de la page de `adresse` jusqu'à sa fin. Dans un trou entre deux zones, `is_mapped` est faux. Après la dernière zone, la méthode renvoie `None`.

Le serveur n'indique pas si une région est lisible.

## Lecture

`read_byte`, `read_int16`, `read_uint16`, `read_int32`, `read_uint32`, `read_int64`, `read_uint64`, `read_float` et `read_double` prennent une adresse. Elles renvoient `None` si un seul des octets est illisible.

| Méthode | Résultat |
| --- | --- |
| `read_bytes(adresse, longueur)` | des octets, moins que demandé si la plage déborde sur une mémoire illisible, `None` s'il n'y en a aucun |
| `read_many([(adresse, taille), ...])` | une liste de tels résultats, avec peu d'allers-retours réseau |
| `read_str(adresse, length=256, unicode=False)` | le texte jusqu'à son terminateur, en UTF-8, ou en UTF-16 avec `unicode=True` ; `length` est en octets |
| `read_ptr(adresse)` | un pointeur de la taille de la cible, ou `None` en dessous de `0x10000` |
| `resolve_pointer(base, offsets)` | les pointeurs de Cheat Engine : `[[base]+offsets[0]]+offsets[1]` ; le dernier décalage est seulement ajouté |
| `read_pointer_chain(base, offsets)` | lit un pointeur après chaque décalage, y compris le dernier |

Les lectures acceptent `compress`, le niveau zlib (1 à 9) que le serveur utilise pour sa réponse. Ce n'est utile que sur une liaison lente.

Sur ARM64, `read_ptr` met à zéro l'octet de poids fort, où Android range une étiquette. Cela n'a pas été testé sur un appareil.

## Écriture

`write_byte`, `write_int16` ... `write_uint64`, `write_float`, `write_double`, `write_bytes(adresse, données, verify=False)` et `write_str(adresse, texte, unicode=False, terminate=False)`.

Elles renvoient un objet dont `written` est le nombre d'octets que le serveur déclare. Il peut être trop élevé (voir [Notes sur le protocole](protocol.md)) ; `write_bytes(..., verify=True)` relit la mémoire et lève `OperationFailedError` si elle diffère.

## Rechercher des octets

```python
trouvees = client.aob_scan("4B 00 ?? 04", start=0, end=None, writable=None, executable=None,
                           method="auto", alignment=1, max_results=None, time_limit=None)
```

`??`, `?` ou `*` acceptent n'importe quel octet, `4?` et `?B` un demi-octet. Un objet `bytes` convient aussi. Le résultat est une liste d'adresses avec deux attributs de plus : `method`, et `stats` (`complete`, `truncated`, `timed_out`, `scanned_bytes`, `unreadable_bytes`).

- `"server"` utilise `CMD_AOBSCAN`, et lit quelques octets autour de chaque limite de page, là où le serveur rate des occurrences.
- `"client"` télécharge la mémoire et cherche localement.
- `"auto"` utilise le serveur, sauf si le motif contient des demi-octets ou dépasse 1024 octets, ou si le serveur est antérieur à la 7.6.

Les deux méthodes trouvent les mêmes adresses dans les régions lisibles. Avec le serveur, `time_limit` n'est vérifié qu'entre deux régions ; quand il est fixé, les régions de plus de 256 Mio sont parcourues par le client.

## Rechercher des valeurs

```python
recherche = client.value_scan("int32", writable=True)   # int8 ... uint64, float, double
recherche.first("eq", 100)              # eq, gt, lt, between
recherche.next("decreased")             # les mêmes, ne, changed, unchanged, increased, decreased
recherche.results(offset=0, limit=50)   # [(adresse, valeur), ...]
recherche.refresh()                     # valeurs actuelles, sans filtrer
```

Options : `alignment` (par défaut, la taille du type), `start`, `end`, `writable`, `executable`, `max_results` (1 000 000 par défaut), `time_limit`, `compress`. `len(recherche)` donne le nombre d'occurrences. Si `recherche.truncated` est vrai, il en manque à la fin.

Seules les adresses qui correspondent sont gardées, en mémoire. Pour partir d'une valeur inconnue, ou pour de gros programmes, utilisez `Search` dans les [outils d'analyse](tools.md).

## Allocation et protection

| Méthode | Effet |
| --- | --- |
| `alloc(taille, protection=PageProtection.READWRITE, preferred_base=0, use_extension=None)` | renvoie une adresse |
| `free(adresse, taille)` | la libère |
| `change_protection(adresse, taille, protection)` | renvoie la protection précédente ; `adresse` doit être au début d'une page |

Ces méthodes font exécuter du code à la cible. Par défaut, le serveur charge sa bibliothèque d'extension dans le processus, ce qui y ajoute des threads et écrit sur sa sortie standard. Avec `use_extension=False`, `alloc` appelle `mmap` par ptrace à la place ; ce réglage reste en vigueur sur le serveur. `free` et `change_protection` ont toujours besoin de la bibliothèque d'extension, à côté du programme `ceserver`.

## Débogage

```python
from ceserver_api import BreakpointType

with client.debug() as debogueur:
    debogueur.set_breakpoint(adresse, BreakpointType.WRITE, size=4, slot=0)
    evenement = debogueur.wait_event(timeout=5)
    if evenement:
        print(evenement.address, debogueur.get_thread_context(evenement.thread_id).registers)
        debogueur.continue_event(evenement)
```

- Types : `EXECUTE`, `WRITE`, `READ`, `ACCESS`. x86 n'a pas de point d'arrêt en lecture seule : `READ` y agit comme `ACCESS`. Tailles : 1, 2 ou 4. Emplacements : 0 à 3 sur x86.
- `evenement.code` est un numéro de signal Linux : 5 pour un point d'arrêt. `evenement.is_virtual` signale un thread créé ou disparu.
- Le thread reste arrêté jusqu'à `continue_event`, à appeler avant le `wait_event` suivant. Les autres signaux que ceux des points d'arrêt sont transmis au programme ; passez un `ContinueMode` pour choisir, ou pour avancer d'une instruction.
- `suspend_thread(id)` et `resume_thread(id)` ne marchent que pendant une session. Relancez les threads avant d'attendre un événement ou de changer un point d'arrêt. Le thread de l'événement en cours est déjà arrêté, et ne peut pas être suspendu.
- La sortie du bloc `with`, même par Ctrl-C, retire les points d'arrêt, relance les threads et détache le débogueur. Si Python est tué avant, la cible peut rester arrêtée.
- Si un thread du programme se termine pendant la session, `ceserver` ne se détache jamais complètement et occupe un processeur : relancez-le. Ces threads figurent dans `ended_threads`, avec un avertissement dans le journal.
- Les threads créés après le début ne sont pas surveillés. Utilisez une session depuis un seul thread à la fois.

`client.get_thread_context(id)` marche aussi sans session, et arrête le thread un instant.

## Ce qui n'est pas inclus

La création de threads, le chargement de bibliothèques, le speedhack, les tubes nommés, l'accès aux fichiers et la modification des registres existent dans le protocole. Ils sont laissés de côté : ils n'étaient pas nécessaires, ou ne pouvaient pas être rendus fiables (`CMD_CREATETHREAD` ignore son paramètre en amont).
