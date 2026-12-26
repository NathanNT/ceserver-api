# Serveur MCP

[English](../en/mcp.md)

`ceserver-mcp` parle le Model Context Protocol sur stdio. Il lui faut Python 3.11 et l'extra `mcp`, qui installe le SDK MCP officiel pour Python (2.x) et les [outils d'analyse](tools.md) :

```bash
pip install "ceserver-api[mcp] @ git+https://github.com/NathanNT/ceserver-api"
```

## Claude Code

```bash
claude mcp add ceserver -- ceserver-mcp --allow-process mon_jeu
```

## Codex

```bash
codex mcp add ceserver -- ceserver-mcp --allow-process mon_jeu
```

La commande écrit dans `~/.codex/config.toml` :

```toml
[mcp_servers.ceserver]
command = "ceserver-mcp"
args = ["--allow-process", "mon_jeu"]
```

Si la commande est introuvable, donnez le chemin complet de `ceserver-mcp`, dans le dossier `bin` (Linux, macOS) ou `Scripts` (Windows) de l'environnement Python. `python -m ceserver_api.mcp_server` marche aussi.

## Outils

Toujours présents. Aucun ne peut modifier le programme.

| Outil | Usage |
| --- | --- |
| `connect`, `list_processes`, `open_process` | choisir un programme |
| `list_modules`, `list_threads`, `list_regions` | le décrire |
| `read_memory`, `resolve_pointer` | valeurs typées, pointeurs, octets, texte |
| `scan_value`, `refine_scan`, `undo_scan`, `resume_scan`, `list_scans`, `get_scan_results` | chercher une valeur connue ou inconnue, étape par étape |
| `scan_group`, `scan_pattern` | plusieurs valeurs proches ; octets avec jokers |
| `take_snapshot`, `compare_snapshot` | voir ce qui a changé |
| `find_pointers`, `check_pointers`, `make_signature`, `find_signature` | des adresses qui survivent à un redémarrage ou à une mise à jour |
| `disassemble`, `find_symbol`, `find_references` | lire le code |
| `guess_structure`, `view_structure`, `save_structure` | comprendre les champs d'un objet |
| `list_entries`, `add_entry`, `update_entry`, `remove_entry`, `relocate_entries` | le projet enregistré |
| `import_table`, `export_table` | les tables Cheat Engine, dans l'espace de travail |

Présents seulement avec l'option correspondante :

| Option | Outils |
| --- | --- |
| `--allow-write` | `write_memory` : vérifie le résultat et renvoie les octets précédents |
| `--allow-alloc` | `allocate_memory`, `free_memory` (uniquement ce qu'il a alloué) |
| `--allow-protect` | `change_protection` |
| `--allow-debug` | `trace_breakpoint` : compte les instructions qui exécutent, écrivent ou lisent une adresse, puis se détache ; `read_registers` |

Chacune de ces options exige au moins un `--allow-process`. Sans elles, les outils ne sont pas enregistrés : l'assistant ne peut ni les voir ni les appeler.

Les adresses s'écrivent `0x7f0012340000`, `libgame.so+0x1234` ou `[[libgame.so+0x10]+0x8]+0x4`. Les entiers de 64 bits sont renvoyés sous forme de texte, car beaucoup de lecteurs JSON les arrondissent. Les listes arrivent en `columns` et `rows`, par pages.

Le serveur propose aussi des demandes toutes prêtes (prompts MCP) : `find_value`, `explain_structure`, `update_project`, et `find_code` avec `--allow-debug`. Dans Claude Code, tapez `/` pour les voir.

## Options

| Option | Effet |
| --- | --- |
| `--host HÔTE[:PORT]` | un `ceserver` que les outils peuvent utiliser ; répétable ; `127.0.0.1:52736` par défaut |
| `--workspace DOSSIER` | garde le projet, les recherches et les instantanés ; par défaut, un dossier temporaire supprimé à la fin |
| `--allow-process NOM`, `CHEMIN` ou `PID` | seuls ces processus peuvent être ouverts, y compris en lecture ; répétable |
| `--audit-log FICHIER` | ajoute chaque modification à un fichier, un objet JSON par ligne |
| `--max-items` (200), `--max-read` (4096) | éléments par page, octets par lecture ou écriture |
| `--scan-seconds` (60) | durée au bout de laquelle une recherche se met en pause |
| `--timeout` (10) | secondes d'attente d'une réponse de `ceserver` |

Une recherche arrivée au bout de son temps n'est pas perdue : `complete` est faux, et `resume_scan` continue.

Les 16 recherches d'un programme utilisées le plus récemment sont gardées. En commencer une de plus supprime la plus ancienne, que la réponse nomme dans `dropped_scans` ; son numéro n'est jamais réutilisé.

Avec `--workspace`, la session suivante retrouve les adresses enregistrées, et aussi les recherches si le programme tourne toujours. Le dossier contient des copies de la mémoire du programme : traitez-le comme privé, et supprimez-le quand vous avez fini. L'assistant ne peut pas désigner un fichier en dehors.

## Exemple

Pour laisser un assistant travailler sur un programme que vous développez, et modifier sa mémoire :

```bash
claude mcp add mon-jeu -- ceserver-mcp --allow-process /home/moi/jeu/build/jeu --allow-write --audit-log /home/moi/ceserver-audit.jsonl
```

## Choix faits

- Dans `--allow-process`, un chemin complet est plus sûr qu'un nom : un programme choisit le nom qu'il affiche. Sur Android, toutes les applications ont le même chemin (`app_process64`) : utilisez-y le nom du paquet.
- Un pid donné à `--allow-process` désigne le programme qui le porte à sa première ouverture, pour une seule exécution de ce serveur. Un nombre désigne toujours un pid, jamais un nom. Si un autre programme reçoit ensuite ce pid, il est refusé jusqu'au redémarrage du serveur.
- Avant chaque modification, et toutes les 5 secondes pour les lectures, le serveur vérifie que le pid appartient toujours au processus qui a été ouvert.
- Une connexion perdue est rétablie toute seule, et le processus rouvert si c'est bien le même. Une lecture est alors retentée une fois ; une modification ne l'est jamais.
- `trace_breakpoint` ne convient pas aux programmes dont des threads se terminent souvent : `ceserver` ne peut pas s'en détacher proprement, et doit être relancé. Le résultat le signale.
- Les modifications sont inscrites sur stderr, et dans `--audit-log`, avant d'avoir lieu. Si le fichier ne peut pas être écrit, la modification est refusée. Le journal contient les octets écrits et ceux qu'ils remplacent : traitez-le comme privé.
- Le débogage est proposé sous la forme d'un seul outil qui va jusqu'au bout : un point d'arrêt en attente du prochain message de l'assistant figerait le programme.
- Les réglages du serveur et la suspension de threads ne sont accessibles que depuis Python.
- Cinq enquêtes aux réponses connues vérifient que les outils suffisent à résoudre de vrais problèmes : voir [benchmarks/agent](../../benchmarks/agent/README.md).

## Une alternative

[Canvas-CEServer-MCP](https://github.com/HinnliDev/Canvas-CEServer-MCP), de Hinnli (licence MIT), est un autre serveur MCP, en lecture seule, pour le `ceserver` fourni avec le chargeur de mods Canvas sur Android. Il tient en un fichier, fonctionne par HTTP, et trouve l'appareil par diffusion sur le réseau local. Ce projet ne contient rien de son code ; la comparaison des deux a mené ici à la reconnexion automatique et aux limites sur les listes de processus et de modules.
