# Serveur MCP

[English](../en/mcp.md)

`ceserver-mcp` parle le Model Context Protocol sur stdio. Il lui faut Python 3.11 et l'extra `mcp`, qui installe le SDK MCP officiel pour Python (2.x) :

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

Toujours présents, en lecture seule :

| Outil | Usage |
| --- | --- |
| `connect` | se connecter à l'un des hôtes configurés |
| `list_processes`, `open_process` | trouver un processus, puis le choisir par pid ou par nom exact |
| `list_modules`, `list_threads`, `list_regions` | le décrire |
| `read_memory` | valeurs typées, pointeurs, octets bruts, texte UTF-8 ou UTF-16 |
| `resolve_pointer` | suivre une chaîne de pointeurs, avec la notation de Cheat Engine |
| `scan_pattern` | octets avec jokers |
| `scan_value`, `refine_scan` | valeurs typées, puis affinage |
| `get_scan_results` | les autres pages d'une recherche ; les 8 dernières sont gardées |

Présents seulement avec l'option correspondante :

| Option | Outils |
| --- | --- |
| `--allow-write` | `write_memory` : vérifie le résultat et renvoie les octets précédents |
| `--allow-alloc` | `allocate_memory`, `free_memory` (uniquement ce qu'il a alloué) |
| `--allow-protect` | `change_protection` |
| `--allow-debug` | `trace_breakpoint` : relève ce qui exécute, écrit ou lit une adresse, puis se détache ; `read_registers` |

Chacune de ces options exige au moins un `--allow-process`. Sans elles, les outils ne sont pas enregistrés : l'assistant ne peut ni les voir ni les appeler.

Les adresses s'écrivent `0x7f0012340000` ou `libgame.so+0x1234`. Les entiers de 64 bits sont renvoyés sous forme de texte, car beaucoup de lecteurs JSON les arrondissent.

## Options

| Option | Effet |
| --- | --- |
| `--host HÔTE[:PORT]` | un `ceserver` que les outils peuvent utiliser ; répétable ; `127.0.0.1:52736` par défaut |
| `--allow-process NOM`, `CHEMIN` ou `PID` | seuls ces processus peuvent être ouverts, y compris en lecture ; répétable |
| `--audit-log FICHIER` | ajoute chaque modification à un fichier, un objet JSON par ligne |
| `--max-items` (200), `--max-read` (4096) | éléments par page, octets par lecture ou écriture |
| `--max-matches` (100000), `--scan-seconds` (60) | limites d'une recherche |
| `--timeout` (10) | secondes d'attente d'une réponse de `ceserver` |

La limite d'une recherche est vérifiée entre deux régions : elle peut donc durer un peu plus longtemps.

Quand une recherche s'arrête avant la fin, le résultat le dit : `complete` est faux, avec `too_many_matches` ou `out_of_time`.

## Exemple

Pour laisser un assistant travailler sur un programme que vous développez, et modifier sa mémoire :

```bash
claude mcp add mon-jeu -- ceserver-mcp --allow-process /home/moi/jeu/build/jeu --allow-write --audit-log /home/moi/ceserver-audit.jsonl
```

## Choix faits

- Dans `--allow-process`, un chemin complet est plus sûr qu'un nom : un programme choisit le nom qu'il affiche. Sur Android, toutes les applications ont le même chemin (`app_process64`) : utilisez-y le nom du paquet.
- Avant chaque modification, et toutes les 5 secondes pour les lectures, le serveur vérifie que le pid appartient toujours au processus qui a été ouvert.
- Une connexion perdue est rétablie toute seule, et le processus rouvert si c'est bien le même. Une lecture est alors retentée une fois ; une modification ne l'est jamais.
- `trace_breakpoint` ne convient pas aux programmes dont des threads se terminent souvent : `ceserver` ne peut pas s'en détacher proprement, et doit être relancé. Le résultat le signale.
- Les modifications sont inscrites sur stderr, et dans `--audit-log`, avant d'avoir lieu. Si le fichier ne peut pas être écrit, la modification est refusée. Le journal contient les octets écrits et ceux qu'ils remplacent : traitez-le comme privé.
- Le débogage est proposé sous la forme d'un seul outil qui va jusqu'au bout : un point d'arrêt en attente du prochain message de l'assistant figerait le programme.
- Les réglages du serveur et la suspension de threads ne sont accessibles que depuis Python.

## Une alternative

[Canvas-CEServer-MCP](https://github.com/HinnliDev/Canvas-CEServer-MCP), de Hinnli (licence MIT), est un autre serveur MCP, en lecture seule, pour le `ceserver` fourni avec le chargeur de mods Canvas sur Android. Il tient en un fichier, fonctionne par HTTP, et trouve l'appareil par diffusion sur le réseau local. Ce projet ne contient rien de son code ; la comparaison des deux a mené ici à la reconnexion automatique et aux limites sur les listes de processus et de modules.
