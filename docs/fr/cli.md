# Ligne de commande

[English](../en/cli.md)

```bash
pip install "ceserver-api[tools] @ git+https://github.com/NathanNT/ceserver-api"
ceserver processes
```

La commande porte le même nom que le serveur de Cheat Engine, auquel elle se connecte. Le serveur est un programme distinct, lancé le plus souvent par `./ceserver` : voir d'abord [Sécurité](security.md).

## Une enquête

Trouver la santé d'un personnage dans un jeu, sans connaître sa valeur :

```console
$ ceserver scan int32 unknown -p mon_jeu --workspace mon-jeu
scan_id: scan-1
steps: unknown
total: 2188288
...
```

Perdez 7 points de santé dans le jeu, puis :

```console
$ ceserver refine scan-1 decreased_by 7 -p mon_jeu --workspace mon-jeu
scan_id: scan-1
type: int32
steps: unknown, decreased_by 7
complete: yes
total: 1
address         value
0x5e069437e920  173
```

Cette adresse meurt avec le programme. Cherchez un chemin qui dure, vérifiez-le après avoir relancé le jeu (avec l'adresse retrouvée), et enregistrez-le :

```console
$ ceserver pointers sante 0x5e069437e920 -p mon_jeu --workspace mon-jeu
$ ceserver pointers sante 0x61c2a04d1920 --check -p mon_jeu --workspace mon-jeu
$ ceserver save Santé "[[[mon_jeu+0x4040]+0x10]+0x8]" int32 --workspace mon-jeu
$ ceserver entries -p mon_jeu --workspace mon-jeu
id  group  name   address                        type   now_at          value  notes
1          Santé  [[[mon_jeu+0x4040]+0x10]+0x8]  int32  0x61c2a04d1920  173
```

## Commandes

`ceserver COMMANDE --help` décrit chacune d'elles, en anglais.

| Commande | Usage |
| --- | --- |
| `processes [TEXTE]` | lister les processus |
| `modules [TEXTE]`, `regions` | décrire un processus |
| `read ADRESSE [TYPE] [-n NOMBRE]` | valeurs, texte, ou octets par défaut |
| `scan TYPE OPÉRATEUR [VALEUR]` | commencer une recherche : `unknown`, `eq`, `gt`, `lt`, `between` |
| `refine RECHERCHE OPÉRATEUR [VALEUR]` | les mêmes, `ne`, `changed`, `unchanged`, `increased`, `decreased`, `increased_by`, `decreased_by` |
| `results`, `undo`, `resume RECHERCHE`, `scans` | gérer les recherches |
| `pattern "4B 00 ?? 04"` | chercher des octets |
| `pointers NOM ADRESSE [--check]` | chemins de pointeurs, et leur vérification après un redémarrage |
| `sign ADRESSE`, `find FICHIER` | créer une signature, la retrouver dans une autre version |
| `structure ADRESSE... [--save NOM]` | deviner les champs d'un ou plusieurs objets |
| `disassemble ADRESSE`, `symbol TEXTE` | lire le code |
| `entries`, `save NOM ADRESSE TYPE`, `remove ID`, `relocate` | adresses enregistrées |
| `import FICHIER.CT`, `export FICHIER.CT` | tables Cheat Engine ; leurs scripts sont ignorés |
| `write ADRESSE TYPE VALEUR` | demande `--allow-write` |
| `trace ADRESSE GENRE` | ce qui exécute, écrit ou lit une adresse ; demande `--allow-debug` |

Les adresses s'écrivent `0x7f0012340000`, `libgame.so+0x1234`, ou `[[libgame.so+0x10]+0x8]+0x4` pour suivre des pointeurs. Mettez entre guillemets celles qui ont des crochets.

## Options

| Option | Effet |
| --- | --- |
| `-p`, `--process` | le processus, par nom exact ou pid |
| `--workspace DOSSIER` | garde les recherches et les adresses enregistrées d'une commande à l'autre |
| `--json` | le résultat en JSON, pour les scripts |
| `--host HÔTE[:PORT]` | quel `ceserver` ; `127.0.0.1:52736` par défaut |
| `--allow-process`, `--allow-write`, `--allow-debug`, `--audit-log` | les permissions, comme pour le [serveur MCP](mcp.md#options) |
| `--scan-seconds` (60), `--timeout` (10) | le temps accordé à une recherche, et à une réponse |

Une recherche ne vaut que pour une exécution du programme : après un redémarrage, commencez-en une autre. Une recherche arrivée au bout de son temps, ou interrompue par Ctrl-C, est gardée dans l'espace de travail, et `resume` la continue.

Un espace de travail garde les 16 recherches d'un programme utilisées le plus récemment. En commencer une de plus supprime la plus ancienne : la sortie la nomme alors, après `dropped_scans`. Son numéro n'est jamais réutilisé.

L'espace de travail contient des copies de la mémoire du programme. Traitez-le comme privé, et supprimez-le quand vous avez fini. Avec le même dossier, un assistant connecté par `ceserver-mcp` voit les mêmes adresses enregistrées.

## Modifier quelque chose

Rien ne peut être modifié par défaut. Chaque écriture demande son option et le processus exact qu'elle vise, est vérifiée, et est inscrite sur la sortie d'erreur.

```bash
ceserver write "[[[mon_jeu+0x4040]+0x10]+0x8]" int32 100 --allow-write --allow-process mon_jeu
```

Avec un seul `--allow-process` qui est un nom ou un pid, `-p` est inutile. Il reste nécessaire quand `--allow-process` est un chemin.

Préférez le chemin complet du programme, comme `--allow-process /home/moi/jeu/mon_jeu -p mon_jeu` : un programme choisit le nom qu'il affiche. Un pid est ici le choix le plus fragile. Il n'est lié à un programme que pour une seule exécution, et chaque commande en est une : si le programme se termine et qu'un autre reçoit son pid, la commande suivante atteint cet autre. Un nombre désigne toujours un pid, jamais un nom.

## Dans des scripts

Avec `--json`, les listes arrivent en `columns` et `rows`, et les entiers de 64 bits sous forme de texte. Une signature créée dans une version se retrouve dans une autre :

```bash
ceserver sign mon_jeu+0x1309 -p mon_jeu --json > coup.json
ceserver find coup.json -p mon_jeu --json
```

| Code de sortie | Sens |
| --- | --- |
| 0 | terminé, même si une recherche ne trouve rien, ou si le lecteur ferme la sortie avant la fin, comme `head` |
| 1 | refusé, ou échoué |
| 2 | ligne de commande incorrecte |
| 3 | la recherche n'est pas finie : continuez-la avec `resume` |
| 4 | `ceserver` est injoignable, ou ne répond plus |
| 130 | interrompu |

Le texte lu dans le programme peut contenir n'importe quoi. Les caractères de contrôle y sont échappés, pour qu'il ne puisse pas piloter votre terminal.
