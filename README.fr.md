# ceserver-api

[English](README.md)

Un client Python pour `ceserver`, le serveur réseau qui permet à Cheat Engine de travailler sur des processus Linux et Android, et un serveur MCP qui donne le même accès à un assistant IA, en lecture seule par défaut.

Il est destiné à l'analyse de vos propres applications et de jeux hors ligne. Il ne contient rien pour se cacher d'un logiciel anti-triche ni pour le contourner.

- Processus, modules, threads, régions mémoire, architecture
- Lectures et écritures typées, chaînes, chaînes de pointeurs, compression facultative
- Recherche de motifs d'octets avec jokers, recherche de valeurs avec affinage
- Allocation, protection des pages, points d'arrêt matériels, registres
- Testé avec un vrai `ceserver` compilé depuis les sources amont sous Linux x86-64 ; Android et ARM ne sont pas testés

## Installation

Python 3.10 ou plus récent, 3.11 pour le serveur MCP. Installez depuis ce dépôt :

```bash
pip install "ceserver-api @ git+https://github.com/NathanNT/ceserver-api"
pip install "ceserver-api[mcp] @ git+https://github.com/NathanNT/ceserver-api"   # avec le serveur MCP
```

> Le paquet `ceserver-api` de PyPI est maintenu séparément, dans [juzt3/ceserver-api](https://github.com/juzt3/ceserver-api). `pip install ceserver-api` n'installe pas la version décrite ici.

Il faut aussi un `ceserver` 7.6 (version 6 du protocole) en marche, pris sur le site de Cheat Engine ou [compilé depuis les sources](docs/fr/testing.md).

> `ceserver` n'a ni mot de passe ni chiffrement, et écoute sur toutes les interfaces réseau. Quiconque atteint son port contrôle les processus auxquels il a accès. Lisez [Sécurité](docs/fr/security.md) avant de le lancer.

## Prise en main

```python
from ceserver_api import CEServerClient

with CEServerClient("127.0.0.1", 52736) as client:
    client.get_handle("mon_jeu")                      # premier processus dont le nom contient ce texte
    base = client.get_module_base("libgame.so")

    print(client.read_int32(base + 0x1234))           # None si l'adresse est illisible
    adresse = client.resolve_pointer(base + 0x5678, [0x10, 0x28])   # [[base+5678]+10]+28

    for adresse in client.aob_scan("4B 00 ?? 04", writable=True):
        print(hex(adresse))

    recherche = client.value_scan("int32", writable=True)
    recherche.first("eq", 100)
    input("Changez la valeur dans le programme, puis appuyez sur Entrée")
    recherche.next("eq", 95)
    print(recherche.results())
```

Des programmes complets se trouvent dans [`examples`](examples).

## Serveur MCP

```bash
claude mcp add ceserver -- ceserver-mcp
codex mcp add ceserver -- ceserver-mcp
```

Les outils qui écrivent, allouent, changent des protections ou déboguent n'existent que si vous les demandez au lancement du serveur, et seulement pour les processus que vous nommez. Voir [Serveur MCP](docs/fr/mcp.md).

## Documentation

- [API](docs/fr/api.md)
- [Serveur MCP](docs/fr/mcp.md)
- [Sécurité](docs/fr/security.md)
- [Notes sur le protocole et limites](docs/fr/protocol.md)
- [Tests, et compilation de ceserver](docs/fr/testing.md)
- [Changements depuis la 0.1.2](docs/fr/changes.md)

## Crédits

Le client a été réécrit en 2025 par Felipe Gatica ([juzt3](https://github.com/juzt3)), à partir du projet d'origine de [NathanNT](https://github.com/NathanNT). `ceserver` fait partie de [Cheat Engine](https://github.com/cheat-engine/cheat-engine), d'Eric Heijnen (Dark Byte). Ce projet n'y est pas affilié.

Licence BSD à 3 clauses, voir [LICENSE](LICENSE).
