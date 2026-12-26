# Changements

[English](../en/changes.md)

## 0.3, en développement

Ajouté : recherches sur disque à partir d'une valeur inconnue, instantanés, groupes de valeurs, recherche de pointeurs, expressions d'adresses, signatures, symboles ELF, structures, désassemblage, suivi des accès, projets, tables `.CT`, commande `ceserver`, kit de test Android, et un correctif pour `ceserver`.

- La taille des modules est mesurée en mémoire quand un processus est ouvert, et peut différer de celle de `ceserver`.
- Le serveur MCP renvoie les listes en `columns` et `rows`. `--max-matches` n'existe plus : les recherches sont gardées sur disque sans limite. Un nombre seul comme `400000` est refusé comme adresse dans un texte : écrivez `0x`.
- L'extra `mcp` installe désormais aussi les outils d'analyse.

## 0.2, depuis la 0.1.2

### Corrigé

- Les réponses découpées par le réseau étaient tronquées, et les suivantes décalées.
- Les lectures compressées renvoyaient l'en-tête de compression au lieu des données.
- `get_options()` envoyait trois octets de trop, que le serveur prenait pour trois commandes : les réponses suivantes étaient décalées.
- `get_option_value()` et `set_option_value()` étaient sans effet avant `get_options()`.
- `enumerate_processes()` échouait sur un nom vide.
- Un texte UTF-16 s'arrêtait au premier octet nul, donc après une lettre latine.
- `read_ptr()` lisait 8 octets dans les programmes 32 bits.
- La disposition de `CeVirtualQueryExFullOutput` était fausse.
- Importer le paquet et créer un client modifiait la journalisation de l'application.

### Ajouté

Régions, threads, architecture, `aob_scan`, `value_scan`, `read_many`, `resolve_pointer`, allocation, protection, débogage, registres, une hiérarchie d'exceptions, l'usage depuis plusieurs threads, et le serveur MCP.

### Ce qui peut casser du code existant

- Python 3.10 est requis. La 0.1.2 annonçait 3.8, mais échouait déjà à l'import avant 3.10.
- `open_process()` lève `OpenProcessError` quand le serveur refuse. Avant, toutes les lectures renvoyaient ensuite `None`. Lire sans processus ouvert la lève aussi.
- Une connexion impossible lève `CEConnectionError` ou `CETimeoutError`. Ce sont toujours une `ConnectionError` et une `TimeoutError`, mais plus une `ConnectionRefusedError`.
- Après un délai dépassé ou une déconnexion, la connexion est fermée, et doit être rouverte.
- Le délai par défaut est de 10 secondes au lieu de 2.
- `write_str(..., unicode=True)` n'écrit plus de marque d'ordre des octets, que les programmes n'attendent pas.
- Les lectures typées renvoient `None` quand une partie seulement de la valeur est lisible, au lieu de lever `struct.error`.
- `ProcessInfo.name` est le titre entier quand un programme s'en donne un avec des espaces (`nginx: master process ...`), au lieu de son dernier mot.
- Pour un programme Wine, c'est `game.exe` au lieu du chemin Windows entier.
- `read_ptr()` et `read_pointer_chain()` mettent à zéro l'octet de poids fort des pointeurs sur ARM64.
- `compress` doit être compris entre 0 et 9.
- Ouvrir un processus libère le handle précédent.
- Les bases et tailles des modules sont non signées.

Les noms et paramètres des méthodes existantes n'ont pas changé. Tout ce qui était levé comme `Exception` peut toujours être intercepté ainsi.
