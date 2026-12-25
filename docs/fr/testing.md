# Tests

[English](../en/testing.md)

```bash
git clone https://github.com/NathanNT/ceserver-api
cd ceserver-api
pip install -e ".[mcp,test]"
pytest
```

Ces tests utilisent [`fake_server.py`](../../tests/fake_server.py), écrit d'après les sources amont sans les structures du paquet, et avec les bizarreries de l'original. Il peut découper ses réponses en petits morceaux, couper la connexion ou cesser de répondre. `test_single_recv_truncates_and_loses_its_place` montre ce que faisait la version 0.1.2 d'une réponse découpée. Le serveur MCP est testé avec le client du SDK officiel.

## Avec un vrai ceserver

Sous Linux, ou sous Windows à travers WSL. Il faut git, gcc, make et les en-têtes de zlib (`zlib1g-dev` sous Debian et Ubuntu).

```bash
bash tests/real/build_ceserver.sh ~/ceserver-test
CESERVER_DIR=~/ceserver-test/bin pytest tests/real
```

La première ligne télécharge les sources à un commit fixe et les compile dans un nouveau dossier. Sous Windows, lancez-la dans WSL, puis `pytest` dans PowerShell avec un chemin Linux :

```powershell
$env:CESERVER_DIR = "/home/moi/ceserver-test/bin"; pytest tests/real
```

`CESERVER_WSL` désigne la distribution (`Ubuntu-24.04` par défaut), `CESERVER_TEST_PORT` le premier de trois ports (52790 par défaut).

Les tests lancent `ceserver` en utilisateur ordinaire, limité à 127.0.0.1, à côté d'un programme de test qui contient des valeurs connues. Ils ne s'attachent qu'à ce programme, et arrêtent les deux à la fin. Aucun réglage du système n'est modifié. Si WSL tourne en root, les droits sont d'abord abandonnés, au profit de l'identifiant 4242.
