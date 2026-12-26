# Outils d'analyse

[English](../en/tools.md)

Ces modules demandent l'extra `tools` : numpy, [Capstone](https://www.capstone-engine.org) (BSD), [pyelftools](https://github.com/eliben/pyelftools) (domaine public) et [defusedxml](https://github.com/tiran/defusedxml) (licence PSF).

```bash
pip install "ceserver-api[tools] @ git+https://github.com/NathanNT/ceserver-api"
```

Dans les exemples, `client` est un `CEServerClient` dont un processus est ouvert.

## Recherches : `ceserver_api.search`

`Search` écrit son état dans un dossier au lieu de la mémoire. Elle peut partir d'une valeur inconnue, s'arrêter en route, et être rouverte par un autre programme tant que le processus tourne.

```python
from ceserver_api.search import Search

search = Search.create("recherche-sante", client, "int32")   # mémoire modifiable ; aussi start, end, alignment...
search.first("unknown")            # ou eq, gt, lt, between
search.next("decreased")           # les mêmes, ne, changed, unchanged, increased, increased_by, decreased_by
search.next("eq", 95)
search.results(limit=20)           # [(adresse, valeur), ...]
search.undo()                      # revient d'une étape
search.delete()                    # supprime ses fichiers
```

Avec `time_limit=5`, une étape plus longue s'arrête, et `search.pending` est renseigné : `search.resume()` continue. `Search.open(dossier, client)` la rouvre.

Une étape s'arrête quand il reste moins de 1 Gio libre sur le disque, et peut être reprise. Une recherche qui part d'une valeur inconnue prend à peu près autant de disque que la mémoire parcourue, zéros exceptés. Voir les [vitesses mesurées](../../benchmarks/README.md) : environ 450 Mio par seconde sur un ordinateur.

`Snapshot.capture("avant.cesnap", client)` enregistre la mémoire dans un fichier compressé. `Snapshot("avant.cesnap").diff(client)`, ou `.diff(autre_snapshot)`, liste ce qui a changé.

`group_search(client, [("int32", 100), ("float", 1.5)], window=64)` trouve plusieurs valeurs connues proches les unes des autres, comme les champs d'un même objet.

Les dossiers de recherche et les instantanés contiennent des copies de la mémoire du programme. Supprimez-les quand vous avez fini.

## Des adresses qui durent : `ceserver_api.addresses`, `pointers`, `code`

Une expression d'adresse s'écrit `libgame.so+0x1234`, ou `[[libgame.so+0x10]+0x8]+0x4` pour suivre des pointeurs : `AddressExpression.parse(texte).resolve(client)`. Quand deux modules portent le même nom de fichier, donnez le chemin complet. Une bibliothèque rangée dans un APK s'écrit `base.apk@0x12000+0x1234`, d'après sa place dans le fichier ; cela n'a pas été essayé sur un téléphone.

```python
from ceserver_api.pointers import PointerScan, pointer_scan

scan = pointer_scan(client, adresse, max_depth=5, max_offset=2048)
scan.save("sante.json")
# Relancez le programme, retrouvez l'adresse autrement, puis gardez les chemins qui y mènent
scan = PointerScan.load("sante.json").rescan(client, nouvelle_adresse)
print(scan.paths[0])
```

La plupart des chemins sont des coïncidences tant qu'un redémarrage ne les a pas confirmés. La liste des pointeurs est gardée en mémoire : 16 octets pour chacun.

Une signature retrouve du code ou une variable globale dans une autre version :

```python
from ceserver_api.code import make_data_signature, make_signature

signature = make_signature(client, adresse_de_fonction)    # le début d'une fonction
signature = make_data_signature(client, adresse_globale)   # une instruction qui utilise cette globale
adresse = signature.find(client)                           # dans la nouvelle version
```

Les octets qu'une nouvelle version change sont laissés de côté : distances vers des fonctions et des globales, et avec `loose=True` les petites constantes et les décalages de structures. `find` échoue s'il n'y a pas exactement une occurrence. Une fonction elle-même modifiée près de son début demande une nouvelle signature. Les signatures ARM64 n'ont été vérifiées que sur du code fabriqué.

## Comprendre la mémoire : `symbols`, `structures`, `code`, `tracing`

```python
from ceserver_api.symbols import Symbols
from ceserver_api.structures import guess_structure
from ceserver_api.code import disassemble, find_references
from ceserver_api.tracing import trace_accesses

symbols = Symbols(client)
symbols.find("malloc", "libc.so.6")          # une adresse
symbols.describe(adresse)                    # "libc.so.6!malloc+0x12"

guess = guess_structure(client, [joueur_1, joueur_2], 128)   # deux instances donnent un meilleur résultat
guess.compare(client, [joueur_1, joueur_2])  # (champ, valeurs, toutes égales)
print(guess.to_c())

for instruction in disassemble(client, adresse, 20):
    print(hex(instruction.address), instruction.text)

trace = trace_accesses(client, adresse)      # attache un débogueur, puis le détache
print([(symbols.describe(a.address), a.instruction.text, a.hits) for a in trace.accesses])
```

- Les symboles viennent du fichier du module, téléchargé par `ceserver`. Seuls les fichiers de modules chargés peuvent être demandés. Les noms C++ restent décorés. Les bibliothèques contenues dans un APK n'en ont pas ici.
- Une structure devinée est un point de départ : chaque champ a une raison (`reason`) et un degré de confiance (`confidence`). Corrigez-la, puis enregistrez-la dans un projet.
- Sur x86, un point d'arrêt sur une donnée s'arrête après l'accès. L'instruction affichée est la précédente, trouvée en désassemblant à rebours : très probable, pas certaine.

## Projets et tables Cheat Engine : `project`, `cheat_table`

```python
from ceserver_api.project import Entry, Project

project = Project("Mon jeu")
project.add(Entry("Santé", "[[libgame.so+0x10]+0x8]+0x4", "int32", notes="vérifiée après un redémarrage"))
project.save("jeu.json")
for live in Project.load("jeu.json").read(client):
    print(live.entry.name, live.value)
```

Une entrée peut porter la signature de l'adresse de module dont elle part (`signature.to_dict()`). Après une mise à jour du programme, `project.relocate(client)` corrige ces entrées et indique ce qui a bougé.

`import_table(chemin)` et `export_table(project, chemin)` lisent et écrivent les fichiers `.CT` de Cheat Engine. Une table importée est traitée comme non fiable : les scripts sont listés dans `table.scripts`, jamais exécutés ni conservés ; les déclarations de type de document sont refusées ; tailles et profondeur sont limitées. Les entrées impossibles à représenter (bits, types personnalisés, adresses calculées) figurent dans `table.skipped` avec la raison.
