# Kit de test Android

[English](README.md)

ceserver-api n'a jamais été essayé sur un téléphone. Ce kit le fait en une commande, avec un petit programme écrit pour cela : il ne touche à rien d'autre sur le téléphone. **Aucun résultat n'est connu à ce jour.** Le même kit réussit ses 14 contrôles sur un ordinateur x86-64 qui tient lieu de téléphone.

## Ce qu'il faut

- Un téléphone ARM 64 bits, sous Android 8 ou plus récent, avec le [débogage USB](https://developer.android.com/studio/debug/dev-options?hl=fr) activé, et un câble USB.
- Sur l'ordinateur : Python 3.10 ou plus récent, git, et `adb`, fourni dans les [platform-tools](https://developer.android.com/tools/releases/platform-tools?hl=fr) d'Android.

Pas de NDK Android. Il faut à la place `ziglang`, un compilateur pris dans le registre officiel de Python ; c'est un exécutable d'environ 100 Mo, que vous choisissez ou non d'installer. Le téléphone n'a pas besoin d'être rooté : `ceserver` et les programmes de test tournent alors sous le même utilisateur ordinaire (`shell`). Certains téléphones interdisent même cela ; ajoutez `--root` sur un téléphone rooté.

## Étapes

Depuis la racine de ce dépôt :

```bash
pip install -e ".[tools]" ziglang
python android-kit/kit.py build
adb devices
python android-kit/kit.py run
```

`build` télécharge les sources du `ceserver` de Cheat Engine et de zlib à des commits fixes, applique [le correctif du détachement](../patches/README.md), et les compile pour ARM64 dans `android-kit/build`. Rien de déjà compilé n'est téléchargé, à part le compilateur lui-même, `ziglang`, depuis PyPI.

`adb devices` doit montrer votre téléphone comme `device`. S'il indique `unauthorized`, acceptez le message affiché sur l'écran du téléphone. Avec plusieurs téléphones, ajoutez `--serial` et l'identifiant affiché.

`run` prend environ une minute. La commande copie trois fichiers dans `/data/local/tmp/ceserver-kit`, lance les contrôles, arrête les programmes et supprime les fichiers. `ceserver` n'écoute qu'à l'intérieur du téléphone, et on l'atteint par USB. Pendant cette minute, n'importe quelle application du téléphone pourrait s'y connecter, car il n'a pas de mot de passe : avec `--root`, elle aurait alors tous les droits. Fermez d'abord les autres applications, et préférez un essai sans `--root`.

## Résultat

Chaque ligne dit `ok` ou `FAILED`, et tout est écrit dans `android-kit/report.json` : le modèle du téléphone, les versions d'Android et du noyau, et l'issue de chaque contrôle. Relisez ce fichier avant de le partager.

| Contrôle | Ce qu'il montre |
| --- | --- |
| `identity`, `values`, `pointers`, `large_reads` | la lecture fonctionne, avec les pointeurs ARM64 |
| `patterns`, `searching` | les recherches, par le serveur et par le client |
| `writing`, `allocation` | les modifications, et que le programme y survit |
| `signatures`, `paths`, `structures` | les outils d'analyse sur du vrai code ARM64 |
| `registers`, `breakpoints`, `watchpoints` | le débogage, que certains processeurs et noyaux ne permettent pas |

Si tout échoue à partir de `values`, le téléphone interdit sans doute de lire un autre processus : essayez `--root`. Un échec de `breakpoints` ou `watchpoints` seuls vient le plus souvent du téléphone.

Cette version de `ceserver` n'a pas la bibliothèque d'extension : `free` et `change_protection` ne sont donc pas couverts.
