# Sécurité

[English](../en/security.md)

## ceserver est une porte ouverte

`ceserver` ne demande aucun mot de passe et ne chiffre rien. Quiconque atteint son port peut lire et modifier la mémoire de tous les processus auxquels il a accès, y exécuter du code, et lire, écrire ou supprimer des fichiers avec ses droits. En root sur un téléphone, c'est le téléphone entier.

Il écoute sur toutes les interfaces réseau : le port TCP 52736 (un autre avec `-p`), et le port UDP 3296 pour la découverte. Aucune option ne permet de changer cela.

- Ne le lancez jamais sur une machine accessible depuis un réseau ouvert. Utilisez un pare-feu qui bloque les deux ports.
- Lancez-le en utilisateur ordinaire quand c'est possible. Pour vos propres programmes, le même utilisateur suffit, sous réserve de `ptrace_scope` (plus bas).
- Arrêtez-le quand vous avez fini.

## Y accéder sans risque

Depuis une autre machine, par SSH, avec les deux ports bloqués depuis l'extérieur :

```bash
ssh -L 52736:127.0.0.1:52736 utilisateur@machine
```

D'un ordinateur vers un appareil Android, par USB :

```bash
adb forward tcp:52736 tcp:52736
```

Dans les deux cas, connectez-vous à `127.0.0.1:52736`. `adb forward` ne ferme pas le port du côté du téléphone : coupez le Wi-Fi et les données mobiles, ou bloquez le port.

Sous Linux, vous pouvez aussi limiter `ceserver` à la machine locale sans le modifier, avec la petite bibliothèque dont se servent les tests :

```bash
gcc -shared -fPIC -o bind_local.so tests/real/bind_local.c -ldl
LD_PRELOAD=./bind_local.so ./ceserver
```

## Droits sous Linux

Quand `kernel.yama.ptrace_scope` vaut 1, la valeur par défaut d'Ubuntu, un utilisateur ordinaire ne peut lire que la mémoire de ses processus enfants. Dans vos propres programmes, `prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY)` lève cette limite pour ce seul programme, comme le fait `tests/real/target.c`. C'est préférable à un changement du réglage pour tout le système.

## Le serveur MCP

- Sans option, il ne peut rien modifier. Donnez-lui `--allow-process` même pour lire : la mémoire contient des mots de passe, des clés et des messages privés, et ce que l'assistant lit est envoyé à son fournisseur.
- Chaque type de modification a sa propre option. Écrire dans un processus revient à le contrôler : n'activez que le nécessaire, pour des programmes qui peuvent planter sans conséquence.
- Le dossier `--workspace` et le fichier `--audit-log` contiennent des morceaux de la mémoire du programme. Sous Linux et macOS, les commandes créent leurs fichiers de sorte que vous seul puissiez les lire ; les droits d'un fichier ou d'un dossier déjà existant ne sont pas changés. Sous Windows, les nouveaux fichiers suivent les droits de leur dossier : choisissez-en un que d'autres ne peuvent pas lire.
- Il ne se connecte qu'aux hôtes donnés au lancement, et avertit pour ceux qui ne sont pas locaux.
- Les noms et textes trouvés en mémoire sont des données écrites par d'autres. Ils peuvent essayer de donner des ordres à l'assistant. Les résultats qui en contiennent portent un avertissement, et les caractères de contrôle ou invisibles y sont échappés. Cela réduit le risque sans le supprimer : gardez les confirmations de votre client pour les outils qui modifient quelque chose.

La [commande `ceserver`](cli.md) suit les mêmes règles.

## Usage prévu

Vos propres applications, des jeux hors ligne, et des programmes que vous avez le droit d'analyser. Ce projet n'inclura pas de fonctions pour se cacher d'un logiciel anti-triche ou pour le contourner.
