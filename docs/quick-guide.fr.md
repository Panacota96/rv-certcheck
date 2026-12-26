> La version de référence est la version anglaise ([quick-guide.md](quick-guide.md)) ; cette traduction la suit.

# Guide rapide

RV CertCheck examine des certificats et d'autres éléments de preuve cryptographiques : certificats X.509 et paquets
PEM, PKCS#7, PKCS#12, CRL, réponses OCSP, jetons d'horodatage RFC 3161, clés privées et CSR. Il lit chaque élément de
preuve que vous lui donnez (un fichier, un dossier ou une liste de fichiers) sans le modifier, en calcule l'empreinte,
le reconnaît par son contenu, puis construit et vérifie chaque chaîne de certificats avec OpenSSL 3 à l'instant
(`--at`) et pour l'usage (`--purpose`) que vous choisissez, par rapport aux ancres de confiance que vous choisissez
(`--anchor`), avec les données de révocation que vous fournissez. Il écrit des rapports pour l'expert et pour le
client, et inscrit chaque action dans un journal d'audit chaîné par empreintes. Ses constatations sont des **signaux,
pas des verdicts** : chacune dit ce qu'elle montre et ce qu'elle ne prouve pas. Une chaîne valide ne prouve pas que le
titulaire a signé un document ni que l'ancre mérite la confiance, et une chaîne invalide ou non approuvée ne prouve
pas qu'un certificat est faux. Le même outil crée aussi les certificats internes de Rakvor (usage interne uniquement),
des CSR et des jeux de laboratoire reproductibles. Cette page couvre les six tâches courantes. Le guide complet est
[usage.fr.md](usage.fr.md), et toutes les options sont dans [usage-cli.md](usage-cli.md) (en anglais).

```mermaid
flowchart LR
    E[/"Certificats, CRL, OCSP,<br/>jetons, clés, CSR"/] --> A["1 · analyze --anchor --at"]
    E --> AC["2 · analyze --case-dir"]
    A --> O[("rakvor-out/<br/>journaux + rapports + chain.json")]
    AC --> C[("Dossier de l'affaire<br/>registre + journal de l'affaire + exécutions")]
    O --> VL["3 · verify-log"]
    C --> VC["4 · verify-case"]
    O -. "exécution hors ligne" .-> TS["5 · timestamp"]
    TS --> VL
    L["6 · lab make"] --> LS[("jeu de laboratoire +<br/>expected_findings.json")]
    LS --> A
```

## Deux façons de l'utiliser

| Mode | Programme | Quand l'utiliser |
| --- | --- | --- |
| Application de bureau (GUI) | `rv-certcheck-gui.exe` (menu Démarrer : *RV CertCheck*) | Windows 10/11. Trois onglets : **Analyser** (choisissez les éléments et les contrôles, appuyez sur **Lancer l'analyse**, puis lisez chaque chaîne), **Créer** (la PKI interne, les CSR, les jeux de laboratoire) et **Listes de confiance**. |
| Ligne de commande (CLI) | `rv-certcheck.exe` | Scripts, lots, commandes de vérification (`verify-log`, `verify-case`, `timestamp`) et chaque commande de création (`pki`, `csr`, `lab`, `keys`, `tokens`, `trust-list`). |

Les deux utilisent le même moteur. Avec les mêmes éléments et les mêmes options, ils donnent les mêmes empreintes et
les mêmes constatations, et écrivent les mêmes fichiers.

## Application de bureau : ce que fait chaque bouton

Rien n'est écrit sur le disque avant le début d'une exécution ou d'une opération. Chaque modification faite avant est
gardée en mémoire, puis inscrite dans le journal d'audit de cette exécution comme une entrée `ui_*`. Les mots de passe
et les PIN ne se saisissent que dans des champs masqués et ne sont jamais écrits nulle part.

| Bouton ou case | Ce qu'il fait | Ce qu'il écrit |
| --- | --- | --- |
| **Ajouter des fichiers…** (Analyser) | Ouvre le sélecteur de fichiers de Windows et ajoute les fichiers choisis à la liste des éléments. | `ui_input_added` (une par fichier) |
| **Ajouter un dossier…** (Analyser) | Ajoute un dossier entier. | `ui_input_added` |
| **Ajouter le chemin** | Ajoute le chemin saisi dans la zone voisine (appuyer sur Entrée fait de même) : un élément, un fichier d'ancre, une CRL ou une réponse OCSP, selon la ligne. | `ui_input_added`, `ui_anchor_changed`, `ui_revocation_file_added` |
| Glisser-déposer | Les fichiers ou dossiers déposés sur la fenêtre sont ajoutés à la liste des éléments, comme avec **Ajouter des fichiers…**. | `ui_input_added` |
| **x** (à côté d'une entrée) | Retire cette entrée (élément, ancre, ancre de liste de confiance, fichier CRL ou OCSP). | `ui_input_removed`, `ui_anchor_changed`, `ui_revocation_file_removed` |
| **Inclure les sous-dossiers** | Coché par défaut : les dossiers sont lus avec leurs sous-dossiers. | `ui_recursive_changed` |
| **Parcourir…** à côté de **Dossier de l'affaire** | Choisit le dossier partagé de l'affaire. Sans `case.json`, la référence est obligatoire. L’analyse crée alors une affaire dans ce dossier. Le dossier de sortie devient alors `<case>/runs/rv-certcheck/<RUN-ID>` et n'est plus modifiable. | `ui_case_dir_changed` |
| **Racine Rakvor (fournie)** et **Magasin du système** (Ancres de confiance) | Approuver la racine interne Rakvor fournie, ou le magasin du système d'exploitation (non lu sous Windows en v0.1). Sans aucune ancre, chaque chaîne est déclarée non approuvée. | `ui_anchor_changed` |
| **Parcourir…** à côté d'une ligne d'ancre, de CRL ou d'OCSP | Choisit un fichier de certificat racine (PEM, DER, PKCS#7), une CRL ou une réponse OCSP. Le sélecteur *Ajouter un instantané de liste de confiance…* ajoute comme ancre un instantané importé. | `ui_anchor_changed`, `ui_revocation_file_added` |
| **Évaluer à** et **Usage** (sélecteurs) | L'instant auquel les chaînes sont évaluées (maintenant, une date, ou l'heure de signature) et l'usage vérifié par rapport à l'usage de clé et à l'EKU. | `ui_at_changed`, `ui_purpose_changed` |
| **Télécharger CRL et OCSP depuis les URL des certificats** | Décoché par défaut. Télécharge les données de révocation en ligne ; chaque URL, heure et SHA-256 de la réponse va dans le journal d'audit et dans `chain.json`. | `ui_online_revocation_changed` |
| **Parcourir…** à côté de **Dossier de sortie** | Choisit où sont écrits `logs/` et `reports/` (par défaut `rakvor-out`). | Rien jusqu'à l'exécution : le dossier utilisé est consigné dans `environment.json` |
| **Expert** et **Référence du dossier** (champs de texte) | Le nom de l'expert (par défaut : votre utilisateur Windows) et une référence d’affaire, obligatoire pour toute nouvelle affaire. | Rien jusqu'à l'exécution : l'expert est écrit dans chaque entrée d'audit et chaque rapport, la référence sur les rapports |
| **Horodatage de confiance** : **Le demander (n'envoie qu'une empreinte au serveur)** (case) et **Adresse de la TSA** | Coché par défaut. Demande à l'autorité RFC 3161 de cette adresse d'horodater le journal d'audit. | `ui_timestamp_changed` |
| **Parcourir…** à côté de **Certificat de signature (.p12/.pfx)** | Choisit votre certificat. Chaque rapport PDF est alors signé avec lui. Saisissez le **Mot de passe du certificat** dans le champ en dessous. Le mot de passe est gardé en mémoire seulement et n'est jamais journalisé. | `ui_signing_certificate_changed` (le chemin seulement) |
| **Lancer l'analyse** | Lance l'exécution avec les réglages affichés. | `ui_start_clicked`, puis toute l'exécution (voir [Où vont les sorties](#où-vont-les-sorties)) |
| **Annuler** | S'arrête après le bloc en cours et écrit des rapports partiels. | `item_cancelled`, `run_cancelled` |
| **Ouvrir le rapport** | Ouvre le rapport de statistiques de l'exécution terminée (ou le rapport d'une opération de Créer). | Rien |
| **Ouvrir le dossier des journaux** | Ouvre le dossier des journaux de l'exécution. | Rien |
| Une ligne du tableau Résultats | Ouvre la vue de la chaîne de cet élément : chaque chaîne de la feuille à son ancre, le code et la raison d'OpenSSL à chaque profondeur, la révocation, les champs analysés et `certificate.txt`. | `ui_item_selected` |
| **Parcourir…** à côté de **Dossier de l'AC**, **Ouvrir (pki show)**, **Vérifier (pki verify)** (Créer) | Ouvre un dossier d'AC (ses certificats et leur état de révocation) ou vérifie la chaîne d'empreintes de son `issued.jsonl` et les fichiers consignés. | `ui_ca_folder_opened`, puis l'exécution auditée de `pki show` / `pki verify` |
| **Parcourir…** à côté de **Dossier des exécutions (journaux et rapports)** (Créer) | Là où chaque opération de Créer écrit son journal d'audit et son rapport. | Rien jusqu'à l'exécution d'une opération |
| **Lister les jetons** (Créer) | Liste les jetons que voit un module PKCS#11 (aucun PIN n'est nécessaire) ; leurs numéros de série apparaissent alors dans chaque choix de clé sur jeton. | `ui_token_selected` quand l'un est choisi, puis l'exécution auditée de `tokens list` |
| **Je confirme : créer la clé RACINE sur ce jeton (--confirm-root)** | Exigée par l'assistant Nouvelle racine pour créer une clé racine sur un jeton. | `ui_confirm_root_changed` |
| **Depuis un CSR** (case, assistant Émettre) | Certifie la clé d'un CSR au lieu de créer une nouvelle clé. | Fait partie des paramètres de l'opération |
| **Exécuter** (Créer) | Exécute en arrière-plan l'assistant choisi (Nouvelle racine, Importer une AC existante, Émettre, Révoquer, CRL, CSR, Jeu de laboratoire). | `ui_wizard_submitted`, `ui_operation_started`, puis l'exécution auditée de `pki`, `csr` ou `lab` |
| **Ouvrir le dossier** (résultat de Créer) | Ouvre le dossier où l'opération a écrit. | Rien |
| **Actualiser** et **Parcourir…** à côté de **Dossier des instantanés** (Listes de confiance) | Relit le dossier des instantanés, ou choisit le fichier XML ou CSV à importer. | Rien |
| **Importer** (Listes de confiance) | Importe le XML de l'UE ou le CSV colombien choisi comme instantané daté et haché. | `ui_trust_list_kind_changed`, puis l'exécution auditée de `trust-list import` |
| **ancre** (case d'un instantané) | Utilise cet instantané comme ancre de confiance dans l'onglet Analyser (`tl:<list>@<id>`). | `ui_anchor_changed` ; examiner un instantané écrit `ui_trust_list_inspected` |
| **ID des éléments** (panneau de résultat) | Après une exécution dans un dossier de l'affaire, liste l'identifiant de chaque élément (E0001…) et son contrôle contre le registre. Lecture seule. | Rien |
| **Avertissements** (panneau de résultat) | Liste les erreurs rencontrées pendant l'exécution. Lecture seule. | Rien ici : l'exécution journalise chaque erreur comme `item_error` |

Cet horodatage n'est qualifié au sens d'eIDAS que si l'adresse est celle d'un prestataire de
services de confiance qualifié (QTSP) inscrit sur une liste de confiance de l'UE ; l'adresse par défaut (DigiCert) ne
l'est pas. Les certificats créés dans l'onglet Créer sont réservés à l'usage interne de Rakvor : ce ne sont ni une
*firma digital* (Ley 527 de 1999 art. 28) ni des certificats qualifiés (eIDAS).

Les sélecteurs (algorithmes d'empreinte, langue des rapports, langue de l'interface, fiche de traçabilité, onglet) sont
aussi consignés : `ui_hash_selection_changed`, `ui_language_changed`, `ui_interface_language_changed`,
`ui_jurisdiction_changed` et `ui_tab_changed` ; dans l'onglet Créer, `ui_wizard_opened`, `ui_profile_changed` et
`ui_key_mode_changed`.

## Tâche 1 : Analyser des éléments de type certificat

1. Vérifiez une fois la version installée sur ce PC : `rv-certcheck self-test` doit afficher `PASS` pour chaque
   algorithme (code de sortie 0).
2. Choisissez ce que vous approuvez et à quel moment : obtenez chaque racine depuis le dépôt officiel de son AC (ou
   d'une liste de confiance de l'UE) et passez-la avec `--anchor` ; passez la date de signature avec `--at`. Rien n'est
   approuvé si vous ne le dites pas.
3. Lancez l'analyse sur une copie vérifiée des éléments. Omettez `--no-timestamp` quand le PC peut joindre la TSA :
   l'exécution obtient alors aussi l'horodatage (`timestamp: ok …`).

   ```powershell
   rv-certcheck analyze -i evidence --anchor anchors\rakvor-lab-root.crt --at 2026-06-01 --hash sha256,md5 --lang es --case CASE-2026-014 --actor "Ana Ruiz" --no-timestamp
   ```

4. Lisez le résumé. Sur une copie de l'exemple de laboratoire (`examples\sample\evidence` dans `evidence`,
   `examples\sample\anchors` dans `anchors`, 13 fichiers), hors ligne (`--no-timestamp`), la commande ci-dessus
   affiche :

   ```text
   DONE (high-severity findings)  run 20261126T141703Z-8228fd
     items: 13  bytes: 18185  errors: 0  elapsed: 0.3 s
     findings: high 4, medium 4, low 0, info 9
     timestamp: off
     report: rakvor-out\reports\20261126T141703Z-8228fd\statistics.es.html
     logs:   rakvor-out\logs\20261126T141703Z-8228fd
   ```

5. Ouvrez le fichier `report:`. Puis, pour chaque élément, ouvrez `technical.<LANG>.html` (pour l'expert) ou
   `summary.<LANG>.html` (pour le client), et `chain.json` : lisez d'abord `at` et `anchors`, puis `status`, chaque
   erreur avec sa profondeur et la révocation de chaque nœud.

**Ce qu'elle écrit :** `rakvor-out/logs/<RUN-ID>/` (journal d'audit, `hashes.csv`, `environment.json`) et
`rakvor-out/reports/<RUN-ID>/` (rapport de statistiques et, par élément, `chain.json`, `certificate.txt`, un examen
technique, une synthèse et une fiche de traçabilité).

**Comment lire le résultat :** `DONE` avec le code de sortie 0 signifie aucune constatation de gravité élevée.
`DONE (high-severity findings)` avec le code de sortie 3 est un résultat normal pour des éléments de preuve, pas une
erreur : l'exemple contient un certificat expiré, un révoqué et un de mauvaise racine, et une clé qui ne correspond
pas. Chaque constatation indique ce qu'elle montre et ce qu'elle ne prouve pas ;
[usage.fr.md](usage.fr.md#4-interpréter-chaque-constatation) dit quoi vérifier ensuite pour chaque code. Hors ligne, la
révocation n'est aussi complète que les CRL et réponses OCSP fournies : `REVOCATION_UNKNOWN` signifie qu'elle n'a pas
été établie.

Options de l'analyse :

| Option | Ce qu'elle règle |
| --- | --- |
| `--input` (`-i`) | Un fichier ou un dossier à examiner. Répétez-la pour plusieurs. |
| `--input-list` (`-L`) | Un fichier texte avec un chemin par ligne. |
| `--recursive` (`-r`) | Lire aussi les sous-dossiers. |
| `--hash` (`-H`) | Un ou deux parmi md5, sha1, sha256, sha512, sha3-256, blake3 (par défaut sha256). |
| `--out` (`-o`) | Dossier de sortie (par défaut `rakvor-out`). Un dossier situé dans un dossier de preuves est refusé avant toute écriture. |
| `--lang` (`-l`) | Langue des rapports : en, es, fr ou all. |
| `--actor` (`-a`) | Nom de l'expert dans le journal d'audit et les rapports. |
| `--case` (`-c`) | Identifiant de l'affaire imprimé sur les rapports. |
| `--progress` (`-p`) | bar, jsonl (un événement JSON par ligne) ou none. |
| `--jurisdiction` (`-j`) | Fiche de traçabilité : co (Colombie) ou fr (France). |
| `--tsa-url` | Autorité RFC 3161 (par défaut `http://timestamp.digicert.com`). |
| `--no-timestamp` | Pas de demande d'horodatage (laboratoires hors ligne). |
| `--sign-cert` | Votre certificat `.p12`/`.pfx` : chaque rapport PDF est signé avec lui. |
| `--sign-pass-env` | La variable d'environnement qui contient son mot de passe (par défaut `RV_SIGN_PASSWORD`). |
| `--anchor` | Ce qui est approuvé : un fichier racine, `rakvor`, `system` ou un instantané de liste de confiance `tl:eu@latest`. Répétez-la pour plusieurs. |
| `--at` | L'instant auquel les chaînes sont évaluées : now (par défaut), une date, une heure RFC 3339 ou signing-time. |
| `--purpose` | any (par défaut), tls-server, tls-client, code-signing, document-signing, email ou timestamping. |
| `--crl` | Un fichier CRL pour la révocation. Répétez-la pour plusieurs. |
| `--ocsp` | Un fichier de réponse OCSP pour la révocation. Répétez-la pour plusieurs. |
| `--online` | Télécharger les CRL et réponses OCSP depuis les URL des certificats (chaque URL auditée) ; désactivée par défaut. |
| `--p12-pass-env` | La variable d'environnement qui contient le mot de passe des éléments PKCS#12 (par défaut `RV_P12_PASSWORD`). |
| `--case-dir` | Le dossier partagé de l'affaire (Tâche 2). |
| `--evidence` (`-E`) | Identifiants des éléments enregistrés à réexaminer (Tâche 2). |

## Tâche 2 : Analyser des éléments dans un dossier de l'affaire

1. Choisissez un dossier pour l'affaire, sur le volume de l'affaire, par exemple `cases\CASE-2026-014`. rv-certcheck
   est un outil d'analyse : il vérifie chaque fichier par rapport au registre des preuves écrit par l'outil d'entrée,
   rv-hashinv. Il n'écrit jamais le registre lui-même.
2. Enregistrez les éléments avec rv-hashinv (il crée l'affaire, donnez donc `--case` et `--jurisdiction`) :

   ```powershell
   rv-hashinv scan --case-dir cases\CASE-2026-014 --case CASE-2026-014 --jurisdiction co -i evidence --no-timestamp --progress none
   ```

3. Analysez chaque élément enregistré :

   ```powershell
   rv-certcheck analyze --case-dir cases\CASE-2026-014 --anchor anchors\rakvor-lab-root.crt --at 2026-06-01 --no-timestamp
   ```

4. Lisez la dernière ligne du résumé :

   ```text
     case:   CASE-2026-014 (analysis) registered 0 (new 0), verified 13, mismatched 0, not in registry 0
   ```

5. Plus tard, pour réexaminer certains éléments enregistrés (ici le certificat expiré et celui qui ne correspond pas à
   sa clé), donnez leurs identifiants :

   ```powershell
   rv-certcheck analyze --case-dir cases\CASE-2026-014 --evidence E0005,E0006 --anchor anchors\rakvor-lab-root.crt --at 2026-06-01 --no-timestamp
   ```

**Ce qu'elle écrit :** l'exécution sous `runs/rv-certcheck/<RUN-ID>/logs` et `/reports`, et ses entrées `run_started`
et `run_finished` dans `case-log.jsonl` (l'entrée écrit `case.json`, le registre `evidence/registry.json` et `.csv` et
sa propre exécution sous `runs/rv-hashinv/`).

**Comment lire le résultat :** `verified` compte les fichiers dont les empreintes correspondent au registre. Un
fichier qui diffère du registre reçoit la constatation élevée `EVIDENCE_HASH_MISMATCH_WITH_CASE` (il est quand même
analysé) ; un fichier absent du registre reçoit `EVIDENCE_NOT_IN_CASE_REGISTRY` (moyenne). Le code de sortie 3 avant
toute lecture signifie que le dossier de l'affaire n'a pas passé la vérification : rien n'y a été écrit (lancez la
Tâche 4). Le code de sortie 2 signale une erreur d'utilisation, par exemple un dossier qui appartient à une autre
affaire ou un identifiant d'élément inconnu.

## Tâche 3 : Vérifier le journal d'audit d'une exécution

1. Donnez à `verify-log` le dossier des journaux de l'exécution (ou le `audit.jsonl` qu'il contient) :

   ```powershell
   rv-certcheck verify-log rakvor-out\logs\20261126T141703Z-8228fd
   ```

2. Lisez la sortie :

   ```text
   OK  92 entries, chain intact: rakvor-out\logs\20261126T141703Z-8228fd\audit.jsonl
       truncation not detectable without a timestamp or case record
       outputs: 169 verified of 169 recorded (md5, sha256)
   ```

3. Si l'exécution est horodatée, ajoutez `--tsa-ca <racines de la TSA.pem>` pour vérifier aussi la chaîne de
   certificats de la TSA par rapport aux certificats racine de la TSA elle-même.

**Ce qu'elle écrit :** rien. Elle lit seulement.

**Comment lire le résultat :** `OK` (code de sortie 0) signifie qu'aucune entrée n'a été modifiée, supprimée ni
réordonnée, que chaque jeton d'horodatage correspond, et que chaque rapport, `chain.json`, `hashes.csv` et
`environment.json` a toujours l'empreinte consignée par le journal. La ligne `truncation` dit ce qui prouve que le
journal est complet : sans horodatage ni registre de l'affaire, des entrées finales supprimées ne peuvent pas être
détectées. `BROKEN` (code de sortie 3) liste un problème par ligne. Le code de sortie 1 signifie que le journal ou le
fichier `--tsa-ca` ne peut pas être lu. La révocation du certificat de la TSA n'est jamais vérifiée.

## Tâche 4 : Vérifier une affaire entière

1. Lancez `verify-case` sur le dossier qui contient `case.json`, avec `--rehash` pour relire chaque fichier
   enregistré :

   ```powershell
   rv-certcheck verify-case cases\CASE-2026-014 --rehash
   ```

2. Lisez la sortie (après la Tâche 2 : l'exécution d'entrée de rv-hashinv et les deux exécutions de rv-certcheck) :

   ```text
   OK  case CASE-2026-014: 8 case-log entries, 13 registered items, 3 runs verified: cases\CASE-2026-014
       outputs: 348 verified of 348 recorded by the runs' audit logs
       re-hashed 13 of 13 registered items: 13 match the registry
       final case-log entry: #8 9f2c…
       note: a case whose logs were all rewritten, or cut at the end with their run folders, cannot be told from an original: compare the final hash with a copy kept elsewhere
   ```

**Ce qu'elle écrit :** rien. Elle lit seulement.

**Comment lire le résultat :** `OK` (code de sortie 0) signifie que le journal de l'affaire, le registre, le journal
d'audit de chaque exécution (de tout outil Rakvor) et les sorties consignées par les exécutions sont intacts. Les
avertissements (par exemple une exécution encore en cours, ou un fichier enregistré inaccessible pour `--rehash`) sont
affichés mais ne font pas échouer la vérification. Un fichier qui diffère du registre est un problème. Un dossier d'exécution que le journal de l'affaire n'annonce pas, ou une exécution terminée
dont la fin y manque, est aussi un problème. Les éléments enregistrés sur un chemin réseau sont nommés, pas ouverts,
sauf si vous ajoutez `--allow-network-paths` : ce chemin a été écrit par la personne qui a créé l'affaire. Ajoutez
`--tsa-ca <fichier de CA>` pour vérifier aussi qui a émis les horodatages ; sans lui, c'est un avertissement. `BROKEN` (code
de sortie 3) liste chaque contrôle en échec. Le code de sortie 1 signifie que le dossier n'est pas un dossier
d'affaire (pas de `case.json`).

## Tâche 5 : Ajouter l'horodatage après un travail hors ligne

1. Hors ligne, lancez l'analyse comme d'habitude, ou avec `--no-timestamp` (ou `RV_NO_TIMESTAMP=1`) pour qu'aucune
   demande ne soit envoyée. Sans `--no-timestamp`, le résumé affiche `timestamp: pending`.

   ```powershell
   rv-certcheck analyze -i evidence\leaf.crt -i evidence\intermediate.crt --anchor anchors\rakvor-lab-root.crt -o offline --no-timestamp
   ```

2. Une fois le réseau revenu, horodatez le dossier des journaux de l'exécution :

   ```powershell
   rv-certcheck timestamp offline\logs\20261126T141705Z-40f951
   ```

3. Lisez le résultat : `OK  timestamp 2026-11-26T14:17:06Z by http://timestamp.digicert.com covers entry #21`.
   Utilisez `--tsa-url` pour choisir une autre autorité et `--actor` pour nommer l'expert dans la nouvelle entrée
   d'audit.
4. Lancez la Tâche 3 sur le même dossier. Elle affiche maintenant la ligne d'horodatage, `TSA signature valid` et ce
   que l'horodatage ancre :

   ```text
   OK  22 entries, chain intact: offline\logs\20261126T141705Z-40f951\audit.jsonl
       timestamp 2026-11-26T14:17:06Z by http://timestamp.digicert.com covers entry #21: TSA signature valid (signer: CN=DigiCert SHA256 RSA4096 Timestamp Responder 2026 1,O=DigiCert\, Inc.,C=US); chain not checked (pass --tsa-ca <CA bundle> to validate it)
       truncation not excluded: the timestamp's authority was not checked against a trusted list (use --tsa-ca)
       outputs: 31 verified of 32 recorded (sha256), 1 skipped
       not re-hashed: logs/timestamp-00021.tsr (RFC 3161 token: checked by the timestamp verification)
   ```

**Ce qu'elle écrit :** `timestamp-<SEQ>.tsr` (le jeton RFC 3161) et `timestamp-<SEQ>.json` dans le dossier des
journaux, et l'entrée `timestamp_obtained` dans `audit.jsonl`.

**Comment lire le résultat :** le code de sortie 0 signifie que l'horodatage a été obtenu et journalisé. Le code de
sortie 1 signifie que l'autorité n'a pas pu être jointe ; rien n'a changé, réessayez plus tard. Le code de sortie 3
signifie que le journal est absent ou rompu ; aucun horodatage n'est ajouté à un journal dont la chaîne est rompue. L'horodatage prouve
quand le journal existait, pas que les éléments de preuve sont authentiques.

## Tâche 6 : Créer un jeu de laboratoire et le vérifier

1. Écrivez un jeu de laboratoire reproductible (la même graine, le même jeu et la même heure de base donnent un jeu
   identique octet pour octet). Les clés de laboratoire sont publiques : ne les utilisez jamais pour quoi que ce soit
   de réel.

   ```powershell
   rv-certcheck lab make --set full --seed 1 --lab-out lab-full-1
   ```

2. Lisez le résultat (premières lignes ; une ligne par cas suit, avec le code d'`openssl verify` et la constatation
   attendue par le cas) :

   ```text
   Lab set 'full' (seed 1, base time 2026-01-01T00:00:00Z) written: 13 cases, 22 files.
     folder:      lab-full-1
     valid-chain                openssl verify  0  expects CERT_CHAIN_VALID
   ```

3. Analysez un cas avec les fichiers, l'ancre, la CRL et l'instant que `lab-full-1\expected_findings.json` liste pour
   lui :

   ```powershell
   rv-certcheck analyze -i lab-full-1\revoked-by-crl\leaf.crt -i lab-full-1\ca\intermediate.crt --anchor lab-full-1\ca\root.crt --crl lab-full-1\ca\intermediate.crl --at 2026-01-01T00:00:00Z --no-timestamp
   ```

4. Vérifiez que le rapport technique liste le code attendu (ici `CERT_REVOKED`, avec `CERT_ISSUED_BY_RAKVOR_INTERNAL` :
   les certificats de laboratoire portent la politique de laboratoire Rakvor). Le résumé est
   `findings: high 1, medium 1, low 0, info 6`.

Options du laboratoire : `--set` (full ou minimal), `--seed` (par défaut 1), `--base-time` (par défaut
`2026-01-01T00:00:00Z`, jamais l'horloge du système), `--lab-out` (un dossier vide ou inexistant), et les options de
toute commande de création : `--out` (où vont le journal d'audit et le rapport de l'exécution, par défaut
`rakvor-out`), `--json` (afficher le résultat en JSON) et `--actor`.

**Ce qu'elle écrit :** le jeu de laboratoire sous `--lab-out` (`ca/`, un dossier par cas, `expected_findings.json`) et
une exécution auditée sous `--out` (`logs/<RUN-ID>/` et `reports/<RUN-ID>/report.json` et `.txt`).

**Comment lire le résultat :** le code de sortie 0 signifie que le jeu a été écrit. Le code de sortie 3 signale un
refus (par exemple un dossier `--lab-out` qui n'est pas vide : rien n'est écrasé). Un jeu de laboratoire est du
matériel de formation et de test : ses résultats disent comment l'outil se comporte sur des cas connus, rien sur des
éléments de preuve réels.

## Autres commandes

| Commande | Ce qu'elle fait |
| --- | --- |
| `rv-certcheck self-test` | Vérifie chaque algorithme d'empreinte avec des valeurs de test publiées. |
| `rv-certcheck pki` | La PKI interne de Rakvor ([company-pki.md](company-pki.md), en anglais) : `rv-certcheck pki init-root`, `rv-certcheck pki import`, `rv-certcheck pki issue`, `rv-certcheck pki revoke`, `rv-certcheck pki crl`, `rv-certcheck pki ocsp-sign`, `rv-certcheck pki show`, `rv-certcheck pki set`, `rv-certcheck pki verify`. Usage interne uniquement. |
| `rv-certcheck csr` | `rv-certcheck csr new` crée une clé et un CSR pour une AC publique ou qualifiée ; `rv-certcheck csr show` affiche un CSR et vérifie son autosignature. |
| `rv-certcheck lab` | `rv-certcheck lab make` (Tâche 6). |
| `rv-certcheck keys` | `rv-certcheck keys match KEY CERT` : cette clé privée appartient-elle à ce certificat (code 0 oui, 3 non) ? |
| `rv-certcheck tokens` | `rv-certcheck tokens list --pkcs11-module LIB` : les jetons PKCS#11 et leurs clés sur cette machine. |
| `rv-certcheck trust-list` | `rv-certcheck trust-list import`, `rv-certcheck trust-list list`, `rv-certcheck trust-list show` : instantanés datés et hachés des listes de confiance de l'UE et de la Colombie, pour `--anchor tl:eu@latest`. |
| `rv-certcheck update-check` | Indique si une version plus récente est publiée. Elle ne fait que prévenir : rien n'est téléchargé. `RV_NO_UPDATE_CHECK=1` la désactive. |
| `rv-certcheck describe --json` | Affiche la description de l'outil pour RV Hub. Elle ne lit et n'écrit rien. |

## Codes de sortie

| Code | Signification | Renvoyé par |
| --- | --- | --- |
| 0 | Terminé ; aucune constatation de gravité élevée (commandes de vérification : tout ce qui est vérifié est intact ; commandes de création : fait). | toutes les commandes |
| 1 | Erreur d'exécution : entrée introuvable, sortie non inscriptible, journal de l'affaire verrouillé, mauvais mot de passe ou PIN, échec du jeton ou cryptographique, TSA injoignable (`timestamp` seulement ; `analyze` affiche `timestamp: pending` et continue), dossier qui n'est pas une affaire, autotest en échec, ou vérification des mises à jour impossible. | `analyze`, `verify-log`, `verify-case`, `timestamp`, `self-test`, `pki`, `csr`, `lab`, `keys`, `tokens`, `trust-list`, `update-check` |
| 2 | Erreur d'utilisation : option inconnue, valeur incorrecte (`--anchor`, `--at`, `--purpose`), plus de deux algorithmes, dossier d'une autre affaire, identifiant d'élément inconnu, sujet vide, profil ou raison inconnus. | toutes les commandes (option inconnue) ; `analyze`, commandes de création |
| 3 | Au moins une constatation de gravité élevée, un journal rompu ou tronqué, un contrôle de l'affaire en échec, une création refusée par une règle de sécurité ou un dossier d'AC qui ne se vérifie pas, une clé qui ne correspond pas (`keys match`), ou (pour `update-check`) une version plus récente. | `analyze`, `verify-log`, `verify-case`, `timestamp`, `pki`, `csr`, `lab`, `keys`, `tokens`, `trust-list`, `update-check` |
| 130 | Annulé avec Ctrl+C : des rapports partiels sont écrits et l'annulation figure dans le journal d'audit. | `analyze` |

## Où vont les sorties

```mermaid
flowchart TB
    OUT["--out (par défaut rakvor-out)"] --> L["logs/&lt;RUN-ID&gt;/<br/>audit.jsonl · audit.log · hashes.csv<br/>environment.json · timestamp-SEQ.tsr/.json"]
    OUT --> R["reports/&lt;RUN-ID&gt;/<br/>statistics.json/.LANG.html/.LANG.pdf<br/>report.json/.txt (commandes de création)"]
    R --> I["items/NNNNN-nom/<br/>chain.json · certificate.txt<br/>technical · summary · custody"]
    CASE["--case-dir AFFAIRE"] --> CJ["case-log.jsonl<br/>(case.json, registre : rv-hashinv)"]
    CASE --> RUN["runs/rv-certcheck/&lt;RUN-ID&gt;/<br/>logs/ + reports/"]
    CR["pki · csr · lab"] --> CA[("dossier --ca (issued.jsonl), --key-file,<br/>--csr-out, --lab-out")]
```

Sans `--case-dir`, chaque exécution crée `logs/<RUN-ID>/` et `reports/<RUN-ID>/` sous `--out` (par défaut
`.\rakvor-out`, relatif au dossier courant). Avec `--case-dir`, ils vont dans `<CASE>/runs/rv-certcheck/<RUN-ID>/`.
Les dossiers d'AC, les fichiers de clé, les CSR et les jeux de laboratoire vont là où vous les nommez. Les instantanés
de listes de confiance vont dans `%LOCALAPPDATA%\Rakvor\rv-certcheck\trust-lists\` (`RV_CERTCHECK_DATA` le remplace).
Gardez le dossier des journaux avec les rapports : c'est la preuve de ce qui a été fait.

## Aide dans l'application

**Mode d'emploi** / **Ouvrir le guide** / **Fermer**

<!-- help:begin (generated from i18n help data: do not edit by hand) -->

### Analyser

Examinez des certificats, des chaînes et les fichiers associés à une date et pour un usage donnés. Les contrôles fournissent des indices selon les paramètres choisis et n'établissent ni l'authenticité ni l'intégrité du contenu.

1. Ajoutez des fichiers ou des dossiers, ou choisissez un dossier d'affaire partagé existant.
2. Choisissez les ancres de confiance, le moment, l'usage et les sources de révocation. Sans ancre, la chaîne ne peut pas être déclarée de confiance par rapport à une racine choisie. Sous Windows en v0.1, laissez Magasin du système décoché. Exportez la racine et ajoutez le fichier comme ancre.
3. Choisissez les algorithmes de hachage et les paramètres des rapports. Vérifiez les options d'horodatage et de signature, puis lancez l'analyse.
4. Sélectionnez un élément et un certificat de sa chaîne pour consulter les détails. Une fois l'analyse terminée, ouvrez le rapport ou le dossier des journaux.

| Champ (tel qu'affiché) | Ce qu'il signifie | Obligatoire ? | Quoi saisir | Invalide si |
| --- | --- | --- | --- | --- |
| **Langue de l'interface** | Change la langue de l'interface et de l'aide. | Facultatif (par défaut : Anglais) | English, Español ou Français. | - |
| **Ajouter des fichiers…** | Ajoute un ou plusieurs fichiers à la liste des éléments à examiner. | Bouton | Sous Windows, sélectionnez les fichiers dans la boîte de dialogue. | - |
| **Ajouter un dossier…** | Ajoute un dossier à la liste des éléments à examiner. | Bouton | Sous Windows, sélectionnez un dossier dans la boîte de dialogue. | - |
| **…ou saisissez / collez un chemin puis Entrée** | Saisissez un chemin pour ajouter un élément à examiner. Il faut au moins un chemin ou un dossier d'affaire pour lancer l'analyse. | Facultatif (par défaut : Vide) | Saisissez le chemin d'un fichier ou dossier, puis appuyez sur Entrée ou cliquez sur Ajouter le chemin. Vous pouvez aussi déposer les fichiers ou dossiers sur la fenêtre. | - |
| **Ajouter le chemin** | Ajoute à la liste le chemin saisi. | Bouton | Cliquez après avoir saisi le chemin d'un fichier ou dossier. | - |
| **x** | Retire un chemin de la liste des éléments à examiner et laisse l'original en place. | Bouton | Cliquez sur x à côté du chemin. | - |
| **Inclure les sous-dossiers** | Inclut les sous-dossiers lors de l'analyse d'un dossier. | Facultatif (par défaut : Activée) | Cochez ou décochez la case. | - |
| **Dossier de l'affaire** | Associe l'analyse à une affaire partagée et fixe l'emplacement des résultats. Sans chemins explicites, l'analyse prend les éléments enregistrés dans l'affaire. | Facultatif (par défaut : Vide lors d'un lancement autonome) | Saisissez ou sélectionnez un dossier d’affaire. RV Hub peut renseigner ce champ. | Vérifiez le chemin. Sans case.json, vous devez fournir une référence pour y créer une affaire. |
| **Parcourir…** | Associe l'analyse à une affaire partagée et fixe l'emplacement des résultats. Sans chemins explicites, l'analyse prend les éléments enregistrés dans l'affaire. | Bouton | Choisissez dans la boîte de dialogue Windows. | Vérifiez le chemin. Sans case.json, vous devez fournir une référence pour y créer une affaire. |
| **Racine Rakvor (fournie)** | Ajoute la racine Rakvor fournie avec l'application comme ancre de confiance. | Facultatif (par défaut : Désactivée) | Cochez la case pour utiliser cette racine lors de la validation des chaînes. | - |
| **Magasin du système** | Lit les racines du système sur les plateformes autres que Windows. | Facultatif (par défaut : Désactivée) | Sous Windows en v0.1, laissez cette case décochée. Exportez la racine et ajoutez le fichier comme ancre. | Sous Windows en v0.1, le logiciel ne lit pas le magasin du système. Si vous le sélectionnez, l'analyse continue sans ancre. Les résultats indiquent ANALYSIS_STEP_FAILED pour les éléments décodés. |
| **…ou un fichier de certificat racine (PEM, DER, PKCS#7)** | Ajoute un fichier de certificats comme source d'ancres de confiance. | Facultatif (par défaut : Aucun fichier) | Saisissez le chemin d'un fichier PEM, DER ou PKCS#7 existant, puis appuyez sur Entrée ou ajoutez le chemin. Vous pouvez aussi parcourir les fichiers. | - |
| **Ajouter le chemin** | Ajoute un fichier de certificats comme source d'ancres de confiance. | Bouton | Ajoutez le chemin saisi. | - |
| **Parcourir…** | Ajoute un fichier de certificats comme source d'ancres de confiance. | Bouton | Choisissez dans la boîte de dialogue Windows. | - |
| **x** | Retire un fichier de certificats des sources d'ancres sélectionnées. | Bouton | Cliquez sur x à côté du fichier. | - |
| **x** | Retire un instantané de liste de confiance des sources d'ancres sélectionnées. | Bouton | Cliquez sur x à côté de l'instantané. | - |
| **Ajouter un instantané de liste de confiance…** | Ajoute un instantané enregistré de liste de confiance comme source d'ancres. | Facultatif (par défaut : Aucun instantané sélectionné) | Choisissez un instantané dès qu'au moins un est disponible. | - |
| **maintenant** | Vérifie les chaînes à l'heure de l'analyse. | Facultatif (par défaut : Maintenant) | Sélectionnez maintenant. | - |
| **date** | Vérifie les chaînes à l'instant indiqué dans le champ de date. | Facultatif (par défaut : Maintenant) | Sélectionnez date. | - |
| **heure de signature** | Utilise l'heure de génération du jeton d'horodatage pour la chaîne du signataire lorsqu'elle est fournie. Ici les certificats ordinaires n'ont pas d'heure de signature et utilisent l'heure de l'analyse. | Facultatif (par défaut : Maintenant) | Sélectionnez heure de signature. | - |
| **2026-06-01** | Fixe la date ou l'heure de référence lorsque le mode Date est sélectionné. | Obligatoire | Saisissez AAAA-MM-JJ (minuit UTC) ou une date et heure RFC 3339, p. ex. 2026-06-01T12:00:00Z. | Obligatoire en mode Date. Une valeur vide ou inconnue est refusée. Les valeurs now et signing-time sont aussi acceptées. |
| **Usage** | Choisit l'usage prévu du certificat à vérifier. | Facultatif (par défaut : any) | Choisissez any, tls-server, tls-client, code-signing, document-signing, email ou timestamping. | - |
| **Fichiers CRL** | Ajoute des listes locales de révocation de certificats aux sources déjà présentes dans les éléments examinés. | Facultatif (par défaut : Aucune CRL supplémentaire) | Saisissez le chemin d'une CRL existante, puis appuyez sur Entrée ou ajoutez le chemin. Vous pouvez aussi parcourir les fichiers. | - |
| **Ajouter le chemin** | Ajoute des listes locales de révocation de certificats aux sources déjà présentes dans les éléments examinés. | Bouton | Ajoutez le chemin saisi. | - |
| **Parcourir…** | Ajoute des listes locales de révocation de certificats aux sources déjà présentes dans les éléments examinés. | Bouton | Choisissez dans la boîte de dialogue Windows. | - |
| **x** | Retire une CRL supplémentaire de la liste. | Bouton | Cliquez sur x à côté de son chemin. | - |
| **Réponses OCSP** | Ajoute des réponses OCSP locales aux sources déjà présentes dans les éléments examinés. | Facultatif (par défaut : Aucune réponse supplémentaire) | Saisissez le chemin d'une réponse OCSP existante, puis appuyez sur Entrée ou ajoutez le chemin. Vous pouvez aussi parcourir les fichiers. | - |
| **Ajouter le chemin** | Ajoute des réponses OCSP locales aux sources déjà présentes dans les éléments examinés. | Bouton | Ajoutez le chemin saisi. | - |
| **Parcourir…** | Ajoute des réponses OCSP locales aux sources déjà présentes dans les éléments examinés. | Bouton | Choisissez dans la boîte de dialogue Windows. | - |
| **x** | Retire une réponse OCSP supplémentaire de la liste. | Bouton | Cliquez sur x à côté de son chemin. | - |
| **Télécharger CRL et OCSP depuis les URL des certificats** | Autorise les requêtes réseau pour les CRL et OCSP à partir des URL des certificats. | Facultatif (par défaut : Désactivée) | Cochez la case pour autoriser les requêtes. Le journal d'audit et chain.json en consignent les détails. | - |
| **Mot de passe PKCS#12** | Déverrouille les éléments PKCS#12 protégés et les clés chiffrées prises en charge. | Facultatif (par défaut : Vide) | Saisissez le mot de passe dans le champ masqué si le fichier en a besoin. | - |
| **3. Algorithmes d'empreinte (1 ou 2)** | Sélectionne les algorithmes utilisés pour calculer les empreintes des fichiers examinés. | Obligatoire | Laissez un ou deux algorithmes cochés. Le dernier algorithme sélectionné ne peut pas être décoché. | SHA-256 au départ. Si aucun choix ne correspond aux algorithmes du registre de l’affaire, l’analyse en ajoute un ou remplace le deuxième choix. |
| **md5** | Inclut cette empreinte pour les fichiers examinés. | Facultatif (par défaut : Désactivé) | Laissez un ou deux algorithmes cochés. Le dernier algorithme sélectionné ne peut pas être décoché. | - |
| **sha1** | Inclut cette empreinte pour les fichiers examinés. | Facultatif (par défaut : Désactivé) | Laissez un ou deux algorithmes cochés. Le dernier algorithme sélectionné ne peut pas être décoché. | - |
| **sha256** | Inclut cette empreinte pour les fichiers examinés. | Facultatif (par défaut : Activé) | Laissez un ou deux algorithmes cochés. Le dernier algorithme sélectionné ne peut pas être décoché. | - |
| **sha512** | Inclut cette empreinte pour les fichiers examinés. | Facultatif (par défaut : Désactivé) | Laissez un ou deux algorithmes cochés. Le dernier algorithme sélectionné ne peut pas être décoché. | - |
| **sha3-256** | Inclut cette empreinte pour les fichiers examinés. | Facultatif (par défaut : Désactivé) | Laissez un ou deux algorithmes cochés. Le dernier algorithme sélectionné ne peut pas être décoché. | - |
| **blake3** | Inclut cette empreinte pour les fichiers examinés. | Facultatif (par défaut : Désactivé) | Laissez un ou deux algorithmes cochés. Le dernier algorithme sélectionné ne peut pas être décoché. | - |
| **Langue des rapports** | Définit la langue des rapports indépendamment de celle de l'interface. | Facultatif (par défaut : La langue de l'interface) | Choisissez l'anglais, l'espagnol, le français ou les trois. | - |
| **Dossier de sortie** | Définit le dossier parent des journaux et rapports d'une analyse autonome. En mode affaire, le dossier d'affaire détermine le chemin. | Obligatoire | Saisissez ou sélectionnez un dossier accessible en écriture. Valeur initiale : rakvor-out. | Sans dossier d'affaire, un chemin vide désactive le démarrage. Un dossier situé dans un dossier de preuves est refusé avant toute écriture. Avec un dossier d'affaire, le champ est verrouillé. |
| **Parcourir…** | Définit le dossier parent des journaux et rapports d'une analyse autonome. En mode affaire, le dossier d'affaire détermine le chemin. | Bouton | Choisissez dans la boîte de dialogue Windows. | - |
| **Expert** | Identifie la personne chargée de l'examen dans les rapports et le journal d'audit. | Facultatif (par défaut : Le nom d'utilisateur du système d'exploitation) | Saisissez un nom ou un identifiant. | - |
| **Référence du dossier** | Ajoute une référence d'affaire à l'analyse. | Facultatif (par défaut : Vide. Une affaire existante fournit sa référence) | Pour une affaire existante, laissez le champ vide ou saisissez la référence exacte. | Si le dossier ne contient pas case.json, la référence est obligatoire. L’analyse crée alors une affaire dans ce dossier. |
| **Fiche de possession** | Choisit la fiche de traçabilité pour les analyses hors affaire et les nouvelles affaires. Une affaire existante conserve sa juridiction. | Facultatif (par défaut : Colombie) | Choisissez la Colombie ou la France. | - |
| **Horodatage de confiance** | Contacte le serveur de l'adresse de la TSA ; seule une empreinte est envoyée. Demande un horodatage RFC 3161 pour l'empreinte en tête de la chaîne d'audit. Cette option peut utiliser le réseau indépendamment des contrôles de révocation en ligne. | Facultatif (par défaut : Activée) | Décochez la case pour ignorer la demande. | - |
| **Adresse de la TSA** | Définit l'adresse de l'autorité d'horodatage lorsque l'option est activée. | Facultatif (par défaut : http://timestamp.digicert.com) | Saisissez l'adresse HTTP ou HTTPS d'une autorité d'horodatage. Si l'horodatage est coché, une adresse vide désactive le démarrage. Si la requête échoue, elle est consignée comme en attente. | - |
| **Certificat de signature (.p12/.pfx)** | La signature des PDF exige un fichier PKCS#12 contenant un certificat et une clé privée RSA. | Facultatif (par défaut : Vide. Aucune signature de PDF demandée) | Saisissez le chemin d'un fichier .p12 ou .pfx existant ou parcourez les dossiers. | Une clé non prise en charge ou un mot de passe incorrect arrête l'analyse avant le traitement des éléments de preuve. |
| **Parcourir…** | La signature des PDF exige un fichier PKCS#12 contenant un certificat et une clé privée RSA. | Bouton | Choisissez un fichier .p12 ou .pfx. | Une clé non prise en charge ou un mot de passe incorrect arrête l'analyse avant le traitement des éléments de preuve. |
| **Mot de passe du certificat** | Déverrouille le fichier PKCS#12 contenant la clé privée RSA pour signer les PDF. | Facultatif (par défaut : Vide) | Saisissez le mot de passe dans le champ masqué si le fichier de signature en a besoin. | Une clé non prise en charge ou un mot de passe incorrect arrête l'analyse avant le traitement des éléments de preuve. |
| **Lancer l'analyse** | Lance l'analyse. Le bouton est désactivé si aucun chemin ni dossier d'affaire n'est indiqué, ou si le dossier de sortie est vide en mode autonome. | Bouton | Cliquez après avoir configuré l'analyse. Le formulaire vérifie les paramètres avant le lancement. | - |
| **Annuler** | Demande un arrêt entre les fichiers ou pendant le calcul des empreintes, après un bloc. Des rapports partiels peuvent être écrits. Les étapes suivantes de production des rapports ne vérifient pas la demande d'arrêt. | Bouton | Cliquez pendant l'analyse. | - |
| **ID des éléments** | Affiche les identifiants disponibles des éléments de l'affaire et les résultats du registre. La comparaison exige une empreinte calculée, une entrée correspondante et un algorithme commun. | Bouton | Cliquez sur le titre pour développer ou replier la liste. | - |
| **Ouvrir le rapport** | Ouvre la page HTML des statistiques de l'analyse. | Bouton | Cliquez lorsqu'un résultat est disponible. | - |
| **Ouvrir le dossier des journaux** | Ouvre le dossier des journaux de l'analyse. | Bouton | Cliquez lorsqu'un résultat est disponible. | - |
| **Avertissements** | Affiche les avertissements recueillis pendant l'analyse. Le nombre de liens et d’entrées spéciales ignorés figure ici. Consultez chaque chemin dans les entrées input_entry_skipped du journal. | Bouton | Cliquez sur le titre pour replier ou déplier la liste lorsque des avertissements sont présents. | - |
| **Élément** | Affiche les détails de chaîne disponibles pour un élément analysé. | Bouton | Cliquez sur un nom de fichier dans le tableau des résultats. | - |
| **Chaîne** | Affiche les champs du certificat d'un noeud de la chaîne sélectionnée. | Bouton | Cliquez sur le sujet du certificat dans la vue de chaîne. | - |
| **certificate.txt** | Affiche, lorsqu'il est disponible, le texte du certificat produit par OpenSSL pour l'élément sélectionné. | Bouton | Cliquez sur certificate.txt pour développer ou replier l'aperçu. | - |

Ce qu'il écrit et affiche:

- Une analyse autonome écrit les statistiques et les rapports par élément dans &lt;sortie&gt;/reports/&lt;RUN-ID&gt;/, et le journal d'audit audit.jsonl, révélateur de modification, ainsi que les fichiers associés dans &lt;sortie&gt;/logs/&lt;RUN-ID&gt;/.
- En mode affaire, reports/ et logs/ sont placés sous &lt;affaire&gt;/runs/rv-certcheck/&lt;RUN-ID&gt;/ et une entrée est ajoutée à case-log.jsonl.
- Les résultats montrent les constats, les contrôles de chaîne et les motifs OpenSSL selon les ancres, le moment et l'usage configurés. Une empreinte concordante compare les octets à une référence enregistrée. Elle n'établit ni leur origine ni la véracité de leur contenu.
- L'audit consigne les empreintes de environment.json, hashes.csv, des rapports produits par élément (custody, technical, summary), des rapports statistics et, le cas échéant, de chain.json et certificate.txt dans items/&lt;élément&gt;/. Ouvrez statistics.&lt;lang&gt;.html pour voir la synthèse.
- Les requêtes de révocation et d'horodatage sont indépendantes. Définissez RV_NO_UPDATE_CHECK=1 avant le lancement pour éviter la recherche de mises à jour.
- Exécutez verify-log séparément sur audit.jsonl. Un succès indique qu'aucune entrée modifiée, supprimée ou réordonnée n'a été détectée. Détecter une troncature ou une réécriture complète exige un ancrage externe. La copie lisible audit.log n'est pas vérifiée.

### Créer

Gérez une autorité de certification (AC) interne, générez une demande de certificat ou créez du matériel de laboratoire reproductible. Le journal de chaque opération décrit les actions de l'application.

1. Pour Émettre, Révoquer et CRL, ouvrez d'abord l'AC concernée. Vous pouvez aussi ouvrir ou vérifier une AC séparément.
2. Indiquez le dossier d'exécution. Pour utiliser un jeton matériel, saisissez le module PKCS#11 et listez les jetons disponibles, ou indiquez le module et le numéro de série dans l'assistant. Après avoir changé le chemin du module, listez à nouveau les jetons avant de saisir un code PIN.
3. Le passage à une CSR conserve les saisies précédentes. Vérifiez le sujet et les SAN avant l'émission. Chaque champ vide reprend la valeur de la CSR. Chaque champ rempli la remplace.
4. Un certificat tls-server exige au moins un SAN de type DNS ou IP, avec ou sans CSR.
5. Choisissez un assistant, remplissez les champs de l'opération et cliquez sur Exécuter. Saisissez les mots de passe et codes PIN uniquement dans les champs masqués.
6. Lisez le résumé de l'opération, puis ouvrez les fichiers, le rapport ou les journaux disponibles à l'aide des boutons.

| Champ (tel qu'affiché) | Ce qu'il signifie | Obligatoire ? | Quoi saisir | Invalide si |
| --- | --- | --- | --- | --- |
| **Dossier de l'AC** | Désigne le dossier de l'autorité de certification (AC) à ouvrir ou à vérifier. | Obligatoire | Saisissez ou sélectionnez son chemin. Émettre, Révoquer et CRL utilisent l'AC déjà ouverte. | Pour ouvrir ou vérifier, indiquez le chemin d'un dossier d'AC lisible par l'application. |
| **Parcourir…** | Désigne le dossier de l'autorité de certification (AC) à ouvrir ou à vérifier. | Bouton | Choisissez dans la boîte de dialogue Windows. | - |
| **Ouvrir (pki show)** | Ouvre le dossier d'AC indiqué et affiche ses métadonnées et les certificats émis. | Bouton | Cliquez après avoir indiqué un dossier d'AC et un dossier d'exécution. Le bouton est désactivé pendant une opération. | - |
| **Vérifier (pki verify)** | Contrôle la chaîne d'empreintes du journal d'émission de l'AC et les fichiers enregistrés qu'elle couvre. Le résultat porte uniquement sur ces contrôles. Ouvrir ou modifier l’AC efface le résultat. Vérifiez à nouveau après chaque modification. | Bouton | Cliquez après avoir indiqué un dossier d'AC et un dossier d'exécution. Le bouton est désactivé pendant une opération. | - |
| **Dossier des exécutions (journaux et rapports)** | Définit la destination des journaux et rapports des opérations, y compris les imports depuis Listes de confiance. | Obligatoire | Saisissez ou sélectionnez un dossier accessible en écriture. | Un chemin vide est refusé. Valeur initiale : rakvor-out. |
| **Parcourir…** | Définit la destination des journaux et rapports des opérations, y compris les imports depuis Listes de confiance. | Bouton | Choisissez dans la boîte de dialogue Windows. | - |
| **Module PKCS#11, ex. C:\Program Files\Yubico\Yubico PIV Tool\bin\libykcs11.dll** | Définit le chemin du module PKCS#11 pour lister et choisir les jetons. Changer le chemin efface la liste et conserve les données de l'assistant. | Obligatoire | Saisissez le chemin d'une bibliothèque PKCS#11, par exemple un fichier .dll sous Windows. Après avoir changé le chemin du module, listez à nouveau les jetons avant de saisir un code PIN. | Obligatoire pour lister les jetons. Le chemin doit désigner un module PKCS#11 qui peut être chargé. |
| **Lister les jetons** | Liste les emplacements et les numéros de série des jetons sans demander de code PIN. Une nouvelle recherche efface la liste précédente, même si la recherche échoue. | Bouton | Cliquez après avoir saisi le chemin du module PKCS#11. Le bouton est désactivé pendant une opération. Après avoir changé le chemin du module, listez à nouveau les jetons avant de saisir un code PIN. | - |
| **Nouvelle racine** | Ouvre l'assistant de création d'une AC racine interne et de sa clé. | Bouton | Sélectionnez ce bouton pour afficher le formulaire. | - |
| **Importer une AC existante** | Ouvre l'assistant pour gérer localement un certificat d'AC existant et sa clé correspondante. | Bouton | Sélectionnez ce bouton pour afficher le formulaire. | - |
| **Émettre** | Ouvre l'assistant d'émission d'un certificat par l'AC ouverte. | Bouton | Ouvrez une AC existante ou créez-en une avant d'exécuter cet assistant. | - |
| **Révoquer** | Ouvre l'assistant pour consigner la révocation d'un certificat émis par l'AC ouverte. | Bouton | Ouvrez l'AC émettrice avant d'exécuter cet assistant. | - |
| **CRL** | Ouvre l'assistant de signature d'une liste de révocation par l'AC ouverte. | Bouton | Ouvrez l'AC émettrice avant d'exécuter cet assistant. | - |
| **CSR** | Ouvre l'assistant pour générer une clé et une demande de signature de certificat PKCS#10. | Bouton | Sélectionnez ce bouton pour afficher le formulaire. | - |
| **Jeu de laboratoire** | Ouvre l'assistant pour générer du matériel de test reproductible. Les clés de laboratoire sont publiques et réservées aux tests. | Bouton | Sélectionnez ce bouton pour afficher le formulaire. | - |
| **Nouveau dossier d'AC** | Définit la destination pour Nouvelle racine ou Importer une AC existante. | Obligatoire | Saisissez le chemin d'un dossier d'AC nouveau ou vide. | Un chemin vide ou une destination contenant déjà des fichiers est refusé. |
| **Id. de l'AC** | Identifie l'AC à créer ou à importer. | Obligatoire | Saisissez un identifiant, p. ex. lab-issuing-2026. | Obligatoire pour créer une racine ou importer une AC existante. Une valeur vide est refusée. |
| **Sujet** | Définit le nom distinctif d'une racine, d'une CSR ou d'un certificat. Lors de l'émission à partir d'une CSR, laissez ce champ vide pour conserver son sujet. Toute saisie remplace le sujet entier. | Obligatoire | Séparez les paires ATTRIBUT=valeur par des virgules, p. ex. C=CO,O=Example,CN=Lab CA. | Obligatoire pour créer une racine, créer une CSR ou émettre sans CSR. Les attributs du nom distinctif doivent être valides. |
| **Type de clé** | Choisit l'algorithme et la taille ou la courbe d'une nouvelle clé. Le profil examiner exige RSA. | Facultatif (par défaut : rsa-4096 pour une nouvelle racine et rsa-3072 pour une CSR. Dans Émettre : p-384 pour intermediate, p-256 pour tsa et tls-server, rsa-3072 pour code-signing et examiner) | Choisissez un type pris en charge. Si vous utilisez un jeton, il doit le prendre en charge. | - |
| **Validité (jours)** | Définit la durée de validité demandée pour une nouvelle racine ou un certificat émis. | Obligatoire | Saisissez un nombre entier positif de jours. | Une valeur vide, nulle ou non entière est refusée. Valeurs initiales : 7300 pour une nouvelle racine et 825 pour une émission. |
| **fichier chiffré** | Permet de choisir entre un fichier chiffré et un jeton PKCS#11 pour la clé. Le profil examiner utilise toujours un fichier. | Facultatif (par défaut : Fichier chiffré) | Sélectionnez fichier chiffré. | - |
| **jeton** | Permet de choisir entre un fichier chiffré et un jeton PKCS#11 pour la clé. Le profil examiner utilise toujours un fichier. | Facultatif (par défaut : Fichier chiffré) | Sélectionnez jeton. | - |
| **Fichier de clé** | Définit la destination de la nouvelle clé chiffrée. | Facultatif (par défaut : Nouvelle racine : keys/&lt;ID-AC&gt;.key.p8 dans le dossier d'AC. Émission : un nom disponible dans subjects/ de l'AC. CSR : le chemin de la demande avec l'extension key.p8) | Pour une nouvelle clé, saisissez un chemin vers un fichier qui n'existe pas encore ou laissez le champ vide. | - |
| **Mot de passe de la clé** | Protège un nouveau fichier de clé chiffré. | Obligatoire | Saisissez le mot de passe dans le champ masqué. Une nouvelle clé exige un mot de passe non vide et sa confirmation. | Un mot de passe vide est refusé pour une nouvelle clé. |
| **Confirmer** | Confirme le mot de passe d'une nouvelle clé enregistrée dans un fichier ou du conteneur PKCS#12 du profil examiner. | Obligatoire | Saisissez à nouveau le mot de passe correspondant dans le champ masqué. | Les deux saisies doivent correspondre. |
| **Module PKCS#11** | Désigne la bibliothèque PKCS#11 de la clé sur jeton utilisée par cet assistant. | Obligatoire | Saisissez un chemin ou choisissez un jeton pour copier son numéro de série et le chemin du module qui l'a détecté. Changer le module efface le numéro choisi et le PIN. | Le mode jeton exige un module qui peut être chargé et un numéro de série. |
| **Numéro du jeton** | Identifie le jeton matériel destiné à la clé. | Obligatoire | Saisissez le numéro de série du jeton ou sélectionnez-le dans la liste. | En mode jeton, un numéro vide est refusé et le jeton doit être accessible au module. |
| **choisir…** | Copie dans l'assistant le numéro de série et le chemin du module qui a détecté le jeton. | Facultatif (par défaut : Aucune sélection) | Sélectionnez un numéro de série après avoir listé les jetons. Après avoir changé le chemin du module, listez à nouveau les jetons avant de saisir un code PIN. | - |
| **Libellé de la clé** | Donne un libellé à une nouvelle clé sur jeton ou consigne un libellé facultatif pour une clé importée. | Facultatif (par défaut : La nouvelle racine utilise l’identifiant de l’AC suivi du suffixe ci-dessous. Émettre utilise le profil et CSR utilise csr-key. L’importation laisse le champ vide) | Saisissez un libellé descriptif. | Pour une racine, le libellé de la clé du jeton se termine toujours par " [root, --confirm-root]", même si vous le personnalisez. |
| **PIN du jeton** | Déverrouille le jeton pour une opération sur une clé. | Obligatoire | Saisissez le code PIN du jeton dans le champ masqué. Changer le module ou le numéro l'efface. | Une nouvelle clé sur jeton exige un code PIN non vide. |
| **Je confirme : créer la clé RACINE sur ce jeton (--confirm-root)** | Confirme la création d'une nouvelle clé racine sur le jeton sélectionné. | Obligatoire | Cochez la case uniquement pour le jeton destiné à la racine. | Sans confirmation, la création de la racine sur jeton est refusée. Case décochée au départ. |
| **Certificat de l'AC** | Identifie le certificat d'AC existant à enregistrer dans le nouveau dossier. | Obligatoire | Saisissez le chemin du certificat, p. ex. issuing.crt. | Le certificat doit être lisible, satisfaire aux exigences d’une AC et correspondre à la clé publique. |
| **Fichier de clé** | Localise la clé privée existante pour importer l'AC. | Obligatoire | la clé chiffrée existante (.p8 ou .pfx) | L'import exige un fichier de clé correspondant. |
| **Mot de passe de la clé** | Déverrouille la clé d'AC importée. PKCS#8 chiffré exige un mot de passe non vide. PKCS#12 accepte un mot de passe vide uniquement s'il ouvre le fichier. | Facultatif (par défaut : Vide) | Saisissez le mot de passe de la clé existante dans le champ masqué. | Même après une importation réussie, Émettre et CRL refusent un mot de passe vide. Pour signer, protégez la clé par un mot de passe non vide avant l’importation. |
| **Id. de clé (CKA_ID, hex)** | L’importation compare le certificat à la clé publique du jeton associée à ce CKA_ID. | Obligatoire | Saisissez son CKA_ID PKCS#11 en hexadécimal. | L’importation ne vérifie ni la disponibilité de la clé privée ni sa capacité à signer. |
| **PIN du jeton** | Un champ vide envoie un PIN vide. La politique du jeton détermine si ce PIN est accepté. | Facultatif (par défaut : Vide) | Saisissez le code PIN du jeton dans le champ masqué. Changer le module ou le numéro l'efface. | Une session déjà authentifiée peut éviter la vérification du PIN. Ne tentez pas de le deviner. |
| **Profil** | Choisit le profil d'émission. L'AC ouverte doit l'autoriser. Le profil client-internal est désactivé dans l'attente d'une CP/CPS. | Facultatif (par défaut : examiner) | Choisissez un profil actif. Changer de profil réinitialise le type de clé. | - |
| **SAN** | Définit les noms alternatifs du sujet. Lors de l'émission à partir d'une CSR, laissez ce champ vide pour conserver ses SAN. Toute saisie remplace la liste entière. | Facultatif (par défaut : Aucun SAN saisi dans le formulaire) | Saisissez des valeurs préfixées par dns:, ip:, email: ou uri:, séparées par des virgules ou des espaces, p. ex. dns:host.example.org. | Un certificat tls-server exige au moins un SAN de type DNS ou IP, avec ou sans CSR. |
| **SAN** | Définit les noms alternatifs du sujet pour le certificat du serveur. | Obligatoire | Saisissez des valeurs préfixées par dns:, ip:, email: ou uri:, séparées par des virgules ou des espaces, p. ex. dns:host.example.org. | Un certificat tls-server exige au moins un SAN de type DNS ou IP, avec ou sans CSR. |
| **Depuis un CSR** | Utilise une demande existante pour émettre un certificat. Le profil examiner crée toujours une nouvelle clé dans un fichier. | Facultatif (par défaut : Désactivée) | Cochez la case pour saisir le chemin de la CSR. Les saisies précédentes restent en place. Vérifiez le sujet et les SAN avant l'émission. | Un champ sujet ou SAN vide reprend la valeur correspondante de la CSR. Un champ rempli la remplace. |
| **Sujet** | Laissez ce champ vide pour conserver le sujet de la CSR. Toute saisie remplace le sujet entier. | Facultatif (par défaut : Vide) | Séparez les paires ATTRIBUT=valeur par des virgules, p. ex. C=CO,O=Example,CN=Lab CA. | - |
| **request.csr** | Identifie la demande existante lors d'une émission à partir d'une CSR. | Obligatoire | Saisissez le chemin de la demande PKCS#10 lorsque la case est cochée. | La demande doit être lisible et satisfaire aux contrôles de l'AC émettrice. |
| **Mot de passe ou PIN de la clé de l'AC** | Déverrouille la clé de signature de l'AC ouverte pour émettre un certificat ou produire une CRL. | Obligatoire | Saisissez le mot de passe de la clé d'AC ou le code PIN du jeton dans le champ masqué. Changer le dossier d'AC l'efface. | Émettre et CRL refusent un champ vide. La politique du jeton régit l’accès. Une session authentifiée peut éviter la vérification du PIN. Ne tentez pas de le deviner. |
| **Mot de passe du .p12** | Protège le conteneur PKCS#12 produit pour le profil examiner. | Obligatoire | Saisissez et confirmez le mot de passe dans les champs masqués. | Le profil examiner exige un mot de passe non vide et une confirmation identique. |
| **Certificat** | Identifie le certificat émis dont la révocation sera consignée. | Obligatoire | Choisissez un certificat émis et encore non révoqué dans la liste de l'AC ouverte. | Sélectionnez un numéro de série émis qui n'a pas déjà été révoqué. |
| **Motif** | Consigne le motif de révocation dans le journal de l'AC. | Facultatif (par défaut : unspecified) | Choisissez un motif dans la liste. | - |
| **Révoqué le** | Fixe la date et l'heure d'effet de la révocation enregistrée par l'AC. | Facultatif (par défaut : Heure actuelle si le champ reste vide) | Saisissez une date (AAAA-MM-JJ) ou une date et heure RFC 3339, p. ex. 2026-06-01T12:00:00Z. | - |
| **Prochaine mise à jour dans (jours)** | Fixe le nombre de jours avant la prochaine mise à jour de la CRL. | Obligatoire | Saisissez un nombre entier positif de jours. | Une valeur vide, nulle ou non entière est refusée. Valeur initiale : 30. |
| **Fichier CSR à écrire** | Définit le chemin de la nouvelle demande de signature de certificat. | Obligatoire | Saisissez un chemin de sortie, p. ex. host.csr. | Indiquez un chemin de sortie non vide vers un fichier qui n'existe pas encore. |
| **Jeu** | Sélectionne le jeu de cas de laboratoire à générer. | Facultatif (par défaut : full) | Choisissez full ou minimal. | - |
| **Graine** | Définit la graine permettant de reproduire le matériel de laboratoire. | Obligatoire | Saisissez un entier positif ou nul. | Une valeur vide ou en dehors de la plage des entiers non signés sur 64 bits est refusée. Valeur initiale : 1. |
| **Heure de base** | Fixe la date et l'heure de référence des dates du jeu de laboratoire. | Facultatif (par défaut : 2026-01-01T00:00:00Z, également utilisé si le champ reste vide) | Saisissez une date et heure au format RFC 3339. | - |
| **Dossier (vide ou inexistant)** | Définit le dossier des fichiers de laboratoire et des constats attendus. | Obligatoire | Saisissez le dossier de destination, p. ex. lab-full-1. | Indiquez un chemin non vide vers un dossier nouveau ou vide. |
| **Exécuter** | Vérifie les données de l'assistant actif et lance l'opération. Le bouton est désactivé pendant une autre opération. | Bouton | Remplissez le formulaire et indiquez le dossier d'exécution. Pour Émettre, Révoquer ou CRL, ouvrez d'abord l'AC. | - |
| **Ouvrir le dossier** | Ouvre le dossier de résultats indiqué par l'opération, s'il est disponible. | Bouton | Cliquez lorsque l'opération fournit un dossier. | - |
| **Ouvrir le rapport** | Ouvre le fichier report.txt de l'opération. | Bouton | Cliquez lorsque l'opération dispose d'un dossier de rapports. | - |
| **Ouvrir le dossier des journaux** | Ouvre le dossier des journaux de l'opération. | Bouton | Cliquez lorsque l'opération dispose d'un dossier de journaux. | - |

Ce qu'il écrit et affiche:

- Les opérations écrivent report.json et report.txt dans &lt;exécutions&gt;/reports/&lt;RUN-ID&gt;/ et le journal d'audit audit.jsonl, révélateur de modification, dans &lt;exécutions&gt;/logs/&lt;RUN-ID&gt;/.
- La création d'une racine et l'import d'une AC enregistrent les métadonnées de l'AC, son certificat public et issued.jsonl dans le dossier d'AC choisi. Une émission écrit les certificats dans certs/ et consigne l'émission dans issued.jsonl. Le profil examiner écrit &lt;série&gt;.p12 à côté du nouveau fichier de clé (par défaut dans subjects/).
- La révocation est consignée dans issued.jsonl. CRL écrit crl/&lt;numéro&gt;.crl et crl/latest.crl. Les nouvelles clés sont écrites dans le fichier choisi ou par défaut, ou créées sur le jeton sélectionné.
- L'assistant CSR écrit la demande dans le fichier choisi. Le jeu de laboratoire écrit les fichiers de test et expected_findings.json dans le dossier choisi. Les clés de laboratoire sont publiques.
- L'audit consigne le SHA-256 de environment.json et de chaque rapport écrit. Selon l'opération, file_written consigne les empreintes disponibles de ca.json, des certificats d'AC et des certificats émis, des nouveaux fichiers de clé chiffrés, du PKCS#12 de l'examinateur, des deux fichiers CRL, de la CSR ou de expected_findings.json.
- Exécutez verify-log séparément sur audit.jsonl. Un succès indique qu'aucune entrée modifiée, supprimée ou réordonnée n'a été détectée. Détecter une troncature ou une réécriture complète exige un ancrage externe. La copie lisible audit.log n'est pas vérifiée.

### Listes de confiance

Importez et consultez des instantanés locaux de listes de confiance. L'inventaire enregistre les informations de provenance et une empreinte SHA-256. Il n'authentifie pas l'éditeur de la liste et n'établit pas qu'un service est actuellement digne de confiance.

1. Choisissez le dossier des instantanés et actualisez la liste si nécessaire.
2. Choisissez le XML de l'UE ou le CSV colombien, sélectionnez le fichier local et cliquez sur Importer.
3. Cliquez sur l'identifiant de l'instantané pour consulter ses métadonnées et ses services. Utilisez le filtre pour restreindre les résultats.
4. Cochez la case d'ancre pour utiliser l'instantané comme source d'ancres dans Analyser.

| Champ (tel qu'affiché) | Ce qu'il signifie | Obligatoire ? | Quoi saisir | Invalide si |
| --- | --- | --- | --- | --- |
| **Dossier des instantanés** | Définit le dossier de lecture et d'écriture des instantanés de listes de confiance. | Facultatif (par défaut : Sous Windows, %LOCALAPPDATA%/Rakvor/rv-certcheck/trust-lists. RV_CERTCHECK_DATA permet de changer le dossier de base) | Saisissez un chemin de dossier. Quitter le champ actualise la liste. | - |
| **Actualiser** | Recharge les instantanés du dossier indiqué. | Bouton | Cliquez après avoir changé le chemin ou le contenu du dossier. | - |
| **UE (LOTL / TL XML)** | Sélectionne le format XML des listes de confiance de l'UE pour l'import. | Facultatif (par défaut : Sélectionnée) | Choisissez cette option pour une LOTL de l'UE ou une TL nationale au format XML ETSI TS 119 612. | - |
| **Colombie (CSV vérifié)** | Sélectionne le format CSV colombien préparé pour l'application. | Facultatif (par défaut : Non sélectionnée) | Choisissez cette option pour un CSV au format colombien de l'application. Le guide de la ligne de commande indique les colonnes. | - |
| **fichier XML ou CSV** | Désigne la liste de confiance locale à importer. | Obligatoire | Saisissez ou sélectionnez le chemin du fichier XML ou CSV correspondant au format choisi. | Le fichier doit exister et pouvoir être lu dans le format sélectionné. |
| **Parcourir…** | Désigne la liste de confiance locale à importer. | Bouton | Choisissez dans la boîte de dialogue Windows. | - |
| **Importer** | Importe un instantané daté et consigne le SHA-256 du fichier source. La signature XAdES de la liste reste non vérifiée. | Bouton | Choisissez le type et le fichier, puis vérifiez le dossier d'exécution dans Créer. L'import est désactivé pendant une opération. | - |
| **Instantané** | Charge un instantané enregistré et affiche ses métadonnées et ses services. | Bouton | Cliquez sur l'identifiant d'un instantané. L'application compare les données enregistrées à leur SHA-256 consigné. | - |
| **ancre** | Ajoute ou retire cet instantané comme source d'ancres de confiance pour Analyser. | Facultatif (par défaut : Désactivée tant que l'instantané n'est pas sélectionné ici ou dans Analyser) | Cochez ou décochez la case dans la ligne de l'instantané. | - |
| **Filtrer** | Restreint les services affichés pour l'instantané sélectionné. | Facultatif (par défaut : Vide. Tous les services sont affichés) | Saisissez une partie du nom, du prestataire, du type, du pays ou du statut. La recherche ignore la casse. | - |

Ce qu'il écrit et affiche:

- L'import écrit &lt;dossier des instantanés&gt;/&lt;eu ou co&gt;/&lt;ID&gt;.json et son fichier associé .json.sha256. L'instantané enregistre le SHA-256 du fichier source ainsi que la date et l'heure de l'import.
- L'import écrit aussi report.json, report.txt et le journal d'audit audit.jsonl, révélateur de modification, dans reports/&lt;RUN-ID&gt;/ et logs/&lt;RUN-ID&gt;/ sous le dossier d'exécution de Créer.
- La vue de l'instantané affiche les données de services enregistrées et l'état de la signature. L'import ne vérifie pas XAdES.
- L'audit consigne le SHA-256 de environment.json, de chaque rapport écrit et du JSON de l'instantané si son empreinte peut être calculée.
- Exécutez verify-log séparément sur audit.jsonl. Un succès indique qu'aucune entrée modifiée, supprimée ou réordonnée n'a été détectée. Détecter une troncature ou une réécriture complète exige un ancrage externe. La copie lisible audit.log n'est pas vérifiée.

Les éléments de preuve ne sont jamais modifiés : les outils Rakvor les lisent seulement. Chaque résultat est un signal, pas un verdict : il dit ce qui a été observé, pas ce que cela prouve.
<!-- help:end -->
