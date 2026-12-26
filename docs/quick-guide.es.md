> La versión de referencia es la inglesa ([quick-guide.md](quick-guide.md)); esta traducción la sigue.

# Guía rápida

RV CertCheck examina certificados y otra evidencia criptográfica: certificados X.509 y paquetes PEM, PKCS#7, PKCS#12,
CRL, respuestas OCSP, tokens de sello de tiempo RFC 3161, claves privadas y CSR. Lee cada evidencia que se le entrega
(un archivo, una carpeta o una lista de archivos) sin cambiarla, calcula su hash, la reconoce por su contenido, y
construye y comprueba cada cadena de certificados con OpenSSL 3 en el instante (`--at`) y para el propósito
(`--purpose`) que usted elige, frente a las anclas de confianza que usted elige (`--anchor`), con los datos de
revocación que usted entrega. Escribe informes para el perito y para el cliente, y registra cada acción en un log de
auditoría encadenado por hashes. Sus hallazgos son **señales, no veredictos**: cada uno dice lo que muestra y lo que no
demuestra. Una cadena válida no prueba que el titular firmó un documento ni que el ancla merece confianza, y una cadena
inválida o no confiable no prueba que un certificado sea falso. La misma herramienta crea también los certificados
internos de Rakvor (solo uso interno), CSR y conjuntos de laboratorio reproducibles. Esta página cubre las seis tareas
habituales. La guía completa es [usage.es.md](usage.es.md), y todas las opciones están en [usage-cli.md](usage-cli.md)
(en inglés).

```mermaid
flowchart LR
    E[/"Certificados, CRL, OCSP,<br/>tokens, claves, CSR"/] --> A["1 · analyze --anchor --at"]
    E --> AC["2 · analyze --case-dir"]
    A --> O[("rakvor-out/<br/>logs + informes + chain.json")]
    AC --> C[("Carpeta del caso<br/>registro + log del caso + ejecuciones")]
    O --> VL["3 · verify-log"]
    C --> VC["4 · verify-case"]
    O -. "ejecución sin red" .-> TS["5 · timestamp"]
    TS --> VL
    L["6 · lab make"] --> LS[("conjunto de laboratorio +<br/>expected_findings.json")]
    LS --> A
```

## Dos formas de usarlo

| Modo | Programa | Cuándo usarlo |
| --- | --- | --- |
| Aplicación de escritorio (GUI) | `rv-certcheck-gui.exe` (menú Inicio: *RV CertCheck*) | Windows 10/11. Tres pestañas: **Analizar** (elija la evidencia y las comprobaciones, pulse **Iniciar revisión** y luego lea cada cadena), **Crear** (la PKI interna, CSR, conjuntos de laboratorio) y **Listas de confianza**. |
| Línea de comandos (CLI) | `rv-certcheck.exe` | Scripts, lotes, los comandos de verificación (`verify-log`, `verify-case`, `timestamp`) y cada comando de creación (`pki`, `csr`, `lab`, `keys`, `tokens`, `trust-list`). |

Ambos usan el mismo motor. Con la misma evidencia y las mismas opciones dan los mismos hashes y hallazgos, y ambos
escriben los mismos archivos.

## Aplicación de escritorio: qué hace cada botón

No se escribe nada en el disco hasta que empieza una ejecución o una operación. Cada cambio que haga antes se guarda en
memoria y se escribe en el log de auditoría de esa ejecución como una entrada `ui_*`. Las contraseñas y los PIN se
escriben solo en campos enmascarados y nunca se escriben en ningún sitio.

| Botón o casilla | Qué hace | Qué escribe |
| --- | --- | --- |
| **Agregar archivos…** (Analizar) | Abre el selector de archivos de Windows y agrega los archivos elegidos a la lista de evidencia. | `ui_input_added` (una por archivo) |
| **Agregar carpeta…** (Analizar) | Agrega una carpeta completa. | `ui_input_added` |
| **Agregar ruta** | Agrega la ruta escrita en el cuadro de al lado (pulsar Enter hace lo mismo): evidencia, un archivo de ancla, una CRL o una respuesta OCSP, según la fila. | `ui_input_added`, `ui_anchor_changed`, `ui_revocation_file_added` |
| Arrastrar y soltar | Los archivos o carpetas soltados en la ventana se agregan a la lista de evidencia, como con **Agregar archivos…**. | `ui_input_added` |
| **x** (junto a una entrada) | Quita esa entrada (evidencia, ancla, ancla de lista de confianza, archivo CRL u OCSP). | `ui_input_removed`, `ui_anchor_changed`, `ui_revocation_file_removed` |
| **Incluir subcarpetas** | Activada por defecto: las carpetas se leen con sus subcarpetas. | `ui_recursive_changed` |
| **Examinar…** junto a **Carpeta del caso** | Elige la carpeta compartida del caso. Si falta `case.json`, el ID es obligatorio. Al iniciar el análisis se crea un caso allí. La carpeta de salida pasa a ser `<case>/runs/rv-certcheck/<RUN-ID>` y ya no se puede editar. | `ui_case_dir_changed` |
| **Raíz Rakvor (incluida)** y **Almacén del sistema** (Anclas de confianza) | Confiar en la raíz interna de Rakvor incluida, o en el almacén del sistema operativo (no se lee en Windows en v0.1). Sin ningún ancla, cada cadena se informa como no confiable. | `ui_anchor_changed` |
| **Examinar…** junto a una fila de ancla, CRL u OCSP | Elige un archivo de certificado raíz (PEM, DER, PKCS#7), una CRL o una respuesta OCSP. El selector *Añadir una instantánea de lista de confianza…* agrega como ancla una instantánea importada. | `ui_anchor_changed`, `ui_revocation_file_added` |
| **Evaluar en** y **Propósito** (selectores) | El instante en que se evalúan las cadenas (ahora, una fecha o la hora de firma) y el propósito que se comprueba frente al uso de clave y al EKU. | `ui_at_changed`, `ui_purpose_changed` |
| **Descargar CRL y OCSP desde las URL de los certificados** | Desactivada por defecto. Descarga los datos de revocación en línea; cada URL, hora y SHA-256 de la respuesta va al log de auditoría y a `chain.json`. | `ui_online_revocation_changed` |
| **Examinar…** junto a **Carpeta de salida** | Elige dónde se escriben `logs/` y `reports/` (por defecto `rakvor-out`). | Nada hasta la ejecución: la carpeta usada se registra en `environment.json` |
| **Perito** e **ID del caso** (campos de texto) | El nombre del perito (por defecto, su usuario de Windows) y un ID de caso, obligatorio para casos nuevos. | Nada hasta la ejecución: el perito se escribe en cada entrada de auditoría y en cada informe, el ID del caso en los informes |
| **Sello de tiempo confiable**: **Solicitarlo (envía solo un hash al servidor de abajo)** (casilla) y **Dirección de la TSA** | Activado por defecto. Pide a la autoridad RFC 3161 de esa dirección un sello de tiempo para el log de auditoría. | `ui_timestamp_changed` |
| **Examinar…** junto a **Certificado de firma (.p12/.pfx)** | Elige su certificado. Cada informe PDF se firma entonces con él. Escriba la **Contraseña del certificado** en el campo de debajo. La contraseña solo se guarda en memoria y nunca se registra. | `ui_signing_certificate_changed` (solo la ruta) |
| **Iniciar revisión** | Inicia la ejecución con los ajustes mostrados. | `ui_start_clicked` y luego toda la ejecución (ver [Dónde van las salidas](#dónde-van-las-salidas)) |
| **Cancelar** | Se detiene tras el bloque actual y escribe informes parciales. | `item_cancelled`, `run_cancelled` |
| **Abrir informe** | Abre el informe de estadísticas de la ejecución terminada (o el informe de una operación de Crear). | Nada |
| **Abrir carpeta de logs** | Abre la carpeta de logs de la ejecución. | Nada |
| Una fila de la tabla Resultados | Abre la vista de la cadena de ese elemento: cada cadena desde la hoja hasta su ancla, el código y el motivo de OpenSSL en cada profundidad, la revocación, los campos analizados y `certificate.txt`. | `ui_item_selected` |
| **Examinar…** junto a **Carpeta de la CA**, **Abrir (pki show)**, **Verificar (pki verify)** (Crear) | Abre una carpeta de CA (sus certificados y su estado de revocación) o comprueba la cadena de hashes de su `issued.jsonl` y los archivos registrados. | `ui_ca_folder_opened`, luego la ejecución auditada de `pki show` / `pki verify` |
| **Examinar…** junto a **Carpeta de ejecuciones (registros y reportes)** (Crear) | Donde cada operación de Crear escribe su log de auditoría y su informe. | Nada hasta que se ejecuta una operación |
| **Listar tokens** (Crear) | Lista los tokens que ve un módulo PKCS#11 (no hace falta PIN); sus seriales aparecen entonces en cada opción de clave en token. | `ui_token_selected` cuando se elige uno, luego la ejecución auditada de `tokens list` |
| **Confirmo: crear la clave RAÍZ en este token (--confirm-root)** | Necesaria en el asistente Nueva raíz para crear una clave raíz en un token. | `ui_confirm_root_changed` |
| **Desde un CSR** (casilla, asistente Emitir) | Certifica la clave de un CSR en lugar de crear una clave nueva. | Parte de los parámetros de la operación |
| **Ejecutar** (Crear) | Ejecuta en segundo plano el asistente elegido (Nueva raíz, Importar CA existente, Emitir, Revocar, CRL, CSR, Conjunto de laboratorio). | `ui_wizard_submitted`, `ui_operation_started`, luego la ejecución auditada de `pki`, `csr` o `lab` |
| **Abrir carpeta** (resultado de Crear) | Abre la carpeta en la que escribió la operación. | Nada |
| **Actualizar** y **Examinar…** junto a **Carpeta de instantáneas** (Listas de confianza) | Vuelve a leer la carpeta de instantáneas, o elige el archivo XML o CSV que importar. | Nada |
| **Importar** (Listas de confianza) | Importa el XML de la UE o el CSV colombiano elegido como instantánea fechada y con hash. | `ui_trust_list_kind_changed`, luego la ejecución auditada de `trust-list import` |
| **ancla** (casilla de una instantánea) | Usa esa instantánea como ancla de confianza en la pestaña Analizar (`tl:<list>@<id>`). | `ui_anchor_changed`; examinar una instantánea escribe `ui_trust_list_inspected` |
| **ID de evidencia** (panel de resultado) | Tras una ejecución en una carpeta del caso, lista el ID de evidencia de cada elemento (E0001…) y su control contra el registro. Solo lectura. | Nada |
| **Advertencias** (panel de resultado) | Lista los errores encontrados durante la ejecución. Solo lectura. | Nada aquí: la ejecución registra cada error como `item_error` |

El sello de tiempo solo es cualificado en el sentido de eIDAS si la dirección de la TSA es la de un prestador
cualificado de servicios de confianza (QTSP) inscrito en una lista de confianza de la UE; la dirección por defecto
(DigiCert) no lo es. Los certificados creados en la pestaña Crear son solo para uso interno de Rakvor: no son una
*firma digital* (Ley 527 de 1999 art. 28) ni certificados cualificados (eIDAS).

Los selectores (algoritmos de hash, idioma de los informes, idioma de la interfaz, formato de custodia, pestaña)
también se registran: `ui_hash_selection_changed`, `ui_language_changed`, `ui_interface_language_changed`,
`ui_jurisdiction_changed` y `ui_tab_changed`; en la pestaña Crear, `ui_wizard_opened`, `ui_profile_changed` y
`ui_key_mode_changed`.

## Tarea 1: Analizar evidencia de certificados

1. Compruebe la compilación una vez en este PC: `rv-certcheck self-test` debe imprimir `PASS` para cada algoritmo
   (código de salida 0).
2. Elija en qué confía y cuándo: obtenga cada raíz del repositorio oficial de su CA (o de una lista de confianza de la
   UE) y entréguela con `--anchor`; indique la fecha de firma con `--at`. No se confía en nada si usted no lo indica.
3. Ejecute el análisis sobre una copia verificada de la evidencia. Omita `--no-timestamp` cuando el PC pueda llegar a
   la TSA: la ejecución obtiene entonces también el sello de tiempo (`timestamp: ok …`).

   ```powershell
   rv-certcheck analyze -i evidence --anchor anchors\rakvor-lab-root.crt --at 2026-06-01 --hash sha256,md5 --lang es --case CASE-2026-014 --actor "Ana Ruiz" --no-timestamp
   ```

4. Lea el resumen. Sobre una copia de la muestra de laboratorio (`examples\sample\evidence` en `evidence`,
   `examples\sample\anchors` en `anchors`, 13 archivos), sin red (`--no-timestamp`), el comando anterior imprime:

   ```text
   DONE (high-severity findings)  run 20261126T141703Z-8228fd
     items: 13  bytes: 18185  errors: 0  elapsed: 0.3 s
     findings: high 4, medium 4, low 0, info 9
     timestamp: off
     report: rakvor-out\reports\20261126T141703Z-8228fd\statistics.es.html
     logs:   rakvor-out\logs\20261126T141703Z-8228fd
   ```

5. Abra el archivo `report:`. Luego, para cada elemento, abra `technical.<LANG>.html` (para el perito) o
   `summary.<LANG>.html` (para el cliente), y `chain.json`: lea primero `at` y `anchors`, luego `status`, cada error con
   su profundidad y la revocación de cada nodo.

**Qué escribe:** `rakvor-out/logs/<RUN-ID>/` (log de auditoría, `hashes.csv`, `environment.json`) y
`rakvor-out/reports/<RUN-ID>/` (informe de estadísticas y, por elemento, `chain.json`, `certificate.txt`, una revisión
técnica, un resumen y un formato de custodia).

**Cómo leer el resultado:** `DONE` con código de salida 0 significa que no hay hallazgos de severidad alta.
`DONE (high-severity findings)` con código de salida 3 es un resultado normal para una evidencia, no un error: la
muestra contiene un certificado caducado, uno revocado y uno de raíz equivocada, y una clave que no corresponde. Cada
hallazgo indica lo que muestra y lo que no demuestra; [usage.es.md](usage.es.md#4-interpretar-cada-hallazgo) dice qué
comprobar después para cada código. Sin red, la revocación es tan completa como las CRL y respuestas OCSP entregadas:
`REVOCATION_UNKNOWN` significa que no se estableció.

Opciones del análisis:

| Opción | Qué fija |
| --- | --- |
| `--input` (`-i`) | Un archivo o una carpeta que revisar. Repítala para varios. |
| `--input-list` (`-L`) | Un archivo de texto con una ruta por línea. |
| `--recursive` (`-r`) | Leer también las subcarpetas. |
| `--hash` (`-H`) | Uno o dos de md5, sha1, sha256, sha512, sha3-256, blake3 (por defecto sha256). |
| `--out` (`-o`) | Carpeta de salida (por defecto `rakvor-out`). Una carpeta dentro de una carpeta de evidencia se rechaza antes de escribir nada. |
| `--lang` (`-l`) | Idioma de los informes: en, es, fr o all. |
| `--actor` (`-a`) | Nombre del perito en el log de auditoría y en los informes. |
| `--case` (`-c`) | Identificador del caso impreso en los informes. |
| `--progress` (`-p`) | bar, jsonl (un evento JSON por línea) o none. |
| `--jurisdiction` (`-j`) | Formato de custodia: co (Colombia) o fr (Francia). |
| `--tsa-url` | Autoridad RFC 3161 (por defecto `http://timestamp.digicert.com`). |
| `--no-timestamp` | Sin solicitud de sello de tiempo (laboratorios sin red). |
| `--sign-cert` | Su certificado `.p12`/`.pfx`: cada informe PDF se firma con él. |
| `--sign-pass-env` | La variable de entorno que contiene su contraseña (por defecto `RV_SIGN_PASSWORD`). |
| `--anchor` | En qué se confía: un archivo raíz, `rakvor`, `system` o una instantánea de lista de confianza `tl:eu@latest`. Repítala para varias. |
| `--at` | El instante en que se evalúan las cadenas: now (por defecto), una fecha, una hora RFC 3339 o signing-time. |
| `--purpose` | any (por defecto), tls-server, tls-client, code-signing, document-signing, email o timestamping. |
| `--crl` | Un archivo CRL para la revocación. Repítala para varios. |
| `--ocsp` | Un archivo de respuesta OCSP para la revocación. Repítala para varios. |
| `--online` | Descargar las CRL y respuestas OCSP desde las URL de los certificados (cada URL auditada); desactivada por defecto. |
| `--p12-pass-env` | La variable de entorno que contiene la contraseña de los elementos PKCS#12 (por defecto `RV_P12_PASSWORD`). |
| `--case-dir` | La carpeta compartida del caso (Tarea 2). |
| `--evidence` (`-E`) | ID de evidencias registradas que examinar de nuevo (Tarea 2). |

## Tarea 2: Analizar evidencia en una carpeta del caso

1. Elija una carpeta para el caso, en el volumen del caso, por ejemplo `cases\CASE-2026-014`. rv-certcheck es una
   herramienta de análisis: verifica cada archivo contra el registro de evidencias que escribe la herramienta de
   recepción, rv-hashinv. Nunca escribe el registro.
2. Registre la evidencia con rv-hashinv (crea el caso, así que indique `--case` y `--jurisdiction`):

   ```powershell
   rv-hashinv scan --case-dir cases\CASE-2026-014 --case CASE-2026-014 --jurisdiction co -i evidence --no-timestamp --progress none
   ```

3. Analice cada elemento registrado:

   ```powershell
   rv-certcheck analyze --case-dir cases\CASE-2026-014 --anchor anchors\rakvor-lab-root.crt --at 2026-06-01 --no-timestamp
   ```

4. Lea la última línea del resumen:

   ```text
     case:   CASE-2026-014 (analysis) registered 0 (new 0), verified 13, mismatched 0, not in registry 0
   ```

5. Más adelante, para examinar de nuevo algunos elementos registrados (aquí el certificado caducado y el que no
   corresponde con su clave), indique sus ID:

   ```powershell
   rv-certcheck analyze --case-dir cases\CASE-2026-014 --evidence E0005,E0006 --anchor anchors\rakvor-lab-root.crt --at 2026-06-01 --no-timestamp
   ```

**Qué escribe:** la ejecución en `runs/rv-certcheck/<RUN-ID>/logs` y `/reports`, y sus entradas `run_started` y
`run_finished` en `case-log.jsonl` (la recepción escribe `case.json`, el registro `evidence/registry.json` y `.csv` y
su propia ejecución en `runs/rv-hashinv/`).

**Cómo leer el resultado:** `verified` cuenta los archivos cuyos hashes coinciden con el registro. Un archivo que
difiere del registro recibe el hallazgo alto `EVIDENCE_HASH_MISMATCH_WITH_CASE` (se analiza igualmente); un archivo
que no está en el registro recibe `EVIDENCE_NOT_IN_CASE_REGISTRY` (medio). El código de salida 3 antes de leer nada
significa que la carpeta del caso no pasó la verificación: no se escribió nada en ella (ejecute la Tarea 4). El código
de salida 2 indica un error de uso, por ejemplo una carpeta que pertenece a otro caso o un ID de evidencia
desconocido.

## Tarea 3: Verificar el log de auditoría de una ejecución

1. Indique a `verify-log` la carpeta de logs de la ejecución (o el `audit.jsonl` que contiene):

   ```powershell
   rv-certcheck verify-log rakvor-out\logs\20261126T141703Z-8228fd
   ```

2. Lea la salida:

   ```text
   OK  92 entries, chain intact: rakvor-out\logs\20261126T141703Z-8228fd\audit.jsonl
       truncation not detectable without a timestamp or case record
       outputs: 169 verified of 169 recorded (md5, sha256)
   ```

3. Si la ejecución tiene sello de tiempo, agregue `--tsa-ca <raíces de la TSA.pem>` para comprobar también la cadena
   de certificados de la TSA contra los certificados raíz de la propia TSA.

**Qué escribe:** nada. Solo lee.

**Cómo leer el resultado:** `OK` (código de salida 0) significa que ninguna entrada se editó, borró ni reordenó, que
cada token de sello de tiempo coincide, y que cada informe, `chain.json`, `hashes.csv` y `environment.json` sigue
teniendo el hash que registró el log. La línea `truncation` dice qué demuestra que el log está completo: sin sello de
tiempo ni registro del caso, no se pueden detectar entradas finales eliminadas. `BROKEN` (código de salida 3) lista un
problema por línea. El código de salida 1 significa que no se puede leer el log o el archivo `--tsa-ca`. La revocación
del certificado de la TSA nunca se comprueba.

## Tarea 4: Verificar un caso completo

1. Ejecute `verify-case` sobre la carpeta que contiene `case.json`, con `--rehash` para volver a leer cada archivo
   registrado:

   ```powershell
   rv-certcheck verify-case cases\CASE-2026-014 --rehash
   ```

2. Lea la salida (después de la Tarea 2: la ejecución de recepción de rv-hashinv y las dos ejecuciones de
   rv-certcheck):

   ```text
   OK  case CASE-2026-014: 8 case-log entries, 13 registered items, 3 runs verified: cases\CASE-2026-014
       outputs: 348 verified of 348 recorded by the runs' audit logs
       re-hashed 13 of 13 registered items: 13 match the registry
       final case-log entry: #8 9f2c…
       note: a case whose logs were all rewritten, or cut at the end with their run folders, cannot be told from an original: compare the final hash with a copy kept elsewhere
   ```

**Qué escribe:** nada. Solo lee.

**Cómo leer el resultado:** `OK` (código de salida 0) significa que el log del caso, el registro, el log de auditoría
de cada ejecución (de cualquier herramienta Rakvor) y las salidas registradas por las ejecuciones están intactos. Las
advertencias (por ejemplo, una ejecución todavía en curso, o un archivo registrado no accesible para `--rehash`) se
imprimen pero no hacen fallar la comprobación. Un archivo que difiere del registro es un problema. También es un problema una carpeta de ejecución que el log del caso no anuncia, o una ejecución terminada
cuyo final falta allí. Los elementos registrados en una ruta de red se nombran, no se abren, salvo que añada
`--allow-network-paths`: esa ruta la escribió quien creó el caso. Añada
`--tsa-ca <archivo de CA>` para comprobar también quién emitió los sellos de tiempo; sin él, es una advertencia. `BROKEN` (código de
salida 3) lista cada comprobación fallida. El código de salida 1 significa que la carpeta no es una carpeta de caso
(no tiene `case.json`).

## Tarea 5: Agregar el sello de tiempo después de trabajar sin red

1. Sin red, ejecute el análisis como siempre, o con `--no-timestamp` (o `RV_NO_TIMESTAMP=1`) para que no se envíe
   ninguna solicitud. Sin `--no-timestamp`, el resumen muestra `timestamp: pending`.

   ```powershell
   rv-certcheck analyze -i evidence\leaf.crt -i evidence\intermediate.crt --anchor anchors\rakvor-lab-root.crt -o offline --no-timestamp
   ```

2. Cuando vuelva la red, agregue el sello de tiempo a la carpeta de logs de la ejecución:

   ```powershell
   rv-certcheck timestamp offline\logs\20261126T141705Z-40f951
   ```

3. Lea el resultado: `OK  timestamp 2026-11-26T14:17:06Z by http://timestamp.digicert.com covers entry #21`. Use
   `--tsa-url` para elegir otra autoridad y `--actor` para nombrar al perito en la nueva entrada de auditoría.
4. Ejecute la Tarea 3 sobre la misma carpeta. Ahora muestra la línea del sello de tiempo, `TSA signature valid` y lo
   que ancla el sello de tiempo:

   ```text
   OK  22 entries, chain intact: offline\logs\20261126T141705Z-40f951\audit.jsonl
       timestamp 2026-11-26T14:17:06Z by http://timestamp.digicert.com covers entry #21: TSA signature valid (signer: CN=DigiCert SHA256 RSA4096 Timestamp Responder 2026 1,O=DigiCert\, Inc.,C=US); chain not checked (pass --tsa-ca <CA bundle> to validate it)
       truncation not excluded: the timestamp's authority was not checked against a trusted list (use --tsa-ca)
       outputs: 31 verified of 32 recorded (sha256), 1 skipped
       not re-hashed: logs/timestamp-00021.tsr (RFC 3161 token: checked by the timestamp verification)
   ```

**Qué escribe:** `timestamp-<SEQ>.tsr` (el token RFC 3161) y `timestamp-<SEQ>.json` en la carpeta de logs, y la
entrada `timestamp_obtained` en `audit.jsonl`.

**Cómo leer el resultado:** el código de salida 0 significa que el sello de tiempo se obtuvo y se registró. El código
de salida 1 significa que no se pudo contactar con la autoridad; no cambió nada, así que vuelva a intentarlo más
tarde. El código de salida 3 significa que el log falta o está roto; a un log con la cadena rota no se le agrega ningún sello de
tiempo. El sello de tiempo prueba cuándo existía el log, no que la evidencia sea auténtica.

## Tarea 6: Crear un conjunto de laboratorio y comprobarlo

1. Escriba un conjunto de laboratorio reproducible (la misma semilla, conjunto y hora base dan un conjunto idéntico
   byte a byte). Las claves de laboratorio son públicas: nunca las use para nada real.

   ```powershell
   rv-certcheck lab make --set full --seed 1 --lab-out lab-full-1
   ```

2. Lea el resultado (primeras líneas; sigue una línea por caso, con el código de `openssl verify` y el hallazgo que
   espera el caso):

   ```text
   Lab set 'full' (seed 1, base time 2026-01-01T00:00:00Z) written: 13 cases, 22 files.
     folder:      lab-full-1
     valid-chain                openssl verify  0  expects CERT_CHAIN_VALID
   ```

3. Analice un caso con los archivos, el ancla, la CRL y el instante que `lab-full-1\expected_findings.json` lista para
   él:

   ```powershell
   rv-certcheck analyze -i lab-full-1\revoked-by-crl\leaf.crt -i lab-full-1\ca\intermediate.crt --anchor lab-full-1\ca\root.crt --crl lab-full-1\ca\intermediate.crl --at 2026-01-01T00:00:00Z --no-timestamp
   ```

4. Compruebe que el informe técnico lista el código esperado (aquí `CERT_REVOKED`, con
   `CERT_ISSUED_BY_RAKVOR_INTERNAL`: los certificados de laboratorio llevan la política de laboratorio de Rakvor). El
   resumen es `findings: high 1, medium 1, low 0, info 6`.

Opciones del laboratorio: `--set` (full o minimal), `--seed` (por defecto 1), `--base-time` (por defecto
`2026-01-01T00:00:00Z`, nunca el reloj del sistema), `--lab-out` (una carpeta vacía o inexistente), y las opciones de
todo comando de creación: `--out` (donde van el log de auditoría y el informe de la ejecución, por defecto
`rakvor-out`), `--json` (imprimir el resultado en JSON) y `--actor`.

**Qué escribe:** el conjunto de laboratorio en `--lab-out` (`ca/`, una carpeta por caso, `expected_findings.json`) y una
ejecución auditada en `--out` (`logs/<RUN-ID>/` y `reports/<RUN-ID>/report.json` y `.txt`).

**Cómo leer el resultado:** el código de salida 0 significa que se escribió el conjunto. El código de salida 3 indica
un rechazo (por ejemplo, una carpeta `--lab-out` que no está vacía: no se sobrescribe nada). Un conjunto de
laboratorio es material de formación y de prueba: sus resultados dicen cómo se comporta la herramienta en casos
conocidos, nada sobre evidencia real.

## Otros comandos

| Comando | Qué hace |
| --- | --- |
| `rv-certcheck self-test` | Comprueba cada algoritmo de hash contra valores de prueba publicados. |
| `rv-certcheck pki` | La PKI interna de Rakvor ([company-pki.md](company-pki.md), en inglés): `rv-certcheck pki init-root`, `rv-certcheck pki import`, `rv-certcheck pki issue`, `rv-certcheck pki revoke`, `rv-certcheck pki crl`, `rv-certcheck pki ocsp-sign`, `rv-certcheck pki show`, `rv-certcheck pki set`, `rv-certcheck pki verify`. Solo uso interno. |
| `rv-certcheck csr` | `rv-certcheck csr new` crea una clave y un CSR para una CA pública o calificada; `rv-certcheck csr show` muestra un CSR y comprueba su autofirma. |
| `rv-certcheck lab` | `rv-certcheck lab make` (Tarea 6). |
| `rv-certcheck keys` | `rv-certcheck keys match KEY CERT`: ¿esta clave privada pertenece a este certificado (código 0 sí, 3 no)? |
| `rv-certcheck tokens` | `rv-certcheck tokens list --pkcs11-module LIB`: los tokens PKCS#11 y sus claves en esta máquina. |
| `rv-certcheck trust-list` | `rv-certcheck trust-list import`, `rv-certcheck trust-list list`, `rv-certcheck trust-list show`: instantáneas fechadas y con hash de las listas de confianza de la UE y de Colombia, para `--anchor tl:eu@latest`. |
| `rv-certcheck update-check` | Le dice si hay publicada una versión más reciente. Solo avisa: no se descarga nada. `RV_NO_UPDATE_CHECK=1` lo desactiva. |
| `rv-certcheck describe --json` | Imprime la descripción de la herramienta para RV Hub. No lee ni escribe nada. |

## Códigos de salida

| Código | Significado | Lo devuelve |
| --- | --- | --- |
| 0 | Terminado; ningún hallazgo de severidad alta (comandos de verificación: todo lo comprobado está intacto; comandos de creación: hecho). | todos los comandos |
| 1 | Error de ejecución: entrada no encontrada, salida no escribible, log del caso bloqueado, contraseña o PIN incorrectos, fallo del token o criptográfico, TSA inalcanzable (solo `timestamp`; `analyze` muestra `timestamp: pending` y continúa), carpeta que no es de caso, un self-test fallido, o una comprobación de actualizaciones que no se pudo hacer. | `analyze`, `verify-log`, `verify-case`, `timestamp`, `self-test`, `pki`, `csr`, `lab`, `keys`, `tokens`, `trust-list`, `update-check` |
| 2 | Error de uso: opción desconocida, valor incorrecto (`--anchor`, `--at`, `--purpose`), más de dos algoritmos, carpeta de caso de otro caso, ID de evidencia desconocido, sujeto vacío, perfil o motivo desconocidos. | todos los comandos (opción desconocida); `analyze`, comandos de creación |
| 3 | Al menos un hallazgo de severidad alta, un log roto o truncado, una comprobación del caso fallida, una creación rechazada por una regla de seguridad o una carpeta de CA que no se verifica, una clave que no corresponde (`keys match`), o (para `update-check`) una versión más reciente. | `analyze`, `verify-log`, `verify-case`, `timestamp`, `pki`, `csr`, `lab`, `keys`, `tokens`, `trust-list`, `update-check` |
| 130 | Cancelado con Ctrl+C: se escriben informes parciales y la cancelación queda en el log de auditoría. | `analyze` |

## Dónde van las salidas

```mermaid
flowchart TB
    OUT["--out (por defecto rakvor-out)"] --> L["logs/&lt;RUN-ID&gt;/<br/>audit.jsonl · audit.log · hashes.csv<br/>environment.json · timestamp-SEQ.tsr/.json"]
    OUT --> R["reports/&lt;RUN-ID&gt;/<br/>statistics.json/.LANG.html/.LANG.pdf<br/>report.json/.txt (comandos de creación)"]
    R --> I["items/NNNNN-nombre/<br/>chain.json · certificate.txt<br/>technical · summary · custody"]
    CASE["--case-dir CASO"] --> CJ["case-log.jsonl<br/>(case.json, registro: rv-hashinv)"]
    CASE --> RUN["runs/rv-certcheck/&lt;RUN-ID&gt;/<br/>logs/ + reports/"]
    CR["pki · csr · lab"] --> CA[("carpeta --ca (issued.jsonl), --key-file,<br/>--csr-out, --lab-out")]
```

Sin `--case-dir`, cada ejecución crea `logs/<RUN-ID>/` y `reports/<RUN-ID>/` dentro de `--out` (por defecto
`.\rakvor-out`, relativo a la carpeta actual). Con `--case-dir`, van a `<CASE>/runs/rv-certcheck/<RUN-ID>/`. Las
carpetas de CA, los archivos de clave, los CSR y los conjuntos de laboratorio van donde usted indique. Las instantáneas
de listas de confianza van a `%LOCALAPPDATA%\Rakvor\rv-certcheck\trust-lists\` (`RV_CERTCHECK_DATA` lo sustituye).
Guarde la carpeta de logs junto con los informes: es la prueba de lo que se hizo.

## Ayuda en la aplicación

**Cómo usar** / **Abrir la guía** / **Cerrar**

<!-- help:begin (generated from i18n help data: do not edit by hand) -->

### Analizar

Examina certificados, cadenas y archivos relacionados en un momento y para un uso determinados. Las comprobaciones muestran indicios según los ajustes elegidos y no establecen la autenticidad ni la integridad del contenido.

1. Añade archivos o carpetas, o elige una carpeta de caso compartida existente.
2. Elige las anclas de confianza, el momento, el propósito y las fuentes de revocación. Sin anclas no se puede establecer confianza en la cadena con respecto a una raíz elegida. En Windows con la versión 0.1, deja desmarcado Almacén del sistema. Exporta la raíz y añade el archivo como ancla.
3. Elige los algoritmos hash y los ajustes de los informes. Revisa las opciones de sellado de tiempo y firma, e inicia la revisión.
4. Selecciona un elemento y un certificado de su cadena para ver los detalles. Al terminar, abre el informe o la carpeta de registros.

| Campo (como se ve) | Qué significa | ¿Obligatorio? | Qué escribir | No es válido si |
| --- | --- | --- | --- | --- |
| **Idioma de la interfaz** | Cambia el idioma de la interfaz y de la ayuda. | Opcional (por defecto: Inglés) | English, Español o Français. | - |
| **Agregar archivos…** | Añade uno o varios archivos a la lista de evidencias. | Botón | En Windows, selecciona los archivos en el cuadro de diálogo. | - |
| **Agregar carpeta…** | Añade una carpeta a la lista de evidencias. | Botón | En Windows, selecciona una carpeta en el cuadro de diálogo. | - |
| **…o escriba / pegue una ruta y presione Enter** | Escribe una ruta para añadir evidencias. La revisión necesita al menos una ruta o una carpeta de caso. | Opcional (por defecto: Vacío) | Escribe la ruta de un archivo o carpeta y pulsa Intro o Añadir ruta. También puedes arrastrar archivos o carpetas a la ventana. | - |
| **Agregar ruta** | Añade a la lista la ruta de evidencia indicada. | Botón | Pulsa después de escribir la ruta de un archivo o carpeta. | - |
| **x** | Retira una ruta de la lista de evidencias y deja intacto el original. | Botón | Pulsa x junto a la ruta. | - |
| **Incluir subcarpetas** | Incluye las subcarpetas al examinar una carpeta. | Opcional (por defecto: Activada) | Marca o desmarca la casilla. | - |
| **Carpeta del caso** | Vincula la revisión a un caso compartido y fija la ubicación de los resultados. Si no añades rutas, se usan las evidencias registradas. | Opcional (por defecto: Vacío al iniciar fuera de RV Hub) | Escribe o selecciona la carpeta del caso. RV Hub puede rellenar el campo. | Comprueba la ruta. Si falta case.json, debes indicar un ID para crear un caso allí. |
| **Examinar…** | Vincula la revisión a un caso compartido y fija la ubicación de los resultados. Si no añades rutas, se usan las evidencias registradas. | Botón | Elige en el diálogo de Windows. | Comprueba la ruta. Si falta case.json, debes indicar un ID para crear un caso allí. |
| **Raíz Rakvor (incluida)** | Añade la raíz de Rakvor incluida con la aplicación como ancla de confianza. | Opcional (por defecto: Desactivada) | Marca la casilla para usar esta raíz al validar cadenas. | - |
| **Almacén del sistema** | Lee las raíces del sistema en plataformas distintas de Windows. | Opcional (por defecto: Desactivada) | En Windows con la versión 0.1, deja la casilla desmarcada. Exporta la raíz y añade el archivo como ancla. | En Windows con la versión 0.1 no se lee el almacén del sistema. Si lo seleccionas, el análisis continúa sin anclas. Los resultados muestran ANALYSIS_STEP_FAILED para los elementos interpretados. |
| **…o un archivo de certificado raíz (PEM, DER, PKCS#7)** | Añade un archivo de certificados como fuente de anclas de confianza. | Opcional (por defecto: Ningún archivo) | Indica un archivo PEM, DER o PKCS#7 existente y pulsa Intro o Añadir ruta, o usa el selector de archivos. | - |
| **Agregar ruta** | Añade un archivo de certificados como fuente de anclas de confianza. | Botón | Añade la ruta escrita. | - |
| **Examinar…** | Añade un archivo de certificados como fuente de anclas de confianza. | Botón | Elige en el diálogo de Windows. | - |
| **x** | Retira un archivo de certificados de las fuentes de anclas seleccionadas. | Botón | Pulsa x junto al archivo. | - |
| **x** | Retira una instantánea de una lista de confianza de las fuentes de anclas seleccionadas. | Botón | Pulsa x junto a la instantánea. | - |
| **Añadir una instantánea de lista de confianza…** | Añade una instantánea guardada de una lista de confianza como fuente de anclas. | Opcional (por defecto: Ninguna instantánea seleccionada) | Elige una instantánea cuando haya al menos una disponible. | - |
| **ahora** | Comprueba las cadenas a la hora del análisis. | Opcional (por defecto: Ahora) | Selecciona ahora. | - |
| **fecha** | Comprueba las cadenas en el momento indicado en el campo de fecha. | Opcional (por defecto: Ahora) | Selecciona fecha. | - |
| **hora de firma** | Usa la hora de generación del sello de tiempo para la cadena del firmante cuando se proporciona. Aquí los certificados ordinarios no tienen hora de firma y usan la hora del análisis. | Opcional (por defecto: Ahora) | Selecciona hora de firma. | - |
| **2026-06-01** | Fija la fecha u hora de referencia al seleccionar Fecha. | Obligatorio | Escribe AAAA-MM-DD (medianoche UTC) o una fecha y hora RFC 3339, p. ej., 2026-06-01T12:00:00Z. | Obligatoria en el modo Fecha. Se rechazan los valores vacíos o irreconocibles. También se aceptan now y signing-time. |
| **Propósito** | Elige el uso previsto del certificado que se va a comprobar. | Opcional (por defecto: any) | Elige any, tls-server, tls-client, code-signing, document-signing, email o timestamping. | - |
| **Archivos CRL** | Añade listas locales de revocación de certificados a las fuentes aportadas como evidencia. | Opcional (por defecto: Ninguna CRL adicional) | Indica la ruta de una CRL existente y pulsa Intro o Añadir ruta, o usa el selector de archivos. | - |
| **Agregar ruta** | Añade listas locales de revocación de certificados a las fuentes aportadas como evidencia. | Botón | Añade la ruta escrita. | - |
| **Examinar…** | Añade listas locales de revocación de certificados a las fuentes aportadas como evidencia. | Botón | Elige en el diálogo de Windows. | - |
| **x** | Retira una CRL adicional de la lista. | Botón | Pulsa x junto a su ruta. | - |
| **Respuestas OCSP** | Añade respuestas OCSP locales a las fuentes aportadas como evidencia. | Opcional (por defecto: Ninguna respuesta adicional) | Indica la ruta de una respuesta OCSP existente y pulsa Intro o Añadir ruta, o usa el selector de archivos. | - |
| **Agregar ruta** | Añade respuestas OCSP locales a las fuentes aportadas como evidencia. | Botón | Añade la ruta escrita. | - |
| **Examinar…** | Añade respuestas OCSP locales a las fuentes aportadas como evidencia. | Botón | Elige en el diálogo de Windows. | - |
| **x** | Retira una respuesta OCSP adicional de la lista. | Botón | Pulsa x junto a su ruta. | - |
| **Descargar CRL y OCSP desde las URL de los certificados** | Permite solicitar CRL y respuestas OCSP por red mediante las URL de los certificados. | Opcional (por defecto: Desactivada) | Marca la casilla para permitir las consultas. Los detalles quedan en el registro de auditoría y en chain.json. | - |
| **Contraseña PKCS#12** | Abre elementos PKCS#12 protegidos y claves cifradas compatibles. | Opcional (por defecto: Vacío) | Escribe la contraseña en el campo oculto cuando el archivo la requiera. | - |
| **3. Algoritmos de hash (elija 1 o 2)** | Selecciona los algoritmos para calcular las huellas de los archivos de evidencia. | Obligatorio | Mantén marcados uno o dos algoritmos. No se puede desmarcar el último. | Al inicio se usa SHA-256. Si ningún algoritmo elegido coincide con los del registro del caso, se añade uno del registro o se sustituye la segunda opción. |
| **md5** | Incluye esta huella para los archivos de evidencia. | Opcional (por defecto: Desactivado) | Mantén marcados uno o dos algoritmos. No se puede desmarcar el último. | - |
| **sha1** | Incluye esta huella para los archivos de evidencia. | Opcional (por defecto: Desactivado) | Mantén marcados uno o dos algoritmos. No se puede desmarcar el último. | - |
| **sha256** | Incluye esta huella para los archivos de evidencia. | Opcional (por defecto: Activado) | Mantén marcados uno o dos algoritmos. No se puede desmarcar el último. | - |
| **sha512** | Incluye esta huella para los archivos de evidencia. | Opcional (por defecto: Desactivado) | Mantén marcados uno o dos algoritmos. No se puede desmarcar el último. | - |
| **sha3-256** | Incluye esta huella para los archivos de evidencia. | Opcional (por defecto: Desactivado) | Mantén marcados uno o dos algoritmos. No se puede desmarcar el último. | - |
| **blake3** | Incluye esta huella para los archivos de evidencia. | Opcional (por defecto: Desactivado) | Mantén marcados uno o dos algoritmos. No se puede desmarcar el último. | - |
| **Idioma de los informes** | Fija el idioma de los informes con independencia del de la interfaz. | Opcional (por defecto: El idioma de la interfaz) | Elige inglés, español, francés o los tres. | - |
| **Carpeta de salida** | Fija la carpeta principal de los registros e informes de una revisión independiente. En modo caso, la ruta se deriva de la carpeta de caso. | Obligatorio | Escribe o selecciona una carpeta con permiso de escritura. Valor inicial: rakvor-out. | Sin carpeta de caso, una ruta vacía desactiva el inicio. Una carpeta dentro de una carpeta de evidencia se rechaza antes de escribir nada. Con carpeta de caso, el campo queda bloqueado. |
| **Examinar…** | Fija la carpeta principal de los registros e informes de una revisión independiente. En modo caso, la ruta se deriva de la carpeta de caso. | Botón | Elige en el diálogo de Windows. | - |
| **Perito** | Identifica a la persona examinadora en los informes y el registro de auditoría. | Opcional (por defecto: El nombre de usuario del sistema operativo) | Escribe un nombre o identificador. | - |
| **ID del caso** | Añade un identificador de caso a la revisión. | Opcional (por defecto: Vacío. Un caso existente aporta su ID) | Para un caso existente, deja el ID en blanco o escribe el ID exacto. | Si falta case.json en la carpeta, debes indicar un ID. Al iniciar el análisis se crea un caso allí. |
| **Formato de custodia** | Elige el formato de custodia para análisis sin caso y casos nuevos. Los casos existentes usan la jurisdicción guardada. | Opcional (por defecto: Colombia) | Elige Colombia o Francia. | - |
| **Sello de tiempo confiable** | Contacta el servidor de la dirección de la TSA; solo se envía un hash. Solicita un sello de tiempo RFC 3161 para la cabecera de la cadena de auditoría. Puede usar la red aunque la revocación en línea esté desactivada. | Opcional (por defecto: Activada) | Desmarca la casilla para omitir la solicitud. | - |
| **Dirección de la TSA** | Fija la dirección de la autoridad de sellado si está activado el sellado de tiempo. | Opcional (por defecto: http://timestamp.digicert.com) | Escribe la dirección HTTP o HTTPS de una autoridad de sellado de tiempo. Con el sellado activado, una dirección vacía desactiva el inicio. Si falla la solicitud, queda registrada como pendiente. | - |
| **Certificado de firma (.p12/.pfx)** | Para firmar PDF se necesita un archivo PKCS#12 con un certificado y una clave privada RSA. | Opcional (por defecto: Vacío. No se solicita firma de PDF) | Escribe la ruta de un archivo .p12 o .pfx existente o búscalo. | Una clave no admitida o una contraseña incorrecta detiene la ejecución antes de procesar las evidencias. |
| **Examinar…** | Para firmar PDF se necesita un archivo PKCS#12 con un certificado y una clave privada RSA. | Botón | Elige un archivo .p12 o .pfx. | Una clave no admitida o una contraseña incorrecta detiene la ejecución antes de procesar las evidencias. |
| **Contraseña del certificado** | Desbloquea el archivo PKCS#12 que contiene la clave privada RSA para firmar PDF. | Opcional (por defecto: Vacío) | Escribe la contraseña en el campo oculto cuando el archivo de firma la requiera. | Una clave no admitida o una contraseña incorrecta detiene la ejecución antes de procesar las evidencias. |
| **Iniciar revisión** | Inicia la revisión. El botón queda desactivado si no hay ni ruta de evidencia ni carpeta de caso, o si la carpeta de salida está vacía en modo independiente. | Botón | Pulsa después de configurar la revisión. El formulario comprueba los ajustes antes de empezar. | - |
| **Cancelar** | Solicita parar entre archivos o durante el cálculo del hash, al terminar un bloque. Pueden escribirse informes parciales. Las etapas posteriores de generación de informes no comprueban la cancelación. | Botón | Pulsa mientras la revisión está en curso. | - |
| **ID de evidencia** | Muestra los ID de evidencia disponibles en el caso y los resultados del registro. La comparación requiere un archivo con hash calculado, una entrada correspondiente y un algoritmo común. | Botón | Pulsa el encabezado para desplegar o plegar la lista. | - |
| **Abrir informe** | Abre la página HTML de estadísticas de la revisión. | Botón | Pulsa cuando haya un resultado disponible. | - |
| **Abrir carpeta de logs** | Abre la carpeta de registros de la revisión. | Botón | Pulsa cuando haya un resultado disponible. | - |
| **Advertencias** | Muestra las advertencias recogidas durante la revisión. Aquí se cuentan los enlaces y las entradas especiales omitidos. Consulta cada ruta en input_entry_skipped en el registro de auditoría. | Botón | Pulsa el encabezado para plegar o desplegar la lista cuando haya advertencias. | - |
| **Elemento** | Muestra los detalles de la cadena disponibles para un elemento examinado. | Botón | Pulsa un nombre de archivo en la tabla de resultados. | - |
| **Cadena** | Muestra los campos del certificado interpretados para un punto de la cadena seleccionada. | Botón | Pulsa el sujeto del certificado en la vista de cadena. | - |
| **certificate.txt** | Muestra el volcado de texto del certificado que genera OpenSSL para el elemento seleccionado, cuando está disponible. | Botón | Pulsa certificate.txt para desplegar o plegar la vista previa. | - |

Qué escribe y muestra:

- Una revisión independiente escribe las estadísticas y los informes por elemento en &lt;salida&gt;/reports/&lt;RUN-ID&gt;/, y el registro audit.jsonl con evidencia de manipulación y los archivos auxiliares en &lt;salida&gt;/logs/&lt;RUN-ID&gt;/.
- En una revisión de caso, reports/ y logs/ se guardan en &lt;caso&gt;/runs/rv-certcheck/&lt;RUN-ID&gt;/ y se añade una entrada a case-log.jsonl.
- Los resultados muestran hallazgos, comprobaciones de cadena y motivos de OpenSSL según las anclas, el momento y el propósito configurados. Una huella coincidente compara los bytes con una referencia registrada. No establece su procedencia ni la veracidad del contenido.
- La auditoría registra hashes de environment.json, hashes.csv, los informes generados por elemento (custody, technical, summary), los informes statistics y, si se generan, chain.json y certificate.txt en items/&lt;elemento&gt;/. Abre statistics.&lt;lang&gt;.html para ver el resumen.
- Las solicitudes de revocación y de sellado son independientes. Define RV_NO_UPDATE_CHECK=1 antes de iniciar para evitar la consulta de actualizaciones.
- Ejecuta verify-log por separado sobre audit.jsonl. El éxito indica que no se detectaron entradas editadas, eliminadas ni reordenadas. Detectar un truncamiento o una reescritura completa requiere un ancla externa. La copia legible audit.log no se verifica.

### Crear

Gestiona una autoridad certificadora (CA) interna, genera una solicitud de certificado o crea material de laboratorio reproducible. El registro de cada operación describe lo que hizo la aplicación.

1. Para Emitir, Revocar y CRL, abre primero la CA correspondiente. Abrir y Verificar también se pueden ejecutar por separado.
2. Indica la carpeta de ejecuciones. Para usar un token físico, escribe el módulo PKCS#11 y lista los tokens disponibles, o indica el módulo y el número de serie en el asistente. Si cambias la ruta del módulo, vuelve a listar los tokens antes de introducir el PIN.
3. Al cambiar a una CSR se conservan los datos anteriores. Revisa el sujeto y los SAN antes de emitir. Cada campo vacío toma el valor de la CSR. Cada campo rellenado lo sustituye.
4. Un certificado tls-server necesita al menos un SAN de tipo DNS o IP, con o sin CSR.
5. Elige un asistente, completa los campos de la operación y pulsa Ejecutar. Escribe las contraseñas y los PIN solo en los campos ocultos.
6. Lee el resumen de la operación y usa los botones para consultar los archivos, el informe o los registros disponibles.

| Campo (como se ve) | Qué significa | ¿Obligatorio? | Qué escribir | No es válido si |
| --- | --- | --- | --- | --- |
| **Carpeta de la CA** | Identifica la carpeta de la autoridad certificadora (CA) que quieres abrir o verificar. | Obligatorio | Escribe o selecciona su ruta. Emitir, Revocar y CRL usan la CA que ya se abrió. | Para abrir o verificar, indica una ruta no vacía a una carpeta de CA que la aplicación pueda leer. |
| **Examinar…** | Identifica la carpeta de la autoridad certificadora (CA) que quieres abrir o verificar. | Botón | Elige en el diálogo de Windows. | - |
| **Abrir (pki show)** | Abre la carpeta de CA indicada y muestra sus metadatos y los certificados emitidos. | Botón | Pulsa tras indicar una carpeta de CA y otra para las ejecuciones. Se desactiva durante una operación. | - |
| **Verificar (pki verify)** | Comprueba la cadena de hashes del registro de emisión de la CA y los archivos registrados que cubre. El resultado se limita a estas comprobaciones. Al abrir o modificar la CA se borra el resultado. Vuelve a verificar tras cada cambio. | Botón | Pulsa tras indicar una carpeta de CA y otra para las ejecuciones. Se desactiva durante una operación. | - |
| **Carpeta de ejecuciones (registros y reportes)** | Fija el destino de los registros e informes de las operaciones, incluidas las importaciones de Listas de confianza. | Obligatorio | Escribe o selecciona una carpeta con permiso de escritura. | Se rechaza una ruta vacía. Valor inicial: rakvor-out. |
| **Examinar…** | Fija el destino de los registros e informes de las operaciones, incluidas las importaciones de Listas de confianza. | Botón | Elige en el diálogo de Windows. | - |
| **Módulo PKCS#11, p. ej. C:\Program Files\Yubico\Yubico PIV Tool\bin\libykcs11.dll** | Define la ruta del módulo PKCS#11 para listar y elegir tokens. Al cambiar la ruta se borra la lista y se conservan los datos del asistente. | Obligatorio | Escribe la ruta de una biblioteca PKCS#11, como un archivo .dll en Windows. Si cambias la ruta del módulo, vuelve a listar los tokens antes de introducir el PIN. | Obligatoria para listar tokens. La ruta debe apuntar a un módulo PKCS#11 que se pueda cargar. |
| **Listar tokens** | Enumera las ranuras y los números de serie de los tokens sin pedir un PIN. Al iniciar otra consulta se borra la lista anterior, aunque la consulta falle. | Botón | Pulsa tras indicar la ruta del módulo PKCS#11. Se desactiva durante una operación. Si cambias la ruta del módulo, vuelve a listar los tokens antes de introducir el PIN. | - |
| **Nueva raíz** | Abre el asistente para crear una CA raíz interna y su clave. | Botón | Selecciona para ver el formulario. | - |
| **Importar CA existente** | Abre el asistente para gestionar localmente un certificado de CA existente y su clave correspondiente. | Botón | Selecciona para ver el formulario. | - |
| **Emitir** | Abre el asistente para emitir un certificado desde la CA abierta. | Botón | Abre una CA existente o crea una antes de ejecutar el asistente. | - |
| **Revocar** | Abre el asistente para registrar la revocación de un certificado emitido por la CA abierta. | Botón | Abre la CA emisora antes de ejecutar el asistente. | - |
| **CRL** | Abre el asistente para firmar una lista de revocación con la CA abierta. | Botón | Abre la CA emisora antes de ejecutar el asistente. | - |
| **CSR** | Abre el asistente para generar una clave y una solicitud de firma de certificado PKCS#10. | Botón | Selecciona para ver el formulario. | - |
| **Conjunto de laboratorio** | Abre el asistente para generar material de prueba reproducible. Las claves del laboratorio son públicas y se destinan solo a pruebas. | Botón | Selecciona para ver el formulario. | - |
| **Nueva carpeta de CA** | Fija el destino para Nueva raíz o Importar CA existente. | Obligatorio | Escribe la ruta de una carpeta de CA nueva o vacía. | Se rechaza una ruta vacía o un destino que ya contiene archivos. |
| **Id. de la CA** | Identifica la CA que se va a crear o importar. | Obligatorio | Escribe un identificador, p. ej., lab-issuing-2026. | Obligatorio al crear una raíz o importar una CA existente. Se rechaza un valor vacío. |
| **Sujeto** | Define el nombre distinguido de una raíz, una CSR o un certificado. Al emitir desde una CSR, deja el campo vacío para conservar su sujeto. Si escribes uno, sustituyes el sujeto completo. | Obligatorio | Separa por comas los pares ATRIBUTO=valor, p. ej., C=CO,O=Example,CN=Lab CA. | Obligatorio al crear una raíz, crear una CSR o emitir sin CSR. Los atributos del nombre distinguido deben ser válidos. |
| **Tipo de clave** | Elige el algoritmo y el tamaño o curva de una clave nueva. El perfil examiner requiere RSA. | Opcional (por defecto: rsa-4096 para una nueva raíz y rsa-3072 para CSR. En Emitir: p-384 para intermediate, p-256 para tsa y tls-server, rsa-3072 para code-signing y examiner) | Elige un tipo compatible. Si usas un token, debe admitirlo. | - |
| **Vigencia (días)** | Fija el período de validez solicitado para una raíz nueva o un certificado emitido. | Obligatorio | Escribe un número entero positivo de días. | Se rechazan los valores vacíos, cero y los que no sean enteros. Valores iniciales: 7300 para una raíz nueva y 825 al emitir. |
| **archivo cifrado** | Permite elegir entre un archivo cifrado y un token PKCS#11 para la clave. El perfil examiner siempre usa un archivo. | Opcional (por defecto: Archivo cifrado) | Selecciona archivo cifrado. | - |
| **token** | Permite elegir entre un archivo cifrado y un token PKCS#11 para la clave. El perfil examiner siempre usa un archivo. | Opcional (por defecto: Archivo cifrado) | Selecciona token. | - |
| **Archivo de clave** | Fija el destino de una nueva clave cifrada. | Opcional (por defecto: Raíz nueva: keys/&lt;ID-CA&gt;.key.p8 en la carpeta de CA. Emitir: un nombre disponible en subjects/ de la CA. CSR: la ruta de la solicitud con extensión key.p8) | Para una clave nueva, indica un archivo que aún no exista o deja el campo vacío. | - |
| **Contraseña de la clave** | Protege un nuevo archivo de clave cifrado. | Obligatorio | Escribe la contraseña en el campo oculto. Una clave nueva requiere una contraseña no vacía y su confirmación. | Se rechaza una contraseña vacía para claves nuevas. |
| **Repetir** | Confirma la contraseña de una clave nueva guardada en archivo o del paquete PKCS#12 del perfil examiner. | Obligatorio | Vuelve a escribir la contraseña correspondiente en el campo oculto. | Las dos entradas deben coincidir. |
| **Módulo PKCS#11** | Indica dónde está la biblioteca PKCS#11 para la clave en token de este asistente. | Obligatorio | Escribe una ruta o elige un token para copiar su número de serie y la ruta del módulo que lo enumeró. Cambiar el módulo borra el serial elegido y el PIN. | El modo token requiere un módulo que pueda cargarse y un número de serie. |
| **Serial del token** | Identifica el token físico para la clave. | Obligatorio | Escribe el número de serie del token o selecciónalo en la lista. | En modo token se rechaza un número de serie vacío y el módulo debe poder acceder al token. |
| **elegir…** | Copia en el asistente el número de serie y la ruta del módulo que enumeró el token. | Opcional (por defecto: Sin selección) | Selecciona un número de serie después de listar los tokens. Si cambias la ruta del módulo, vuelve a listar los tokens antes de introducir el PIN. | - |
| **Etiqueta de la clave** | Da un nombre a una clave nueva en token o registra un nombre opcional para una clave importada. | Opcional (por defecto: La raíz nueva usa el ID de la CA más el sufijo indicado abajo. Emitir usa el perfil y CSR usa csr-key. La importación lo deja vacío) | Escribe una etiqueta descriptiva. | Para una raíz, la etiqueta de la clave del token siempre termina en " [root, --confirm-root]", incluso si la personalizas. |
| **PIN del token** | Desbloquea el token para operar con una clave. | Obligatorio | Escribe el PIN del token en el campo oculto. Cambiar el módulo o el serial lo borra. | Una clave nueva en token requiere un PIN no vacío. |
| **Confirmo: crear la clave RAÍZ en este token (--confirm-root)** | Confirma la creación de una clave raíz nueva en el token seleccionado. | Obligatorio | Marca la casilla solo si es el token destinado a la raíz. | Si falta la confirmación, se rechaza la creación de la raíz en token. Casilla inicialmente desmarcada. |
| **Certificado de la CA** | Identifica el certificado de CA existente que se registrará en la nueva carpeta. | Obligatorio | Escribe la ruta del certificado, p. ej., issuing.crt. | El certificado debe poder leerse, cumplir los requisitos de CA y corresponder a la clave pública. |
| **Archivo de clave** | Localiza la clave privada existente para importar la CA. | Obligatorio | la clave cifrada existente (.p8 o .pfx) | La importación requiere un archivo de clave correspondiente. |
| **Contraseña de la clave** | Desbloquea la clave de CA importada. PKCS#8 cifrado exige una contraseña no vacía. PKCS#12 admite una contraseña vacía solo si abre el archivo. | Opcional (por defecto: Vacío) | Introduce la contraseña de la clave existente en el campo oculto. | Aunque la importación tenga éxito, Emitir y CRL rechazan una contraseña vacía. Para firmar, protege la clave con una contraseña no vacía antes de importar. |
| **Id. de clave (CKA_ID, hex)** | La importación compara el certificado con la clave pública del token para este CKA_ID. | Obligatorio | Escribe su CKA_ID de PKCS#11 en hexadecimal. | La importación no comprueba si la clave privada está disponible ni si permite firmar. |
| **PIN del token** | Si dejas el campo en blanco, se envía un PIN vacío. La política del token determina si se acepta. | Opcional (por defecto: Vacío) | Escribe el PIN del token en el campo oculto. Cambiar el módulo o el serial lo borra. | Una sesión ya autenticada puede omitir la comprobación del PIN. No intentes adivinarlo. |
| **Perfil** | Elige el perfil de emisión. La CA abierta debe permitirlo. El perfil client-internal está desactivado hasta que exista una CP/CPS. | Opcional (por defecto: examiner) | Elige un perfil habilitado. Al cambiarlo se restablece el tipo de clave. | - |
| **SAN** | Define los nombres alternativos del sujeto. Al emitir desde una CSR, deja el campo vacío para conservar sus SAN. Cualquier entrada sustituye la lista completa. | Opcional (por defecto: Ningún SAN indicado en el formulario) | Escribe valores con prefijo dns:, ip:, email: o uri:, separados por comas o espacios, p. ej., dns:host.example.org. | Un certificado tls-server necesita al menos un SAN de tipo DNS o IP, con o sin CSR. |
| **SAN** | Define los nombres alternativos del sujeto para el certificado del servidor. | Obligatorio | Escribe valores con prefijo dns:, ip:, email: o uri:, separados por comas o espacios, p. ej., dns:host.example.org. | Un certificado tls-server necesita al menos un SAN de tipo DNS o IP, con o sin CSR. |
| **Desde un CSR** | Usa una solicitud existente para emitir un certificado. El perfil examiner siempre crea una clave nueva en archivo. | Opcional (por defecto: Desactivada) | Marca la casilla para indicar la ruta de la CSR. Se conservan los datos anteriores. Revisa el sujeto y los SAN antes de emitir. | Si el campo del sujeto o de los SAN está vacío, se usa el valor correspondiente de la CSR. Si está rellenado, lo sustituye. |
| **Sujeto** | Deja el campo vacío para conservar el sujeto de la CSR. Si escribes uno, sustituyes el sujeto completo. | Opcional (por defecto: Vacío) | Separa por comas los pares ATRIBUTO=valor, p. ej., C=CO,O=Example,CN=Lab CA. | - |
| **request.csr** | Identifica la solicitud existente al emitir desde una CSR. | Obligatorio | Escribe la ruta de la solicitud PKCS#10 cuando la casilla esté marcada. | La solicitud debe poder leerse y superar las comprobaciones de la CA emisora. |
| **Contraseña o PIN de la clave de la CA** | Desbloquea la clave de firma de la CA abierta para emitir certificados o generar una CRL. | Obligatorio | Escribe la contraseña de la clave de la CA o el PIN del token en el campo oculto. Cambiar la carpeta de la CA lo borra. | Emitir y CRL rechazan el campo vacío. La política del token regula el acceso. Una sesión autenticada puede omitir la comprobación del PIN. No intentes adivinarlo. |
| **Contraseña del .p12** | Protege el paquete PKCS#12 que se genera para el perfil examiner. | Obligatorio | Escribe y confirma la contraseña en los campos ocultos. | El perfil examiner requiere una contraseña no vacía y una confirmación idéntica. |
| **Certificado** | Identifica el certificado emitido cuya revocación se va a registrar. | Obligatorio | Elige un certificado emitido y aún no revocado en la lista de la CA abierta. | Selecciona un número de serie emitido que aún no se haya revocado. |
| **Motivo** | Registra el motivo de la revocación en el registro de la CA. | Opcional (por defecto: unspecified) | Elige un motivo de la lista. | - |
| **Revocado el** | Fija la fecha y hora efectiva de revocación que registra la CA. | Opcional (por defecto: La hora actual si se deja vacío) | Escribe una fecha (AAAA-MM-DD) o una fecha y hora RFC 3339, p. ej., 2026-06-01T12:00:00Z. | - |
| **Próxima actualización en (días)** | Fija el número de días hasta la próxima actualización de la CRL. | Obligatorio | Escribe un número entero positivo de días. | Se rechazan los valores vacíos, cero y los que no sean enteros. Valor inicial: 30. |
| **Archivo CSR a escribir** | Fija dónde se escribirá la nueva solicitud de firma de certificado. | Obligatorio | Escribe una ruta de salida, p. ej., host.csr. | Indica una ruta de salida no vacía a un archivo que aún no exista. |
| **Conjunto** | Selecciona el conjunto de casos de laboratorio que se generará. | Opcional (por defecto: full) | Elige full o minimal. | - |
| **Semilla** | Fija la semilla para reproducir el material de laboratorio. | Obligatorio | Escribe un número entero no negativo. | Se rechazan los valores vacíos y los que estén fuera del rango de enteros sin signo de 64 bits. Valor inicial: 1. |
| **Hora base** | Fija el momento de referencia para las fechas del conjunto de laboratorio. | Opcional (por defecto: 2026-01-01T00:00:00Z, también si se deja vacío) | Escribe una fecha y hora en formato RFC 3339. | - |
| **Carpeta (vacía o inexistente)** | Fija dónde se escribirán los archivos de laboratorio y los hallazgos esperados. | Obligatorio | Escribe la carpeta de destino, p. ej., lab-full-1. | Indica una ruta no vacía a una carpeta nueva o vacía. |
| **Ejecutar** | Comprueba los datos del asistente activo e inicia la operación. Se desactiva mientras hay otra operación en curso. | Botón | Completa el asistente y la carpeta de ejecuciones. Para Emitir, Revocar o CRL, abre primero la CA. | - |
| **Abrir carpeta** | Abre la carpeta de resultados indicada por la operación, si está disponible. | Botón | Pulsa cuando la operación devuelva una carpeta. | - |
| **Abrir informe** | Abre el archivo report.txt de la operación. | Botón | Pulsa cuando la operación tenga una carpeta de informes. | - |
| **Abrir carpeta de logs** | Abre la carpeta de registros de la operación. | Botón | Pulsa cuando la operación tenga una carpeta de registros. | - |

Qué escribe y muestra:

- Las operaciones escriben report.json y report.txt en &lt;ejecuciones&gt;/reports/&lt;RUN-ID&gt;/, y un registro audit.jsonl con evidencia de manipulación en &lt;ejecuciones&gt;/logs/&lt;RUN-ID&gt;/.
- Crear una raíz e importar una CA guardan sus metadatos, el certificado público de CA e issued.jsonl en la carpeta de CA elegida. Emitir guarda los certificados en certs/ y registra la emisión en issued.jsonl. La emisión para examiner escribe &lt;serie&gt;.p12 junto al archivo de clave nuevo (por defecto en subjects/).
- Revocar registra la revocación en issued.jsonl. CRL escribe crl/&lt;número&gt;.crl y crl/latest.crl. Las claves nuevas se escriben en el archivo elegido o predeterminado, o se crean en el token seleccionado.
- CSR escribe la solicitud en el archivo elegido. El conjunto de laboratorio escribe los archivos de prueba y expected_findings.json en la carpeta seleccionada. Las claves de laboratorio son públicas.
- La auditoría registra el SHA-256 de environment.json y de cada informe escrito. Según la operación, file_written registra los hashes disponibles de ca.json, certificados de CA y emitidos, nuevos archivos de clave cifrados, PKCS#12 del examinador, ambos archivos CRL, la CSR o expected_findings.json.
- Ejecuta verify-log por separado sobre audit.jsonl. El éxito indica que no se detectaron entradas editadas, eliminadas ni reordenadas. Detectar un truncamiento o una reescritura completa requiere un ancla externa. La copia legible audit.log no se verifica.

### Listas de confianza

Importa y consulta instantáneas locales de listas de confianza. El inventario registra datos de origen y una huella SHA-256. No autentica a quien publica la lista ni establece que un servicio sea de confianza en la actualidad.

1. Elige la carpeta de instantáneas y actualiza la lista si hace falta.
2. Elige XML de la UE o CSV colombiano, selecciona el archivo local y pulsa Importar.
3. Pulsa el ID de la instantánea para ver sus metadatos y servicios. Usa el filtro para reducir los resultados.
4. Marca la casilla de ancla para usar la instantánea como fuente de anclas en Analizar.

| Campo (como se ve) | Qué significa | ¿Obligatorio? | Qué escribir | No es válido si |
| --- | --- | --- | --- | --- |
| **Carpeta de instantáneas** | Fija la ubicación donde se cargan y guardan las instantáneas de las listas de confianza. | Opcional (por defecto: En Windows, %LOCALAPPDATA%/Rakvor/rv-certcheck/trust-lists. RV_CERTCHECK_DATA permite cambiar la carpeta base) | Indica la ruta de una carpeta. La lista se actualiza al salir del campo. | - |
| **Actualizar** | Vuelve a cargar las instantáneas de la carpeta indicada. | Botón | Pulsa después de cambiar la ruta o el contenido de la carpeta. | - |
| **UE (LOTL / TL XML)** | Fija el formato de importación en XML de listas de confianza de la UE. | Opcional (por defecto: Seleccionada) | Selecciona esta opción para una LOTL de la UE o una TL nacional en XML ETSI TS 119 612. | - |
| **Colombia (CSV curado)** | Fija el formato de importación en el CSV colombiano preparado para la aplicación. | Opcional (por defecto: Sin seleccionar) | Selecciona esta opción para un CSV en el formato colombiano de la aplicación. La guía de la línea de comandos indica las columnas. | - |
| **archivo XML o CSV** | Identifica la lista de confianza local que se va a importar. | Obligatorio | Escribe o selecciona la ruta al archivo XML o CSV del formato elegido. | El archivo debe existir y poder interpretarse en el formato seleccionado. |
| **Examinar…** | Identifica la lista de confianza local que se va a importar. | Botón | Elige en el diálogo de Windows. | - |
| **Importar** | Importa una instantánea fechada y registra el SHA-256 del archivo de origen. La firma XAdES de la lista queda sin verificar. | Botón | Elige el tipo y el archivo, y comprueba la carpeta de ejecuciones en Crear. La importación se desactiva durante una operación. | - |
| **Instantánea** | Carga una instantánea guardada y muestra sus metadatos y servicios. | Botón | Pulsa el ID de una instantánea. La aplicación contrasta los datos guardados con su SHA-256 registrado. | - |
| **ancla** | Añade o retira esta instantánea como fuente de anclas de confianza para Analizar. | Opcional (por defecto: Desactivada hasta que se seleccione aquí o en Analizar) | Marca o desmarca la casilla de la fila de la instantánea. | - |
| **Filtrar** | Reduce la lista de servicios que se muestran en la instantánea seleccionada. | Opcional (por defecto: Vacío. Se muestran todos los servicios) | Escribe parte de un nombre, proveedor, tipo, país o estado. No se distingue entre mayúsculas y minúsculas. | - |

Qué escribe y muestra:

- La importación escribe &lt;carpeta de instantáneas&gt;/&lt;eu o co&gt;/&lt;ID&gt;.json y su archivo auxiliar .json.sha256. La instantánea registra el SHA-256 del archivo de origen y la fecha y hora de importación.
- La importación también escribe report.json, report.txt y un registro audit.jsonl con evidencia de manipulación en reports/&lt;RUN-ID&gt;/ y logs/&lt;RUN-ID&gt;/ de la carpeta de ejecuciones de Crear.
- La vista muestra la información de los servicios guardados y el estado de la firma. La importación no verifica XAdES.
- La auditoría registra el SHA-256 de environment.json, de cada informe escrito y del JSON de la instantánea si se puede calcular su hash.
- Ejecuta verify-log por separado sobre audit.jsonl. El éxito indica que no se detectaron entradas editadas, eliminadas ni reordenadas. Detectar un truncamiento o una reescritura completa requiere un ancla externa. La copia legible audit.log no se verifica.

La evidencia nunca se modifica: las herramientas Rakvor solo la leen. Cada resultado es una señal, no un veredicto: dice lo que se observó, no lo que prueba.
<!-- help:end -->
