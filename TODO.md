# TODO

## Speed Optimizations That Preserve Security and Integrity

- [x] #1 Add deterministic protected lookup columns for searchable encrypted fields.
  - Target fields include `documentId`, `orgResourceId`, `storageId`, `type`, and user/organization identifiers used in filters.
  - Use a keyed blind index such as `HMAC(searchKey, fieldName || "\0" || plaintext)` and add SQLite indexes over those lookup columns.
  - Keep encrypted values, salts, and MAC verification unchanged.
  - Done: safer default lookup columns are applied only to `documentId`, `orgResourceId`, and `storageId` in ResourcesDB documents.

- [x] #2 Replace generated hot-loop INSERT/UPDATE SQL strings with prepared statements.
  - Use `sqlite3_prepare_v2`, `sqlite3_bind_*`, `sqlite3_step`, and `sqlite3_reset` in bulk insert/update loops.
  - Preserve existing transaction boundaries where immediate consistency requires them.
  - Done: `db.c` memory table insert and secure DB protect/unprotect update loops now use prepared statements.
  - Done: `filehandling.c` CSV and memory-table import insert builders for `meta` and `data` tables now use prepared statements.

- [x] #3 Replace request spin/yield waits with event-driven synchronization.
  - Current `sleep(cmeDefaultThreadWaitSeconds)` loops can become busy-yield loops when the wait value is zero.
  - Prefer libmicrohttpd request lifecycle handling or `pthread_cond_t` signaling.
  - Done: POST request status handoff now uses per-connection `pthread_cond_t` signaling instead of `sleep(0)` loops.

- [x] #4 Narrow the parser script Perl mutex.
  - Keep shared Perl interpreter calls serialized.
  - Move DB/file work, secure DB reconstruction, response construction, and cleanup outside the global Perl lock where possible.
  - Done: parser-script GET/HEAD now perform DB/file work before the lock, serialize only shared Perl interpreter parse/callback execution, and release the lock before response construction and cleanup.

- [x] #5 Avoid reapplying SQLite PRAGMAs on every DB open.
  - Split memory DB and file DB open setup.
  - Apply WAL/synchronous/cache settings only where they are useful and check PRAGMA errors.
  - Done: memory DB opens now bypass file-backed PRAGMAs, file create/open setup checks PRAGMA errors, and regular DB opens no longer reapply WAL mode.

- [x] #6 Cache logs table schema validation.
  - Validate/create the transactions table at startup or first use under a mutex.
  - Continue writing each log record immediately.
  - Done: logs transaction table validation now runs once per process under a mutex, recreates the table when the expected schema is missing, and leaves each log write as an immediate durable insert.

- [x] #7 Increase streaming and POST chunk sizes.
  - Raise POST processing buffer to reduce callback overhead.
  - Raise response callback page size for large responses.

- [x] #8 Batch only in-memory transformations before immediate durable saves.
  - Combine related temporary memory DB updates with prepared statements or a transaction.
  - Do not defer protected file/resources DB writes after a logical change.
  - Done: secure DB protection now batches initial data salt updates in one in-memory transaction; duplicate-column reintegration already copies rows with a prepared statement inside one in-memory transaction.

- [x] #9 Add an independent component verification script for DEBUG builds.
  - Create a script such as `TEST/run_debug_components.sh` that configures a DEBUG/TESTDATABASE install under `/tmp`, builds, installs, runs the engine non-interactively, and writes one log per component.
  - Split validation into explicit component checks instead of relying on one monolithic debug log: crypto GCM byte-string round trip, streaming symmetric crypto, digest, HMAC/PBKDF, Perl interpreter calls, engine/admin DB setup, SQLite thread safety, CSV-to-secure-DB round trip, memory-table-to-secure-DB round trip, MAC/MACProtected integrity verification, and HTTP/HTTPS web-service startup.
  - Treat each component as pass/fail by checking command exit codes plus required log markers and forbidden markers such as `CaumeDSE Error`, `FAILED`, `FAIL:`, `can't start`, crashes, assertion failures, and timeouts.
  - Run web-service checks through an approved/unsandboxed command path or a clearly documented mode because libmicrohttpd must bind local ports; fail early if the selected ports are occupied.
  - Produce a concise final summary with component names, status, log paths, elapsed time, and the first failing marker so regressions do not require manually reading the full DEBUG output.
  - Implemented in `TEST/run_debug_components.sh`.
  - Longer-term: move DEBUG tests out of `main.c` into a dedicated test executable or selectable test harness so each unit/component can run independently without starting unrelated subsystems.

- [x] #10 Migrate `ChangeLog` to GitHub-compatible Markdown.
  - Preserve the existing chronological history and author/date information.
  - Convert entries to Markdown headings and bullet lists that render cleanly on GitHub.
  - Keep GNU-style file/function references readable, using backticks for paths, symbols, commands, and literal values.
  - Add a short compatibility note if the canonical file name changes from `ChangeLog` to `CHANGELOG.md`, and update packaging or release references that still expect the old name.
  - Done: `CHANGELOG.md` is now the canonical Markdown changelog, `ChangeLog` remains as a compatibility pointer, and distribution metadata includes the Markdown file.

- [x] #11 Migrate `README` to GitHub-compatible Markdown.
  - Preserve the current installation, configuration, architecture, security, API, and examples content.
  - Convert plain-text section numbering to Markdown headings, lists, tables, and fenced code blocks where appropriate.
  - Keep command examples copy/paste-safe and annotate shell, SQL, C, JSON, Perl, or configuration snippets with fenced-code language tags when known.
  - Rename to `README.md` only after checking build, packaging, and distribution references that may still point to `README`.
  - Done: `README.md` is now the canonical Markdown README, `README` remains as a compatibility pointer, and distribution metadata includes the Markdown file.

- [x] #12 Finish and verify `/organizations/{organization}/users/{user}/roleTables` resources.
  - Review the existing `roleTables` URL routing and RolesDB table handling to identify whether the README marker is stale or the feature is only partially implemented.
  - Define the supported methods for the `roleTables` collection and `{roleTable}` resource, including exact-match filters, update parameters, and response formats.
  - Add or complete handlers for create, read, update, delete, head, and options behavior while preserving encrypted role-table storage and authorization checks.
  - Add DEBUG/component tests that create a role table, query it, update permissions, verify enforcement, and reject unauthorized access.
  - Update `README.md` to remove the `[not implemented]` marker once the behavior is verified.
  - Done: direct DEBUG coverage now verifies collection GET/OPTIONS plus resource POST/GET/PUT/HEAD/DELETE/OPTIONS, permission rejection/allowance, encrypted RolesDB access through the existing handlers, and README roleTables documentation.

- [x] #13 Implement `/organizations/{organization}/users/{user}/filterWhitelist` resources.
  - Define the whitelist data model on top of the existing ResourcesDB/AdminDB `filterWhitelist` tables, including filter attributes, allowed methods, and ownership fields.
  - Add request parsing and handlers for whitelist collection and item resources under the user resource hierarchy.
  - Enforce whitelist checks in request authorization or filtering paths before resource operations are executed.
  - Preserve encrypted internal database values, MAC verification, and existing role-table authorization semantics.
  - Add tests covering allowlisted filters, missing whitelist entries, malformed filters, and interaction with role-table permissions.
  - Document the API and remove the README hierarchy `[not implemented]` marker after verification.
  - Done: added `filterWhitelist` collection/item routing, encrypted ResourcesDB CRUD handlers for method allow filters, opt-in whitelist enforcement after role-table authorization for user-resource requests, DEBUG component coverage, and README API documentation.

- [x] #14 Implement `/organizations/{organization}/users/{user}/filterBlacklist` resources.
  - Define the blacklist data model on top of the existing ResourcesDB/AdminDB `filterBlacklist` tables, mirroring whitelist ownership and filter attributes where appropriate.
  - Add request parsing and handlers for blacklist collection and item resources under the user resource hierarchy.
  - Enforce blacklist checks before resource operations, with deny behavior taking precedence over whitelist or role-table allows when both apply.
  - Preserve encrypted internal database values, MAC verification, and existing role-table authorization semantics.
  - Add tests covering denied filters, non-matching blacklist entries, whitelist/blacklist conflicts, malformed filters, and unauthorized updates.
  - Document the API and remove the README hierarchy `[not implemented]` marker after verification.
  - Done: added `filterBlacklist` collection/item routing through the shared encrypted filter-list handler, deny-before-whitelist enforcement in permission checks, DEBUG component coverage for malformed entries and whitelist/blacklist conflicts, and README API documentation.

- [x] #15 Finish and verify `/organizations/{organization}/storage/{storage}/documentTypes` resources.
  - Review existing `documentTypes` routing and ResourcesDB table definitions to determine whether the README marker is stale or the feature is partial.
  - Define supported document type names, allowed methods, options responses, and validation rules for `{documentType}`.
  - Complete handlers so document type discovery and validation behave consistently for `file.raw`, `file.csv`, and `script.perl`.
  - Add tests for listing supported types, requesting a valid type, rejecting unsupported types, and preserving existing document upload/query behavior.
  - Update `README.md` to remove the `[not implemented]` marker once verified.
  - Done: verified documentTypes routing, documented class/resource behavior, added GET/HEAD/OPTIONS support for documentType resources, and added DEBUG/component coverage for supported and unsupported type validation.

- [x] #16 Finish and verify `/documents/{document}/parserScripts` resources.
  - Review existing `parserScripts` routing and script execution paths to determine whether the README marker is stale or the feature is partial.
  - Define the supported methods for parser script collections and `{parserScript}` resources, including script type restrictions and output formats.
  - Ensure script resources are loaded, decrypted, MAC-verified, and executed only after authorization succeeds.
  - Keep embedded Perl interpreter access serialized while moving file/DB work outside the Perl mutex where possible.
  - Add tests for valid script execution, missing scripts, unsupported script types, parser errors, and unauthorized access.
  - Document the API and remove the README hierarchy `[not implemented]` marker after verification.
  - Done: enabled parserScripts collection OPTIONS routing, verified resource OPTIONS plus missing-script GET/HEAD behavior, documented existing secure script loading and serialized Perl execution path, and added DEBUG/component coverage.

- [x] #17 Finish and verify `/documents/{document}/contentRows` resources for `file.csv`.
  - Review existing `contentRows` routing and CSV row manipulation paths to determine whether the README marker is stale or the feature is partial.
  - Define row numbering, append behavior, update semantics, delete behavior, and error codes for out-of-range rows.
  - Implement or complete handlers using in-memory transformations followed by immediate durable secure-DB/file saves.
  - Preserve CSV column integrity, encrypted part MAC verification, and column-shuffling security behavior.
  - Add tests for get, append, update, delete, invalid row indexes, missing documents, non-CSV documents, and unauthorized access.
  - Document the API and remove the README hierarchy `[not implemented]` marker after verification.
  - Done: enabled contentRows collection OPTIONS routing, verified row GET/HEAD, append-only POST, in-range PUT, DELETE persistence, invalid rows, missing documents, and non-CSV rejection, and added DEBUG/component coverage.

- [x] #18 Finish and verify `/documents/{document}/contentColumns` resources for `file.csv`.
  - Review existing `contentColumns` routing and CSV column manipulation paths to determine whether the README marker is stale or the feature is partial.
  - Define column creation, retrieval, deletion, empty-document creation, duplicate-column handling, and error behavior for missing columns.
  - Implement or complete handlers using in-memory transformations followed by immediate durable secure-DB/file saves.
  - Preserve encrypted part MAC verification and the security goal of column shuffling, including safe behavior when duplicate column names exist.
  - Add tests for get, create, delete, duplicate names, last-column deletion, missing documents, non-CSV documents, and unauthorized access.
  - Document the API and remove the README hierarchy `[not implemented]` marker after verification.
  - Done: enabled contentColumns collection OPTIONS routing, corrected column HEAD and DELETE semantics, verified column get/create/delete, duplicate rejection, empty-document creation, last-column deletion, missing documents, non-CSV rejection, and missing-key rejection, and added DEBUG/component coverage.

- [x] #19 Implement direct encrypted DB browsing resources under `/dbNames`.
  - Define the scope and security model for `/dbNames`, `{dbName}`, `/dbTables`, `{dbTable}`, `/tableRows`, `{tableRow}`, `/tableColumns`, and `{tableColumn}`.
  - Decide whether this hierarchy exposes only internal/admin databases, user data databases, or a restricted diagnostics view, and document the decision.
  - Add route parsing and handlers that never expose decrypted protected values unless the caller is authorized and supplies the required organization key.
  - Use prepared statements and strict identifier validation for database/table/row/column selectors.
  - Add tests for listing databases, listing tables, reading rows/columns, rejecting invalid identifiers, authorization failures, and SQL injection attempts.
  - Document the API and remove the README hierarchy `[not implemented]` marker after verification.
  - Done: implemented a read-only diagnostics scope for registered `file.csv` secure document databases under organization storage, with table names restricted to `data` and `meta`, positive-integer row selectors, in-memory column selection, normal secure-DB verification before reads, DEBUG/component coverage, and README documentation.

## Source Code TODO/FIXME Markers

- [x] #20 Replace `main` placeholders in Autoconf library checks with real function probes.
  - Source: `configure.ac:42`, `configure.ac:44`, `configure.ac:46`, `configure.ac:48`, `configure.ac:50`, `configure.ac:52`, `configure.ac:54`, `configure.ac:56`, `configure.ac:58`, `configure.ac:60`, `configure.ac:62`, `configure.ac:64`.
  - Done: replaced placeholder `main` checks with representative symbols for libc, libcrypt, libcrypto, libdl, libm, libmicrohttpd, libnsl, libperl, pthread, libutil, GnuTLS, and SQLite; regenerated `configure` and verified `./configure` resolves all probes.

- [x] #21 Add cloud storage wrappers for file handling.
  - Source: `filehandling.c:53`.
  - Done: added storage-provider wrappers for directory checks, file open/close, and file removal. Local filesystem behavior is preserved for provider `0`, non-local providers now fail explicitly until provider clients are implemented, and the default provider macro can be overridden at compile time.

- [x] #22 Factor common in-memory DB creation for CSV and memory-table imports.
  - Source: `filehandling.c:649`, `filehandling.c:1687`.
  - Done: factored the shared ColumnFile memory DB allocation, random filename/salt initialization, and `data`/`meta` table creation into `cmeCreateSecureDBMemColumnFiles()`, preserving the existing CSV and memory-table import return codes.

- [x] #23 Add SQL DB filename collision handling.
  - Source: `filehandling.c:148`.
  - Done: ColumnFile SQL DB filenames are regenerated with a bounded retry loop when they collide with names already generated in the current batch or with existing files in the target storage path.

- [x] #24 Factor secure DB import insertion logic into a shared helper.
  - Source: `filehandling.c:960`, `filehandling.c:2053`.
  - Done: factored duplicated CSV and memory-table secure DB `data` row insertion loops into `cmeInsertSecureDBDataRows()`, preserving caller-specific source column offsets, row-order bases, and existing public error codes.

- [x] #25 Implement MAC and protected MAC calculation during secure DB import.
  - Source: `filehandling.c:350`, `db.c:809`.
  - Done: secure DB protection now uses shared `cmeMemSecureDBStoreValueHMAC()` logic to compute and store plaintext and protected value HMACs for `MAC`, `MACProtected`, `sign`, and `signProtected` attributes, preserving the existing import and verification behavior.

- [x] #26 Verify locale settings for `printf`, including UTF-8 behavior.
  - Source: `main.c:66`, `TEST/run_debug_components.sh:193`.
  - Done: startup now fails early when `LC_CTYPE` cannot be selected or is not multibyte-capable, logs the selected locale and `MB_CUR_MAX` in DEBUG builds, and the debug component script verifies that marker.

- [x] #27 Move DEBUG tests into a dedicated executable or test harness.
  - Source: `debug_tests.c:11`, `Makefile.am:15`, `TEST/run_debug_components.sh:180`.
  - Related roadmap item: `#9`.
  - Done: added the `CaumeDSE-debug-tests` harness, moved DEBUG component execution out of `main()`, shared runtime setup/cleanup through `runtime.c`, and updated the debug component script to execute the harness.

- [x] #28 Improve administrator key screen cleanup or use a sensitive terminal I/O library.
  - Source: `engine_admin.c:46`, `engine_admin.c:437`.
  - Done: after the first-run administrator organization key is acknowledged, interactive terminals now receive ANSI clear-screen, clear-scrollback, and cursor-home controls; redirected output gets an explicit warning because it cannot be cleared.

- [x] #29 Add basic error handling for certificate file loading.
  - Source: `engine_admin.c:64`, `engine_admin.c:842`.
  - Done: HTTPS setup now loads the key, certificate, and CA certificate through a required-file helper that rejects missing paths, load errors, empty files, and null buffers with per-file diagnostics before starting the daemon.

- [x] #30 Replace temporary web-service `getchar()` waits with an exception/stop handler.
  - Source: `engine_admin.c:102`, `engine_admin.c:137`, `engine_admin.c:1122`.
  - Done: web-service setup now installs SIGINT and SIGTERM stop handlers after daemon startup, waits with `pause()` until a stop signal arrives, restores the previous handlers during cleanup, and keeps debug noninteractive runs bounded for automated checks.

- [x] #31 Process whitelist and blacklist regex filter lists in ResourcesDB.
  - Source: `engine_admin.c:217`, `engine_admin.c:1396`, `function_tests.c:1187`, `function_tests.c:1355`.
  - Related roadmap items: `#13`, `#14`.
  - Done: permission checks now load method-enabled filterWhitelist/filterBlacklist rows from ResourcesDB, evaluate orgResourceId and userResourceId as full-string POSIX extended regex filters, preserve blacklist deny precedence and whitelist opt-in enforcement, and cover regex allow/deny behavior in DEBUG component tests.

- [x] #32 Sanitize variables used in string handling and generated queries.
  - Source: `strhandling.c:292`, `strhandling.c:309`, `db.c:66`, `webservice_interface.c:544`.
  - Done: added shared SQL identifier and unsafe input checks, sanitized legacy INSERT/UPDATE builder values, and rejected unsafe web-service route/query tokens before DB processing.

- [x] #33 Verify `WHERE` usage that may not match `userId`.
  - Source: `strhandling.c:308`.
  - Done: `cmeStrSqlUPDATEConstruct()` has no current call sites and builds its `WHERE` clause from the explicit `matchColumn`/`matchValue` arguments, with identifier validation and value sanitization from item `#32`; documented that it must not assume `userId`.

- [x] #34 Add response formatting support for HTML, CSV, and other requested output types.
  - Source: `strhandling.c:376`, `webservice_interface.c:2444`, `webservice_interface.c:4113`, `webservice_interface.c:5343`.
  - Done: added a shared count response formatter for DELETE results that honors `outputType=csv` and the default/explicit HTML format, and routed existing DELETE count responses through it.

- [x] #35 Add OAuth authentication or document the required external manager layer.
  - Source: `webservice_interface.c:885`, `README.md:2182`, `common.h:64`.
  - Done: documented OAuth as an external engine-manager responsibility, clarified that CaumeDSE does not validate OAuth tokens internally, described the delegated organization/user/role/resource lifecycle, and updated source comments and OAuth field comments to match that boundary.

- [x] #36 Process storage `documentTypes` and `documents` resource tree requests.
  - Source: `webservice_interface.c:1421`, `webservice_interface.c:1438`, `webservice_interface.c:1455`, `webservice_interface.c:1472`, `function_tests.c:1487`, `TEST/run_debug_components.sh:267`.
  - Related roadmap item: `#15`.
  - Done: removed the stale dispatcher TODO, verified the main request dispatcher routes storage documentTypes class/resource and documents class/resource requests with a DEBUG noninteractive dispatcher fixture, added component-script marker coverage for those dispatcher paths, and documented the storage document-tree route roots.

- [x] #37 Move temporary POST attributes for `shuffle` and `protect` into API parameters.
  - Source: `webservice_interface.c:6256`, `webservice_interface.c:9605`, `webservice_interface.c:10686`.
  - Done: document, content-row and content-column CSV imports now derive `shuffle` and `protect` secure DB attributes from request parameters, with documented defaults and disable values.

- [x] #38 Ensure CSV upload parameters come from the API instead of predefined test values.
  - Source: `webservice_interface.c:6438`.
  - Done: CSV document uploads now take the remaining import option, `replaceDB`, from request parameters and document the accepted boolean values.

- [x] #39 Add handlers for additional file document types.
  - Source: `webservice_interface.c:6546`.
  - Done: added raw-compatible handlers for `file.txt`, `file.json`, `file.xml`, `file.html`, `file.pdf`, `file.png`, `file.jpg`, `file.gif`, `file.zip` and `file.bin`, while keeping `file.csv` and `script.perl` special.

- [x] #40 Add an optional multi-round secure overwrite scheme.
  - Source: `webservice_interface.c:7307`, `filehandling.h:83`.
  - Done: `cmeFileOverwriteAndDelete()` now supports compile-time multi-pass overwrites via `CDSE_SECURE_OVERWRITE_PASSES`, and POST temporary file cleanup uses that shared helper.

- [x] #41 Vacuum memory DBs before durable saves when requested.
  - Source: `db.c:201`.
  - Done: memory database saves can now request a pre-save `VACUUM`; CSV upload and content row/column writes expose this through the `vacuumDB` request parameter while preserving mandatory vacuuming for protected imports.

- [x] #42 Implement signing and protected signing for protected DB values.
  - Source: `db.c:1253`, `db.c:1259`, `db.c:2225`, `db.c:2231`.
  - Done: `sign` and `signProtected` now compute and verify keyed signatures for plaintext and protected data values, respectively, using the existing HMAC-backed integrity primitive. The CSV integrity component test now exercises both signing attributes together with `MAC` and `MACProtected`.

- [x] #43 Replace direct DB protect/unprotect call sites with wrapper functions.
  - Source: `db.c:2355`, `db.c:2383`.
  - Done: verified plain DB text protect/unprotect paths use `cmeProtectDBValue()` and `cmeUnprotectDBValue()` wrappers; removed the stale wrapper TODO markers. Salted protect/unprotect wrapper cleanup remains tracked separately in `#44`.

- [x] #44 Replace direct salt/protect and unprotect/unsalt call sites with wrapper functions.
  - Source: `db.c:2420`, `db.c:2461`.
  - Done: `cmeProtectDBSaltedValue()` and `cmeUnprotectDBSaltedValue()` now delegate encryption/decryption to `cmeProtectDBValue()` and `cmeUnprotectDBValue()` after adding or before removing the value salt.

- [x] #45 Replace direct `malloc` calls with an audited allocation wrapper.
  - Source: `common.h:50`.
  - Done: project allocation calls are now routed through `cmeMalloc()` and `cmeRealloc()` wrappers that log failed non-zero-size allocations with source file and line information.

- [x] #46 Read globals from a configuration file.
  - Source: `common.h:51`.
  - Done: startup now loads runtime globals from `caumedse.conf` (or `CDSE_CONFIG_FILE`) and applies the existing `CDSE_DEFAULT_ENC_ALG` environment override after validating cipher names.

- [x] #47 Standardize IDD usage and avoid direct use of numeric IDs and column names.
  - Source: `common.h:132`.
  - Done: added central IDD table-name and URL-parameter-name helpers, and replaced hard-coded internal DB column/table names in admin bootstrap, ColumnFile DB creation, and LogsDB transaction handling with IDD constants.

- [x] #48 Research secure memory clearing and memory locking for sensitive data.
  - Source: `engine_interface.c:310`, `engine_interface.c:1583`.
  - Done: added `OPENSSL_cleanse()`-based secure memory clearing helpers plus best-effort `mlock()`/`munlock()` wrappers, then replaced optimizer-sensitive manual `memset()` wipes for decrypted document IDs.

- [x] #49 Verify salt requirements and fail on invalid salts.
  - Source: `engine_interface.c:1053`.
  - Done: `cmePostProtectDBRegister()` now rejects caller-supplied protected DB salts unless they are exactly `evpSaltBufferSize * 2` hex characters; omitted salts still use the existing generated-salt path.

- [x] #50 Evaluate whether another random source is needed for systems without `/dev/random` or `/dev/urandom`.
  - Source: `crypto.c:436`.
  - Done: `cmeSeedPrng()` now uses OpenSSL platform seeding via `RAND_poll()`/`RAND_status()` and treats `/dev/random` and `/dev/urandom` as optional extra entropy sources when present.

- [x] #51 Add full webservice startup HTTP(S) component coverage without `--skip-web`.
  - Source: `TEST/run_debug_components.sh:20`, `TEST/run_debug_components.sh:164`, `TEST/run_debug_components.sh:322`.
  - Goal: make the default `TEST/run_debug_components.sh` path reliable for routine full HTTP and HTTPS startup verification, including port availability, generated certificate/key loading, webservice startup markers, bounded noninteractive shutdown, and failure diagnostics when either protocol cannot start.
  - Done: default component verification now runs full web startup coverage with a 120s executable timeout, validates HTTP/HTTPS ports before launch, checks explicit HTTP/HTTPS startup-and-shutdown PASS markers, verifies nonzero certificate/key file reads without hard-coded byte counts, and reports startup failures with protocol and port diagnostics.

- [x] #52 Verify and document the test database default password.
  - Source: `TEST/testDB_opt_cdse/ResourcesDB`, `README.md`, `function_tests.c`.
  - Goal: use repository history and HTTPS fixture checks to identify the actual default password/key for the committed test databases, update documentation and tests that still reference stale values, and explain why `password1` is not accepted when it is not the fixture key.
  - Done: documented that the current committed fixture uses `0CDBB9AF76AF43BDB72E095989E612CC` for `EngineAdmin` / `EngineOrg`, that older history used `6DA74D788E0A33A0272252796EF0748A`, and that `password1` is only a generated document/resource fixture key. Verified current component coverage with `TEST/run_debug_components.sh --skip-build --skip-web` and `CDSE_DEBUG_TEST_TIMEOUT=120s`.

- [x] #53 Add live HTTP(S) API flow coverage to the DEBUG verifier.
  - Source: `TEST/run_debug_components.sh`, `debug_tests.c`, `README.md`.
  - Goal: verify more than socket startup by driving authenticated web requests through both HTTP and HTTPS, including organization creation, CSV upload, content row and column queries, Perl script upload, and parser script execution.
  - Done: `CaumeDSE-debug-tests --web-service http|https` now holds a selected DEBUG web service open until SIGTERM, and `TEST/run_debug_components.sh` uses `curl` to run the live API flow over both protocols with temporary organization/storage resources, CSV/Perl fixtures, and a per-run HTTPS client certificate chain signed by the committed test CA fixture.

- [x] #54 Clean up generated verification artifact stash.
  - Source: `stash@{0}` (`codex-generated-verification-artifacts`), local build outputs.
  - Goal: remove stale local generated artifacts from the post-verification workflow without losing source changes or useful diagnostics.
  - Plan:
    - Batch 1: inspect the stash metadata and file list, separating tracked generated files from untracked build products.
    - Batch 2: confirm the stash contains no source, documentation, test fixture, or configuration changes worth preserving.
    - Batch 3: drop only the generated-artifact stash, leave unrelated older stashes untouched, and verify the worktree remains clean.
  - Done: inspected `codex-generated-verification-artifacts`, confirmed it contained only generated build/dependency outputs (`.Po`, `.o`, generated binaries, `Makefile`, `config.*`), dropped that stash, and left unrelated older stashes untouched.

- [x] #55 Use document storage paths when deleting secure DB column files.
  - Source: `engine_interface.c:566`.
  - Goal: make `cmeDeleteSecureDB()` delete column files from the storage path associated with the secure document instead of assuming `cmeDefaultFilePath`.
  - Plan:
    - Batch 1: trace `cmeDeleteSecureDB()` callers and ResourcesDB document metadata to identify the authoritative storage path available during deletion.
    - Batch 2: update deletion path construction to use the provided or document-defined storage path, preserving existing local filesystem behavior and secure cleanup semantics.
    - Batch 3: add DEBUG/component coverage that creates a secure document under a non-default storage path, deletes it, and verifies ResourcesDB rows and column files are both removed.
  - Done: `cmeDeleteSecureDB()` now builds secure column file delete paths from the supplied storage path with the previous default path as a fallback, and DEBUG component coverage verifies replacement removes old column files created under a non-default storage directory.

- [x] #56 Add Python parser script support.
  - Source: `webservice_interface.c:8771`, `webservice_interface.c:9002`.
  - Goal: support `script.python` parser scripts alongside `script.perl` for parser script resources while preserving encrypted script loading, authorization, and secure temporary-file cleanup.
  - Plan:
    - Batch 1: define the `script.python` document type behavior, accepted URL/resource semantics, output contract, and interpreter/runtime dependency expectations.
    - Batch 2: add type validation, upload/storage handling, and parser dispatch so `script.perl` continues through the existing Perl path while `script.python` uses a Python execution path with bounded inputs and sanitized temporary files.
    - Batch 3: add DEBUG/component and live HTTP(S) coverage for Python script upload and parser execution, including missing-script, unsupported-type, parser-error, and unauthorized-access cases.
  - Done: added `script.python` as a supported raw script document type, dispatch parserScripts requests to `python3` with secure temporary input/output CSV files, documented the Python parser contract, added a Python parser fixture, and extended live HTTP(S) verifier coverage for upload and parser execution.

- [x] #57 Add live web verification coverage for all API features.
  - Source: `TEST/run_debug_components.sh`, DEBUG web-service harness, API resource handlers.
  - Goal: provide an unsandboxed live HTTP(S) verification mode that exercises every documented API feature end-to-end, not only startup and a representative document/parser flow.
  - Plan:
    - Batch 1: inventory documented API resources, methods, required parameters, output formats, and existing DEBUG/component coverage to define the live coverage matrix.
    - Batch 2: extend the live verifier to run only under explicit unsandboxed execution, allocate isolated ports/storage, create disposable organizations/users/resources, and clean up after each scenario.
    - Batch 3: add live HTTP and HTTPS scenarios for organizations, users, storage, documentTypes, documents, content rows/columns, parser scripts, roleTables, filterWhitelist/filterBlacklist, DB browsing, and negative authorization/error cases.
    - Batch 4: report per-feature PASS/FAIL markers and request/response log paths so failures are diagnosable without reading the full DEBUG log.
  - Done: `TEST/run_debug_components.sh` now reports per-feature live HTTP/HTTPS PASS/FAIL markers with body/meta log paths, creates disposable organizations, users, storage, documents, role/filter rules and scripts, and verifies documentTypes, document metadata, content, contentRows/contentColumns, parserScripts, DB browsing, roleTables, filterWhitelist/filterBlacklist, cleanup, and representative negative routes over both protocols.

- [x] #58 Improve DEBUG verifier runtime and focused rerun ergonomics.
  - Source: `TEST/run_debug_components.sh`.
  - Goal: keep full DEBUG/live API coverage available while making routine iteration faster and easier to diagnose after failures.
  - Plan:
    - Batch 1: add explicit TODO tracking and inspect where the verifier spends time after live API coverage expansion.
    - Batch 2: add focused execution switches for live-only reruns and protocol selection without weakening the default full verifier path.
    - Batch 3: report elapsed time for major steps and live API feature checks so slow regressions are visible in the summary.
    - Batch 4: validate syntax plus focused and full-compatible verifier modes, then document the completed workflow in this TODO item.
  - Done: `TEST/run_debug_components.sh` now supports `--live-only` focused reruns, `--web-protocol=http|https|both` live protocol selection, elapsed-time reporting for build/debug-engine steps and live API feature checks, and protocol-aware port validation. Focused runs showed secure CSV reads, DB browsing, and parser execution as the slow live checks under DEBUG logging, while HTTP-only and HTTPS-only live reruns now avoid rebuilding, component extraction, and the unselected protocol.

- [x] #59 Reduce slow live verifier secure CSV checks.
  - Source: `TEST/run_debug_components.sh`, `TEST/testfiles/randomdata-620_A.csv`, `TEST/testfiles/CSVtest.csv`.
  - Goal: keep live route coverage broad while reducing the slow secure CSV read, DB browsing, and parser checks identified by #58.
  - Plan:
    - Batch 1: compare live verifier fixture size and route markers to determine whether the broad live flow needs the large CSV fixture.
    - Batch 2: switch the live verifier to a smaller fixture when coverage only needs representative secure CSV rows, preserving document/content/parser/DB browsing assertions.
    - Batch 3: validate focused HTTP and HTTPS live-only modes and compare elapsed timings against the #58 baseline.
    - Batch 4: update this TODO with the measured impact and any remaining bottlenecks.
  - Done: added `TEST/testfiles/live-api-small.csv` with the same `name,lastName,employeeId,salary` schema and representative first-row/parser values, and switched the live API upload to that fixture. Focused HTTP and HTTPS live runs still verify document/content/parser/DB browsing markers, while the previously slow secure CSV upload/read/browse/parser checks dropped from roughly 16-17s each to mostly 1-2s under DEBUG logging.

- [x] #60 Create a comprehensive cryptography and data security tutorial.
  - Source: `TUTORIAL.md`, `README.md`, CaumeDSE cryptographic/data-security implementation and API examples.
  - Goal: create a tutorial that teaches core cryptographic and data security concepts through CaumeDSE as an applied example, explaining how its features use strong security concepts and where operational boundaries remain.
  - Plan:
    - Batch 1: outline the tutorial structure, covering threat models, encryption, authenticated encryption, hashing, HMAC, PBKDF/key derivation, salting, protected indexes, MAC/signature concepts, secure deletion, TLS/client certificates, authorization, audit logs, and secure parser execution.
    - Batch 2: map each concept to concrete CaumeDSE features, code paths, configuration, API examples, and verifier coverage so readers can connect theory to implementation.
    - Batch 3: write `TUTORIAL.md` with practical examples, diagrams or tables where useful, and explicit notes about what CaumeDSE protects, what it does not protect, and how to operate it safely.
    - Batch 4: cross-link the tutorial from `README.md`, validate examples against current fixtures/API routes, and run documentation/spell checks or targeted verifier commands as appropriate.
  - Done: added `TUTORIAL.md` covering threat models, key handling, salts, PBKDF2, AES-GCM encryption, HMAC/MACProtected integrity, secure CSV/raw-file storage, protected lookup indexes, TLS client certificates, role/filter authorization, parser execution, secure deletion, audit logs, verifier usage, and operational boundaries. Linked the tutorial from `README.md` and validated the documentation references plus `TEST/run_debug_components.sh --skip-build --skip-web`.

- [x] #61 Add live verifier API coverage matrix output.
  - Source: `TEST/run_debug_components.sh`, live HTTP(S) API checks, README API resource tree.
  - Goal: make live API coverage visible as a clear matrix instead of requiring maintainers to infer coverage from shell code.
  - Plan:
    - Batch 1: inventory current `live_api_check` calls and define matrix columns for protocol, feature, method, expected status, marker, elapsed time, and log paths.
    - Batch 2: have the verifier emit a stable coverage table or CSV artifact while preserving the current PASS/FAIL summary.
    - Batch 3: document how to compare coverage after route changes and validate HTTP-only, HTTPS-only, and both-protocol runs.
  - Done: `TEST/run_debug_components.sh` now writes `live-api-coverage.csv` and `live-api-coverage.txt` under the verifier log directory and appends the fixed-width matrix plus artifact paths to `summary.txt`. Each live request row records protocol, feature, inferred HTTP method, expected and actual status, curl result, marker status, pass/fail state, elapsed time, and body/meta log paths. Documented the artifacts in README and TUTORIAL, and validated `bash -n TEST/run_debug_components.sh`, `TEST/run_debug_components.sh --live-only --web-protocol=http`, and `TEST/run_debug_components.sh --live-only --web-protocol=https`; each focused live run produced 41 live request rows and passed with `42 passed, 0 failed, 10 skipped`.

- [x] #62 Harden parser script execution limits.
  - Source: `webservice_interface.c`, `TEST/run_debug_components.sh`, `TEST/testfiles/test.py`, `TEST/testfiles/test.pl`.
  - Goal: bound parser-script execution and output so scripts that process decrypted CSV data cannot hang a worker indefinitely or create unbounded response data.
  - Plan:
    - Batch 1: add explicit parser execution limits for child-process parser runtimes, starting with Python timeout and output-file byte caps.
    - Batch 2: add shared parser result-size validation for both Perl and Python results, with clear DEBUG/error diagnostics and secure temporary-file cleanup on timeout/error paths.
    - Batch 3: add focused DEBUG/live verifier fixtures for normal parser execution, timeout, oversized output, and temporary-file cleanup behavior.
    - Batch 4: document the limits and the remaining parser-runtime boundaries, then validate syntax, component markers, and focused live parser flows.
  - Done: added compile-time parser limits for Python child-process timeout, Python output-file size, and shared parser result-table cells; Python parser temp files are still securely overwritten/deleted on timeout and oversized-output paths. Added live verifier fixtures for timeout and oversized output, extended HTTP/HTTPS live parser checks, documented the limits in README and TUTORIAL, and validated `bash -n TEST/run_debug_components.sh`, `make`, `TEST/run_debug_components.sh --skip-build --skip-web`, `TEST/run_debug_components.sh --web-protocol=http`, and `TEST/run_debug_components.sh --live-only --web-protocol=https`. Embedded Perl helper tests share the result-table cap; parserScripts Perl isolation was completed later in #73 and common child controls were completed in #74.

- [x] #63 Add live negative authorization scenarios.
  - Source: `TEST/run_debug_components.sh`, roleTables/filterWhitelist/filterBlacklist routes, TLS client certificate setup.
  - Goal: increase confidence that authorization failures are enforced over live HTTP(S), not only representative component tests.
  - Plan:
    - Batch 1: define negative cases for denied role/filter combinations, wrong user, missing org key, invalid client certificate, and forbidden document access.
    - Batch 2: add isolated live requests that assert the expected 401/403/404 responses without weakening cleanup.
    - Batch 3: validate both HTTP and HTTPS focused modes and document any protocol-specific authentication differences.
  - Done: added isolated live negative authentication checks before disposable resource setup: missing all credentials and missing `orgKey` over HTTP/HTTPS, plus missing client certificate and user/certificate CN mismatch over HTTPS. These rows are captured in the live API coverage matrix. Documented the negative live coverage in README and TUTORIAL, and validated `bash -n TEST/run_debug_components.sh`, `TEST/run_debug_components.sh --live-only --web-protocol=http` (`44 passed, 0 failed, 10 skipped`), and `TEST/run_debug_components.sh --live-only --web-protocol=https` (`46 passed, 0 failed, 10 skipped`). Role/filter deny behavior remains covered by DEBUG component tests because the disposable live setup intentionally starts with `CDSE_DEBUG_TEST_SKIP_AUTHZ=1` to bootstrap per-run organizations and storage.

- [x] #64 Create API reference examples from live verifier fixtures.
  - Source: `README.md`, `TEST/run_debug_components.sh`, live API fixture data.
  - Goal: provide tested, minimal API examples without further expanding the main README.
  - Plan:
    - Batch 1: extract the current live verifier flow into a concise examples outline for organization, storage, user, document, parser, and DB browsing operations.
    - Batch 2: add `API_EXAMPLES.md` with curl examples aligned to the live verifier fixtures and documented authentication parameters.
    - Batch 3: cross-link the examples from README and validate example routes against live verifier behavior.
  - Done: added `API_EXAMPLES.md` with curl examples derived from the live verifier flow, covering authentication negatives, organization/storage/user setup, documentTypes, role/filter resources, secure CSV upload/content, rows/columns, secure DB browsing, parser scripts, cleanup, and verifier commands. Linked it from README and validated the examples against the current live verifier route names and committed fixtures.

- [x] #65 Add CI-friendly verifier profile.
  - Source: `TEST/run_debug_components.sh`, build/test workflow.
  - Goal: keep full local verification available while providing a practical PR/CI smoke profile.
  - Plan:
    - Batch 1: define the minimum CI smoke set: syntax/build, component markers, and one selected live protocol.
    - Batch 2: add a verifier switch such as `--ci-smoke` that selects the bounded profile without changing the default full run.
    - Batch 3: document expected runtime, prerequisites, exit behavior, and failure artifacts.
  - Done: added `--ci-smoke` to `TEST/run_debug_components.sh`. The profile keeps the normal configure/build/check/install path, component marker extraction, and DEBUG web startup checks, then runs one live API protocol instead of both. It defaults to HTTP live coverage and accepts `--ci-smoke --web-protocol=https` to select HTTPS. Documented the command in README, TUTORIAL, API_EXAMPLES, and AGENTS, and validated `bash -n TEST/run_debug_components.sh` plus `TEST/run_debug_components.sh --ci-smoke` (`73 passed, 0 failed, 1 skipped`).

- [x] #66 Add AI-safe API usage examples.
  - Source: `AI_USAGE.md`, `API_EXAMPLES.md`, live verifier fixtures.
  - Goal: document safe patterns for LLM agents and automation that call CaumeDSE without leaking keys or over-broad access.
  - Plan:
    - Batch 1: outline safe agent workflows for scoped org keys, least-privilege users, parser-script restrictions, audit logs, and cleanup.
    - Batch 2: add `AI_USAGE.md` with concrete examples and explicit anti-patterns for prompts, logs, and generated scripts.
    - Batch 3: cross-link from README/API examples and validate examples against current verifier routes.
  - Done: added `AI_USAGE.md` with AI-agent boundaries, least-privilege
    workflow guidance, secret-safe shell setup, narrow request examples,
    parser-script review guardrails, redacted verifier usage, anti-patterns, and
    validation commands. Linked it from README and API_EXAMPLES.

- [x] #67 Add machine-readable OpenAPI spec.
  - Source: `README.md`, `API_EXAMPLES.md`, `TEST/run_debug_components.sh`.
  - Goal: make CaumeDSE easier for AI agents, SDK generators, docs tooling, and API validators to consume.
  - Plan:
    - Batch 1: inventory documented REST resources, methods, parameters, status codes, and response formats.
    - Batch 2: add `openapi.yaml` for the stable documented routes, starting with live-verifier-covered resources.
    - Batch 3: add a lightweight validation check that compares key examples or route names against the spec.
  - Done: added `openapi.yaml` for the stable README/API_EXAMPLES/live-verifier route surface, including organizations, users, storage, documentTypes, documents, content, contentRows/contentColumns, parserScripts, role/filter resources, and secure DB browsing. Added `TEST/validate_openapi_routes.sh`, wired it into the DEBUG verifier summary, and linked the spec from README/API_EXAMPLES.

- [x] #68 Add JSON output mode for key API resources.
  - Source: `webservice_interface.c`, response formatting helpers, README/API examples.
  - Goal: provide structured responses that are easier for AI agents and modern clients to parse than HTML or CSV.
  - Plan:
    - Batch 1: identify shared response-formatting helpers and the safest initial resources to support.
    - Batch 2: add `outputType=json` for documentTypes, documents, content rows/columns, dbNames/dbTables, parserScripts, and role/filter reads.
    - Batch 3: extend DEBUG/live verifier coverage and document JSON examples.
  - Done: added JSON table/count response formatting with escaping and `application/json` headers, added JSON handling for the special `documentTypes` collection route, documented `outputType=json`, updated OpenAPI response metadata, and extended DEBUG plus live HTTP verifier coverage for documentTypes, documents, content rows/columns, dbNames/dbTables/tableRows/tableColumns, parserScripts, and role/filter reads.

- [x] #69 Add AI agent integration sample.
  - Source: `samples/ai-agent/`, `API_EXAMPLES.md`, verifier fixtures.
  - Goal: show a guarded end-to-end Python agent workflow using CaumeDSE APIs.
  - Plan:
    - Batch 1: define a minimal scripted workflow for create org/storage, upload CSV, query rows/columns, run parser, and cleanup.
    - Batch 2: add a sample Python client with guardrails to avoid putting org keys or sensitive data in prompts/logs.
    - Batch 3: document setup, expected outputs, and validation against DEBUG/live verifier fixtures.
  - Done: added `samples/ai-agent/guarded_agent_workflow.py` and README documentation. The sample uses environment-based secrets, redacted request logging, reviewed verifier fixtures, narrow JSON row/column/parser queries, an LLM-safe prompt preview, and best-effort cleanup of uploaded documents, storage, and user resources. Linked the sample from README, AI_USAGE, and API_EXAMPLES.

- [x] #70 Add redaction mode for logs and verifier artifacts.
  - Source: DEBUG logging, `TEST/run_debug_components.sh`, live coverage artifacts.
  - Goal: reduce accidental disclosure of org keys, `newOrgKey`, certificate paths, and sensitive query values during AI-assisted debugging and CI runs.
  - Plan:
    - Batch 1: identify log and metadata paths that currently include secrets or sensitive request values.
    - Batch 2: add a config/env-controlled redaction mode for live verifier artifacts and selected DEBUG diagnostics.
    - Batch 3: validate that pass/fail diagnostics remain useful while secrets are masked.
  - Done: added opt-in `CDSE_VERIFY_REDACT=1` support to the DEBUG verifier.
    Redacted runs mask `orgKey`, `newOrgKey`, selected credential-style request
    parameters, and generated certificate/key paths in `summary.txt`, live
    request body/meta artifacts, the full DEBUG run log, component extract logs,
    and live service logs while preserving statuses, markers, elapsed times, and
    artifact names. Documented the mode in README, TUTORIAL, API_EXAMPLES, and
    AGENTS.

- [x] #71 Add MCP server prototype.
  - Source: new `samples/mcp-server/` or `samples/ai-agent/`, REST API examples.
  - Goal: expose safe CaumeDSE operations through Model Context Protocol tools for AI assistants.
  - Plan:
    - Batch 1: define a minimal tool surface such as list document types, upload CSV, query column, run parser, and cleanup workspace.
    - Batch 2: implement a prototype MCP wrapper that calls the REST API with scoped credentials.
    - Batch 3: document security boundaries and avoid exposing raw org keys or unrestricted parser execution.
  - Done: added `samples/mcp-server/`, a stdio JSON-RPC MCP prototype with an
    allow-listed tool surface for disposable workspace setup, document-type
    listing, reviewed CSV/parser uploads, bounded column/parser queries, and
    cleanup. The wrapper reads credentials from `CDSE_MCP_*` environment
    variables, redacts secret query parameters in request logs, avoids exposing
    org keys through tool schemas/results, and documents client configuration
    plus security boundaries for parser and CSV handling.

- [x] #72 Add prompt-injection resistant parser-script guidance.
  - Source: `TUTORIAL.md`, parser script docs, `TEST/testfiles/`.
  - Goal: help users treat CSV contents and generated parser scripts as untrusted inputs in LLM-connected systems.
  - Plan:
    - Batch 1: document prompt-injection and data-exfiltration risks specific to parser scripts and CSV content.
    - Batch 2: add safe parser-script patterns and review checklists for generated Perl/Python scripts.
    - Batch 3: link the guidance from parser documentation and AI usage examples.
  - Done: expanded `AI_USAGE.md`, `TUTORIAL.md`, README parser-script docs,
    and AI/MCP sample READMEs with prompt-injection guidance for CSV cells and
    parser output, generated-script review rules, safe deterministic parser
    patterns, and explicit data-exfiltration anti-patterns. Marked the Python
    parser fixture as a reviewed offline fixture.

- [x] #73 Move Perl parser execution out of the main process.
  - Source: `webservice_interface.c`, `perl_interpreter.c`, parser script docs, live verifier parser checks.
  - Goal: reduce the blast radius of malicious or buggy `script.perl` documents by running Perl parser code in a child process instead of the embedded interpreter inside the CaumeDSE server process.
  - Plan:
    - Batch 1: define a child-process Perl parser contract that preserves the current callback/output semantics or introduces a compatible CSV-in/CSV-out wrapper.
    - Batch 2: implement child-process Perl execution with secure temporary input/output files and remove request-time parser callbacks from the shared embedded interpreter path.
    - Batch 3: extend DEBUG/live verifier coverage for normal Perl parser execution, parser errors, timeout, oversized output, and cleanup.
  - Done: parserScripts now run `script.perl` documents through a child `perl`
    process with a generated compatibility runner that preserves
    `cmePERLProcessColumnNames` and `cmePERLProcessRow` behavior over secure
    temporary CSV input/output files. Perl requests now share the same timeout,
    output-size, result-table-size, and cleanup flow used for Python child
    parsers. Added live verifier fixtures/checks for Perl timeout and oversized
    output, and updated README/TUTORIAL parser isolation docs.

- [x] #74 Add common sandbox controls for child-process parsers.
  - Source: `webservice_interface.c`, parser script execution helpers, build configuration.
  - Goal: apply consistent process-level limits and containment to `script.python` and future child-process `script.perl` execution.
  - Plan:
    - Batch 1: introduce a shared parser-child launcher that uses absolute interpreter paths, a minimal environment, closed inherited file descriptors, and explicit working directories.
    - Batch 2: add OS resource limits for CPU time, address space, file size, process count, and open files where supported.
    - Batch 3: document platform support and add verifier cases that prove limits fail closed.
  - Done: added a shared parser child launcher used by both Perl and Python
    parserScripts. The launcher uses compile-time absolute interpreter paths,
    runs children from the secure temporary directory, supplies a minimal
    `PATH`/locale environment, redirects stdio to `/dev/null`, closes inherited
    file descriptors above stderr, and applies supported `setrlimit()` caps for
    CPU time, output file size, address space, open files, and process count
    before `execve()`. Updated
    README/TUTORIAL documentation; existing live timeout and oversized-output
    verifier cases now exercise the common child launcher for both runtimes.

- [x] #75 Harden parser temporary file creation.
  - Source: `webservice_interface.c`, `filehandling.c`, secure deletion helpers.
  - Goal: eliminate parser temp-file race and symlink risks by creating input/output files atomically with strict permissions in a private parser temp directory.
  - Plan:
    - Batch 1: replace random temp-path generation for parser files with exclusive creation such as `mkstemp` or `open(O_CREAT|O_EXCL)` plus restrictive modes.
    - Batch 2: ensure parser temp directories have strict ownership/permissions and are configurable separately from general storage.
    - Batch 3: add tests for cleanup, collision handling, and refusal to follow pre-existing symlinks.
  - Done: added `CDSE_PARSER_TMP_FILE_PATH` and shared filehandling helpers
    that create parser temp files atomically with `mkstemp()`, verify the
    parser temp directory is a service-owned `0700` real directory, verify
    created files are single-link regular files, and force `0600` file mode.
    Parser input/output, Perl runner, and decrypted script temp files now use
    the exclusive helper. Added DEBUG verifier coverage for cleanup, collision
    handling, strict modes, and refusal to use a symlink temp directory.

- [x] #76 Add optional network and filesystem isolation for parser child processes.
  - Source: parser child launcher, deployment docs, verifier environment.
  - Goal: enforce the existing guidance that parser scripts must not open network connections or read arbitrary host files.
  - Plan:
    - Batch 1: evaluate portable containment options and Linux-specific hardening such as unprivileged users, namespaces, chroot, seccomp, or container profiles.
    - Batch 2: add opt-in isolation settings that fail closed when requested isolation cannot be applied.
    - Batch 3: document operational requirements and add negative fixtures for network and outside-file access where the platform supports enforcement.
  - Done: added opt-in parser child isolation controls that can be set at
    compile time or through service environment variables. `no_new_privs` and
    private network namespace isolation are supported on Linux, and optional
    `chroot()` filesystem isolation is supported when deployments provide a
    prepared parser jail. Requested isolation fails closed when the OS or
    service privileges cannot apply it. Added optional live verifier fixtures
    for network access and outside-file access, plus deployment documentation
    for platform and jail requirements.

- [x] #77 Add parser execution audit and policy controls.
  - Source: `webservice_interface.c`, resources/roles DB handling, AI usage docs.
  - Goal: make parser execution decisions visible and policy-driven so deployments can restrict high-risk scripts before runtime.
  - Plan:
    - Batch 1: add parser policy metadata for allowed script types, reviewed status, interpreter path, timeout profile, and isolation profile.
    - Batch 2: record structured audit events for parser upload, execution, timeout, limit rejection, and cleanup failure without logging secrets or raw CSV contents.
    - Batch 3: document least-privilege parser roles and extend verifier checks for policy allow/deny behavior.
  - Done: parser execution now evaluates policy metadata from the script
    document `resourceInfo` before decrypting or running the script. Deployments
    can restrict allowed parser document types, require `parser.reviewed:true`,
    and require interpreter, timeout, and isolation profile metadata to match
    runtime settings. Parser upload, policy allow/deny, execution success,
    timeout, limit rejection, and decrypted-temp cleanup failure audit lines
    include IDs, script type, method, and result status without org keys, raw
    scripts, or CSV content. Live verifier uploads reviewed metadata, checks
    audit markers, and can run a reviewed-policy deny case for unreviewed
    scripts.

- [x] #78 Stop HTTPS startup failures from logging TLS private keys.
  - Source: `engine_admin.c`, DEBUG verifier startup checks.
  - Goal: ensure web-service startup failures never print PEM certificate/key contents or other TLS key material.
  - Done:
    - Replaced PEM-body error logging with file path/context-only diagnostics.
    - Added a verifier check that forces an HTTPS startup failure and asserts no private-key PEM markers are emitted.

- [x] #79 Redact DEBUG logs that expose org keys and decrypted values.
  - Source: `engine_interface.c`, `crypto.c`, shared redaction helpers.
  - Goal: make DEBUG/ERROR diagnostics safe to retain by default.
  - Done:
    - Replaced plaintext `orgKey` and `newOrgKey` DEBUG parameter prints with redacted markers.
    - Replaced protected-value, decrypted-value, and key diagnostics in crypto and secure DB helpers with length-only context.
    - Added live verifier checks that fail on secret-bearing DEBUG diagnostics.

- [x] #80 Redact request URLs and cap logged request values.
  - Source: `webservice_interface.c`, transaction logging, live verifier redaction.
  - Goal: prevent request logs from storing credentials or unbounded user-controlled strings.
  - Done:
    - Redacted credential-like query parameters and HTTP headers before constructing transaction log entries.
    - Added per-value and whole-field caps for logged request URLs, request headers, and response headers.
    - Added a live unauthenticated LogsDB probe that verifies secret redaction and long-value truncation.

- [x] #81 Modernize password-based key derivation defaults.
  - Source: `common.h`, `crypto.c`, storage metadata/version handling.
  - Goal: replace outdated KDF settings with migration-safe modern defaults.
  - Done:
    - Added KDF profile constants and changed the default PBKDF2 profile for new protected data to HMAC-SHA256 with 10,000 iterations.
    - Preserved read compatibility by retrying decrypt operations with the legacy PBKDF2-HMAC-SHA1/2,000 profile when the default profile fails.
    - Added DEBUG verifier coverage for the new default profile and legacy decrypt fallback, and updated PBKDF documentation.

- [x] #82 Harden HTTP TLS-auth bypass controls.
  - Source: `configure.ac`, `common.h`, `webservice_interface.c`, verifier profiles.
  - Goal: prevent test-only HTTP TLS-auth bypass from being accidentally enabled in deployable builds.
  - Done:
    - Added configure and compile-time guards so `--enable-BYPASSTLSAUTHINHTTP` is accepted only with DEBUG/test builds.
    - Made HTTP TLS-auth bypass state visible in DEBUG startup and request diagnostics without logging secrets.
    - Added verifier checks for release-profile bypass rejection and DEBUG HTTP bypass diagnostics.

- [x] #83 Add a machine-readable AI agent capability manifest.
  - Source: `webservice_interface.c`, `openapi.yaml`, AI/MCP docs, live verifier.
  - Goal: let AI agents and MCP clients discover safe CaumeDSE capabilities before sending credentials or invoking data routes.
  - Done:
    - Added public `GET /agentCapabilities` and `OPTIONS /agentCapabilities` JSON responses with auth requirements, preferred formats, parser policy state, route summaries, and documentation links.
    - Documented the manifest in README/API examples and OpenAPI.
    - Added live verifier and OpenAPI route validation coverage for the manifest.

- [x] #84 Add delegated scoped agent tokens.
  - Source: auth boundary docs, external manager integration, roles/filter setup helpers.
  - Goal: let agents use short-lived least-privilege delegated credentials instead of full organization keys.
  - Plan:
    - Batch 1: define delegated-token semantics, scope claims, expiry, revocation, and how external managers map tokens to CaumeDSE delegated users.
    - Batch 2: add a sample token broker workflow that creates narrow user/role/filter resources and never exposes `orgKey` to the model.
    - Batch 3: add verifier coverage for allowed and denied delegated scopes.
  - Done: documented delegated tokens as an external-manager concern rather
    than an in-engine bearer-token validator, added
    `samples/delegated-token-broker/` with a standard-library Python broker
    sample that mints signed opaque tokens, validates scopes/expiry/revocation,
    maps them to broker-held delegated CaumeDSE user/org credentials, and can
    provision read-only role/filter rows. Added verifier coverage through the
    broker offline self-test for allowed scope, denied scope, expiry, and
    revocation, and linked the sample from README, AI usage, AI-agent, and MCP
    docs.

- [x] #85 Add JSON error envelopes and request IDs.
  - Source: `webservice_interface.c`, transaction logging, OpenAPI.
  - Goal: make API failures easy for agents to parse and correlate with audit logs.
  - Plan:
    - Batch 1: define stable `error.code`, `error.message`, `httpStatus`, `requestId`, and `safeForAgent` fields.
    - Batch 2: add request-id generation/propagation to response headers and transaction logs.
    - Batch 3: convert common authentication, authorization, not-found, and method errors to JSON when `outputType=json`.
  - Done: added per-connection `X-Request-Id` generation in the web-service
    response path and included the header in the same response-header list
    logged to LogsDB. Added centralized JSON error envelopes for non-HEAD
    failures when `outputType=json` is requested, mapping common status codes
    to stable `error.code`, `error.message`, `httpStatus`, `requestId`, and
    `safeForAgent` fields. Extended live verifier coverage for JSON
    authentication, not-found, method-not-allowed, forbidden, and request-id
    markers, and documented the contract in README, API examples, AI usage,
    and OpenAPI.

- [x] #86 Add agent-safe paginated read and schema metadata endpoints.
  - Source: resource handlers, `openapi.yaml`, AI/MCP samples.
  - Goal: reduce large unbounded responses and give agents stable schemas before reading data.
  - Plan:
    - Batch 1: document and validate pagination parameters for JSON reads.
    - Batch 2: add document/table schema metadata routes for columns, row counts, document types, and parser policy metadata.
    - Batch 3: extend MCP and AI-agent samples to use schema discovery before row/column reads.
  - Done: added validated JSON `limit`/`offset` handling with pagination
    metadata to shared table responses, added document and secure DB table
    schema JSON endpoints with column, row-count, pagination, and parser-policy
    metadata, extended live verifier coverage, updated OpenAPI/docs, and taught
    the AI-agent and MCP samples to discover schema before bounded reads.

- [x] #87 Add an AI-generated parser upload/review workflow.
  - Source: parser script resources, parser policy metadata, verifier fixtures.
  - Goal: keep generated parser scripts pending until reviewed and allow safe sample execution before full runs.
  - Done:
    - Batch 1: defined pending/reviewed parser metadata and provenance fields such as generator, prompt hash, reviewer, and review time.
    - Batch 2: added static checks and sample-row preview execution for parser candidates.
    - Batch 3: added live verifier coverage for pending deny, reviewed allow, and preview-only execution.

- [x] #88 Add structured JSON audit logs for agent activity.
  - Source: transaction logging, parser audit lines, docs.
  - Goal: make agent actions, policy decisions, and parser execution reviewable by machines without scraping text logs.
  - Done:
    - Batch 1: defined JSON audit event schemas for auth, authorization, request, parser policy, parser upload/execution, and cleanup.
    - Batch 2: emitted structured `CaumeDSE AuditJSON: ` events alongside existing text diagnostics without changing LogsDB storage.
    - Batch 3: added an agent-readable recent-audit sample and live verifier checks for JSON parsing, required categories, and redaction.

- [x] #89 Promote the MCP prototype into a supported read-only tool surface.
  - Source: `samples/mcp-server/`, `AI_USAGE.md`, live verifier.
  - Goal: provide a stable MCP interface for agents to inspect CaumeDSE data with narrow permissions.
  - Done:
    - Batch 1: aligned supported MCP tools with `/agentCapabilities` and OpenAPI route names.
    - Batch 2: added schema validation, pagination, and safer result truncation to read tools.
    - Batch 3: added a smoke test that runs MCP initialize/tools/list/tool calls against the live verifier service.

- [x] #90 Add an AI agent cookbook and operational checklist.
  - Source: `AI_USAGE.md`, `samples/`, README.
  - Goal: make safe agent deployments repeatable for integrators.
  - Done:
    - Batch 1: added recipes for read-only document inspection, parser review/upload, audit review, and cleanup.
    - Batch 2: added deployment checklist entries for HTTPS, scoped delegated users, parser isolation, log redaction, and model prompt boundaries.
    - Batch 3: cross-linked cookbook recipes from README, API examples, MCP docs, and OpenAPI/capability metadata.

- [x] #91 Add an agent RAG data connector sample.
  - Source: `samples/agent-rag-connector/`, `samples/mcp-server/`, `AI_USAGE.md`, `openapi.yaml`.
  - Goal: show how an AI agent can retrieve CaumeDSE CSV data as bounded, schema-aware, model-ready snippets without exposing organization keys or broad sensitive rows.
  - Plan:
    - Batch 1: define a document/column allowlist configuration format with per-column redaction rules, row limits, and request-id capture.
    - Batch 2: implement a Python connector that reads `/agentCapabilities`, fetches schema metadata, validates requested columns, applies pagination limits, and emits sanitized JSON for downstream model context.
    - Batch 3: add fixtures that include sensitive and prompt-injection-style CSV cells, plus offline/live smoke checks proving redaction, bounds, and prompt-boundary behavior.
    - Batch 4: document setup, threat boundaries, broker/MCP integration options, and validation commands; link the sample from README and AI usage docs.
  - Done: added `samples/agent-rag-connector/` with a dependency-free Python
    CLI, allowlisted config, per-column redaction rules, sensitive and
    prompt-injection-style fixture data, offline fixture mode, live CaumeDSE
    capability/schema/column reads, request-id capture, model-ready JSON
    output, README documentation, README/AI_USAGE links, an offline verifier
    self-test, and a live verifier smoke check against the existing uploaded
    CSV document.

- [x] #92 Add a secure document review workspace sample.
  - Source: `samples/review-workspace/`, parser script resources, delegated-token broker sample, `AI_USAGE.md`.
  - Goal: provide a human-in-the-loop application that uploads documents, previews schemas and rows, reviews generated parser scripts, approves or rejects parser metadata, and exports redacted audit summaries.
  - Plan:
    - Batch 1: define the workspace flow for disposable organization/storage setup, reviewer assignment, parser candidate upload as pending, preview-only execution, promotion to reviewed metadata, and cleanup.
    - Batch 2: implement a small local web application or Python service that keeps CaumeDSE credentials in the server environment and exposes only bounded review actions to the browser or bot.
    - Batch 3: integrate delegated-token authorization for bot-assisted suggestions while requiring human approval before full parser execution.
    - Batch 4: add README documentation, safe fixture data, and focused verifier coverage for approve, reject, preview, reviewed-run, and cleanup paths.
  - Done: added `samples/review-workspace/` with a dependency-free Python
    service/CLI, safe and unsafe parser fixtures, CSV preview fixture, local
    approve/reject state machine, static parser checks, reviewed/rejected
    parser metadata generation, redacted audit export, live CaumeDSE commands
    for workspace creation, CSV upload, pending parser upload, schema read,
    preview-only execution, approve/reject metadata update, reviewed execution,
    and cleanup. Added README/AI_USAGE links and verifier self-test coverage
    for preview, approval, rejection, unsafe approval denial, and redacted audit
    export.

- [x] #93 Add a compliance audit dashboard sample.
  - Source: `samples/audit-dashboard/`, structured `CaumeDSE AuditJSON` service logs, `live-api-coverage.csv`, `AI_USAGE.md`.
  - Goal: make CaumeDSE traceability easier for operators and AI-assisted incident review by summarizing auth, authorization, parser policy, parser execution, request, and cleanup events without exposing secrets or raw CSV content.
  - Plan:
    - Batch 1: extend the recent-audit parsing logic into a reusable parser that groups events by request ID, user, organization, route, decision, status, and parser policy outcome.
    - Batch 2: implement a lightweight local dashboard or static HTML report generator with filters for denied auth, parser-policy denials, cleanup failures, and broad-read indicators.
    - Batch 3: add redacted export output suitable for issue reports or model context, preserving diagnostic fields while masking credentials, certificate paths, and sensitive parameters.
    - Batch 4: document how to run against DEBUG verifier logs and add smoke tests using committed representative audit fixtures.
  - Done: added `samples/audit-dashboard/` with a dependency-free Python
    parser/report generator, representative `CaumeDSE AuditJSON` and
    `live-api-coverage.csv` fixtures, redacted JSON export, static HTML report
    rendering, grouping by request ID/user/category/outcome, findings for
    denied events, parser policy denials, parser execution issues, cleanup
    failures, failed verifier coverage, and broad-read indicators. Added
    README/AI_USAGE links and verifier self-test coverage.

- [x] #94 Define the HerraduraKEx at-rest crypto design and algorithm selection.
  - Source: `crypto.c`, `crypto.h`, `common.h`, `configure.ac`, `Makefile.am`, upstream `Caume/HerraduraKEx` `README.md`, `llms.txt`, `spec/herradura-protocol-spec.json`, `docs/INTRODUCTION.md`, `docs/TUTORIAL.md`, and `herradura.h`.
  - Goal: scope HerraduraKEx support to internal CaumeDSE encryption at rest for values stored in SQLite-backed databases, without changing TLS channel encryption or HTTP transport behavior.
  - Plan:
    - Document the current OpenSSL EVP path, PBKDF profile, salt handling, GCM tag handling, HMAC handling, and every call site that encrypts or verifies data before it reaches ResourcesDB, ColumnFile DBs, or related SQLite storage.
    - Define explicit non-goals: no TLS ciphersuite changes, no HTTPS certificate changes, no HKEX-GF transport handshake, no public-key document sharing, and no signature workflow in the initial implementation.
    - Select `herradura-hske-nla1-aead-256` as the first candidate profile for protected SQLite value encryption, using upstream `hske_nl_aead_encrypt()` and `hske_nl_aead_decrypt()` where arbitrary-length plaintext support is confirmed.
    - Evaluate `herradura-hske-duplex-256` as the preferred arbitrary-length AEAD profile if its C API is cleaner for variable-size database fields than the HSKE-NL-A1 AEAD wrapper.
    - Keep `herradura-hske-nla2-256` as an optional experimental profile only when a reversible permutation mode is specifically useful; do not make it the default storage profile.
    - Use `hfscx-256` or `hfscx-256-ds` only for Herradura-native MAC or domain-separated integrity experiments after AEAD storage framing is stable; preserve existing HMAC-SHA256 behavior for compatibility unless a migration plan exists.
    - Exclude `hske` from PQC recommendations because upstream marks it classical, and exclude `hpke-stern`, `hpke-stern-kem`, and `hpks-stern` from production storage use because upstream marks the Stern flows demo-only or dependent on missing production decoder/round settings.
    - Defer `hkex-rnl` to a future key-wrapping or offline key-establishment design; it is not needed for direct encryption of SQLite data at rest.
  - Done: added `HERRADURAKEX_AT_REST_PLAN.md` with the current CDSE storage
    crypto baseline, HerraduraKEx upstream findings, explicit non-goals for
    TLS and public-key workflows, recommended PQC-oriented at-rest algorithms,
    excluded algorithms, ciphertext framing direction, associated-data
    guidance, compatibility rules, verification requirements, and the proposed
    implementation order.

- [x] #95 Add optional HerraduraKEx build and dependency integration.
  - Source: `configure.ac`, `Makefile.am`, `crypto.c`, `crypto.h`, upstream `herradura.h`, and upstream `bindings/ffi/`.
  - Goal: make HerraduraKEx available as an opt-in internal crypto provider without affecting default OpenSSL builds.
  - Plan:
    - Add a configure option such as `--enable-HERRADURAKEX` or `--with-herradurakex=PATH` that defaults off and leaves current builds byte-for-byte behaviorally unchanged.
    - Decide whether to vendor a reviewed `herradura.h` snapshot or consume an installed header; complete a license compatibility review first because the GitHub repository reports a non-standard `Other` license.
    - Prefer direct C header integration over the current FFI shim for PQC storage profiles, because upstream documents the FFI as exposing only the classical HKEX-GF, HSKE, HPKS, and HPKE quartet and not the NL/PQC or Stern APIs.
    - Add compile checks for `herradura.h`, expected constants such as 256-bit keys, and the selected AEAD entry points.
    - Keep all HerraduraKEx code behind compile-time guards so unsupported builds reject Herradura algorithm names with a clear error instead of silently falling back to OpenSSL.
    - Add build documentation that names the exact upstream commit or release used for review.
  - Done: added an opt-in `--enable-HERRADURAKEX` configure path with
    `--with-herradurakex=DIR` include discovery, direct `herradura.h` checks,
    256-bit key constant checks, HSKE-NL AEAD entry point checks, a
    `CDSE_ENABLE_HERRADURAKEX` compile-time feature macro, Makefile include
    flag propagation, and build-status documentation tied to reviewed upstream
    commit `13e5fb0346ca5ec81202dee8bb3302633780ec35`. Runtime Herradura
    algorithm dispatch remains deferred to TODO #96 and TODO #97.

- [x] #96 Add a storage crypto profile abstraction for non-EVP algorithms.
  - Source: `crypto.c`, `crypto.h`, `common.h`, ResourcesDB metadata handling, ColumnFile metadata handling, and existing encryption algorithm configuration paths.
  - Goal: allow CaumeDSE to dispatch between existing OpenSSL EVP algorithms and HerraduraKEx storage profiles while preserving backward compatibility for existing encrypted databases.
  - Plan:
    - Introduce internal profile metadata for algorithm id, provider, key length, nonce length, salt length, tag length, AEAD support, and ciphertext framing version.
    - Keep existing OpenSSL EVP algorithm names mapped to the current `cmeCipherByteString()` behavior.
    - Add Herradura algorithm ids such as `herradura-hske-nla1-aead-256` and, if selected by TODO #94, `herradura-hske-duplex-256`.
    - Define a stable protected-value frame for Herradura ciphertexts, including magic/version, algorithm id or compact profile id, nonce, tag, and ciphertext bytes.
    - Define associated data inputs for SQLite at-rest encryption, favoring stable metadata such as algorithm id, salt, database role, table/field scope, and immutable document or storage identifiers; avoid mutable metadata that would break normal updates.
    - Ensure salt/PBKDF handling remains explicit and versioned so current key derivation can coexist with any future Herradura-specific KDF profile.
  - Done: added `cmeCryptoProfile` metadata and lookup helpers, dynamic
    OpenSSL EVP profile resolution, planned HerraduraKEx storage profile ids,
    provider/key/nonce/salt/tag/AEAD/frame metadata, provider-aware default
    algorithm validation, an OpenSSL-only guard in `cmeCipherByteString()`, and
    DEBUG component coverage proving existing EVP profiles still resolve while
    Herradura profiles remain metadata-only until TODO #97 implements wrappers.

- [x] #97 Implement HerraduraKEx at-rest encryption and decryption wrappers.
  - Source: `crypto.c`, `crypto.h`, selected upstream `herradura.h` APIs, and DEBUG crypto component tests.
  - Goal: add round-trip encryption support for HerraduraKEx-protected SQLite values through the same internal encryption interfaces CaumeDSE already uses.
  - Plan:
    - Convert CDSE byte keys, nonces, plaintext, ciphertext, and tags into the upstream HerraduraKEx C structures without leaking temporary material.
    - Implement encrypt and decrypt paths for the selected AEAD profile, returning authentication failure distinctly from parse, unsupported-algorithm, and allocation failures.
    - Preserve existing OpenSSL GCM tag behavior for current algorithms and keep Herradura framing separate to avoid ambiguous ciphertext parsing.
    - Cleanse or tightly scope derived keys, nonces, tags, and temporary buffers before returning from error paths.
    - Add negative tests for wrong key, wrong salt, modified nonce, modified tag, modified ciphertext, truncated frame, unsupported profile id, and malformed associated data.
    - Add mixed-profile tests proving old AES-protected values and new Herradura-protected values can be read in the same DEBUG environment.
  - Done: added guarded HerraduraKEx byte-string wrapper paths for
    `herradura-hske-nla1-aead-256` and `herradura-hske-duplex-256`, a
    versioned `CDSEHKX1` frame with profile id, flags, nonce, tag, and
    ciphertext, PBKDF2-HMAC-SHA256 key derivation into 32-byte Herradura keys,
    AAD binding for CDSE domain/profile/salt, authentication-failure handling,
    buffer cleansing on cleanup paths, and DEBUG coverage proving default
    builds reject Herradura encryption when the provider is not compiled in.
    Default-profile enablement and SQLite metadata migration remain deferred to
    TODO #98.

- [x] #98 Add SQLite metadata, configuration, and migration safeguards for Herradura profiles.
  - Source: ResourcesDB schema usage, ColumnFile DB metadata, organization/storage configuration flows, `README.md`, `TUTORIAL.md`, and live verifier setup.
  - Goal: make HerraduraKEx storage encryption opt-in, discoverable, and reversible without forcing automatic migration of existing encrypted data.
  - Plan:
    - Store the exact Herradura algorithm/profile id wherever CaumeDSE currently records encryption algorithm metadata.
    - Reject Herradura profile requests at configuration time when the binary was built without HerraduraKEx support.
    - Keep existing databases readable without metadata rewrites, and allow mixed old/new encrypted records during phased adoption.
    - Do not auto-migrate existing SQLite data; define a separate explicit re-protect or export/import workflow for later implementation.
    - Add diagnostics that distinguish unsupported algorithm, missing build support, failed authentication, and corrupted ciphertext frame.
    - Document rollback expectations: existing AES data remains usable, while Herradura-protected data requires a Herradura-enabled binary.
  - Done: Herradura-enabled builds now allow HSKE-NL-A1 AEAD and HSKE duplex
    as explicit default storage profiles while default builds reject those
    names. Herradura protected values carry the exact compact profile id in the
    `CDSEHKX1` frame, decrypt dispatch uses that embedded metadata, and
    unframed legacy protected values fall back to `aes-256-gcm` when a
    Herradura profile is configured for new writes. HMAC key derivation and
    engine-admin startup validation now use storage profile metadata instead of
    requiring the default profile to be an OpenSSL EVP cipher. No SQLite data is
    rewritten automatically; AES rows remain readable and Herradura rows require
    a Herradura-enabled binary.

- [x] #99 Add verifier and component coverage for Herradura at-rest encryption.
  - Source: `debug_tests.c`, `function_tests.c`, `TEST/run_debug_components.sh`, live verifier fixtures, and crypto DEBUG markers.
  - Goal: prove HerraduraKEx storage profiles protect SQLite data at rest and fail closed on tampering.
  - Plan:
    - Add DEBUG component tests for profile lookup, frame encode/decode, encryption/decryption, and all negative authentication cases from TODO #97.
    - Add live verifier coverage that creates a Herradura-enabled organization/storage profile, uploads CSV data, reads it back through normal APIs, and confirms protected storage bytes differ from plaintext.
    - Add tamper fixtures for nonce, tag, ciphertext, salt, and algorithm metadata where practical.
    - Add skip behavior when HerraduraKEx support is not compiled in, so default CI remains stable.
    - Include focused HTTP and HTTPS verifier modes only to prove normal API behavior still works; do not test or alter TLS channel algorithms.
    - Record performance smoke numbers for representative small and large field values without making throughput a pass/fail gate.
  - Batch 1 done: extended DEBUG crypto coverage for Herradura wrong-key,
    wrong-salt, tampered tag, tampered nonce, tampered ciphertext, unsupported
    profile id, truncated frame, embedded profile decrypt, legacy AES fallback,
    and duplex round trip. `TEST/run_debug_components.sh` now supports
    `CDSE_VERIFY_HERRADURAKEX_DIR` for opt-in Herradura builds, optional
    `CDSE_VERIFY_HERRADURAKEX_DEFAULT_PROFILE`, and a Herradura component marker
    group that skips cleanly when the provider is not requested.
  - Done: live verifier runs with `CDSE_VERIFY_HERRADURAKEX_DIR` now default to
    `herradura-hske-nla1-aead-256` unless another Herradura profile is supplied,
    upload and read back the normal CSV fixture through the existing HTTP/HTTPS
    API flow, upload a larger CSV for timing-only smoke data, scan the backing
    SQLite files for decoded `CDSEHKX1` frames/profile id `1`, and fail if
    representative plaintext values appear in the SQLite-backed storage. Default
    verifier runs skip the Herradura-specific live checks.

- [x] #100 Document HerraduraKEx PQC storage recommendations and operational boundaries.
  - Source: `README.md`, `TUTORIAL.md`, `API_EXAMPLES.md`, `AI_USAGE.md`, and upstream `Caume/HerraduraKEx` documentation.
  - Goal: give operators, developers, and AI agents clear guidance for when and how to use HerraduraKEx inside CaumeDSE.
  - Plan:
    - Recommend `herradura-hske-nla1-aead-256` as the initial PQC-oriented at-rest encryption candidate when upstream arbitrary-length AEAD behavior is validated in CDSE tests.
    - Recommend `herradura-hske-duplex-256` for evaluation when CDSE needs a direct arbitrary-length AEAD interface for variable-size SQLite fields.
    - Mark `herradura-hske-nla2-256` experimental for storage unless a specific reversible-permutation use case is documented.
    - Mark `hfscx-256` and `hfscx-256-ds` as candidate Herradura-native hash/MAC primitives, not replacements for existing compatibility MACs in the first implementation.
    - Explicitly state that `hkex-rnl` is a future key-wrapping or key-establishment candidate, not a direct SQLite field encryption algorithm.
    - Explicitly state that `hpke-stern`, `hpke-stern-kem`, and `hpks-stern` are not recommended for production CDSE storage until upstream production decoder and round requirements are satisfied.
    - Explain that HerraduraKEx support is opt-in, experimental until reviewed, and scoped to data encryption at rest; TLS channel encryption remains configured through the existing OpenSSL/HTTPS stack.
  - Done: added operator, tutorial, API-example, and AI-agent guidance for
    HerraduraKEx at-rest storage profiles. The docs recommend
    `herradura-hske-nla1-aead-256` as the initial PQC-oriented candidate,
    position `herradura-hske-duplex-256` for evaluation, keep
    `herradura-hske-nla2-256` experimental, defer `hkex-rnl` to key wrapping or
    key establishment, keep `hfscx-256`/`hfscx-256-ds` as future MAC/hash
    candidates, exclude Stern HPKE/HPKS profiles from production storage, and
    state that HerraduraKEx changes only SQLite-backed at-rest protection, not
    TLS channel encryption.

- [x] #101 Add independent tests for Herradura cryptographic algorithms.
  - Source: upstream `Caume/HerraduraKEx` reference tests or examples, `herradura.h`, `crypto.c`, `function_tests.c`, and `TEST/run_debug_components.sh`.
  - Goal: verify HerraduraKEx primitives independently from the CaumeDSE SQLite at-rest wrapper so CDSE can distinguish upstream algorithm behavior from CDSE framing, PBKDF, metadata, or storage bugs.
  - Plan:
    - Add deterministic known-answer tests for the Herradura algorithms CDSE exposes or plans to expose, starting with `herradura-hske-nla1-aead-256` and `herradura-hske-duplex-256`.
    - Cover fixed keys, nonces, associated data, plaintext sizes including empty, one-byte, block-boundary, multi-block, and multi-kilobyte inputs.
    - Add negative authentication tests that mutate key, nonce, tag, ciphertext, associated data, and algorithm/profile selection without involving SQLite storage.
    - Add independent tests for `hfscx-256` and `hfscx-256-ds` once CDSE evaluates them as future hash/MAC candidates.
    - Add skip behavior for default builds without `--enable-HERRADURAKEX`, while making Herradura-enabled verifier runs fail clearly on upstream API drift or changed test vectors.
    - Prefer upstream-reviewed vectors where available; if CDSE must generate vectors, record the HerraduraKEx commit, generator command, inputs, outputs, and review status in committed test fixtures.
  - Done: added `testHerraduraIndependent()` to call upstream `herradura.h`
    primitives directly, independent from CDSE SQLite storage, PBKDF, and
    `CDSEHKX1` framing. Coverage now includes hard-coded deterministic vectors
    for HSKE-NL-A1 AEAD, HSKE duplex, empty plaintext tags, HFSCX-256, and
    HFSCX-256-DS; fixed-size round trips for empty, one-byte, boundary,
    multi-block, and multi-kilobyte inputs; and negative direct API checks for
    mutated key, nonce, associated data, ciphertext, tag, and wrong profile
    selection. Vector provenance is recorded in
    `TEST/testfiles/herradurakex-independent-vectors.txt`. The DEBUG verifier now
    has a separate `herradurakex_independent` component that skips without a
    requested Herradura provider and fails Herradura-enabled runs on vector/API
    drift.

- [x] #102 Add an explicit key rotation and re-protect service.
  - Source: `crypto.c`, `db.c`, `engine_interface.c`, `webservice_interface.c`, ResourcesDB/ColumnFile DB metadata, `README.md`, `TUTORIAL.md`, and `TEST/run_debug_components.sh`.
  - Goal: let operators rotate organization keys or migrate selected protected values between storage profiles, including AES-to-Herradura transitions, without automatic background migration.
  - Plan:
    - Define an explicit re-protect command/API workflow that requires current key material, new key material, target storage profile, and an operator-confirmed scope.
    - Support dry-run inventory reporting for affected organizations, storage resources, documents, tables, row counts, profile ids, and legacy unframed AES values.
    - Re-encrypt values through existing protect/unprotect wrappers so profile metadata, salts, `CDSEHKX1` frames, and legacy AES fallback behavior stay consistent.
    - Preserve rollback expectations by allowing staged migration and mixed AES/Herradura data until the operator commits the final scope.
    - Add failure-safe journaling or resumable checkpoints so interrupted migrations do not leave ambiguous key/profile state.
    - Add DEBUG and live verifier coverage for key rotation, profile migration, wrong-key rejection, partial-scope migration, dry-run output, and rollback/readback behavior.
  - Batch 1: added `cmeReprotectDBSaltedValue()` as a strict per-value re-protect primitive for explicit workflows, including dry-run length reporting, source-key rejection, target profile selection, new salt generation, AES key rotation, and AES/Herradura migration/rollback DEBUG component markers when the provider is enabled.
  - Batch 2: added `cmeInventoryMemSecureDBReprotect()` for read-only column-file dry-run inventory, reporting meta/data row counts, protect metadata rows, protected value scope, source/target profiles, and legacy AES versus Herradura-framed protected values without mutating the DB.
  - Batch 3: added `cmeReprotectMemSecureDB()` as an explicit DB-level re-protect service for protected column-file rows, with dry-run reporting, wrong source-key rejection, single-transaction mutation, target-profile metadata update, new row/meta salts, new-key readback coverage, and fail-closed rejection for MAC/sign metadata until the dedicated recomputation workflow is implemented.
  - Batch 4: documented the operator-held backup/journal/checkpoint workflow for explicit key/profile rotation, including dry-run inventory review, per-ColumnFile checkpoints before mutation/after transaction/after readback, secret-free journal records, mixed AES/Herradura staged migration, and restore-or-old-checkpoint rollback expectations.
  - Batch 5: added `samples/reprotect-workflow/` with a secret-free scope format, redacted journal/checkpoint planning, mixed AES/Herradura inventory preservation, MAC/sign fail-closed validation, README guidance, and an offline verifier self-test.
  - Batch 6: added re-protect journal resume/status reporting so saved plans can identify pending, resumable, complete, and blocked ColumnFile steps without exposing checkpoint paths or key material.
  - Batch 7: added secret-free re-protect operator command templates for dry-run and commit phases, using key-file environment variables and exact storage/document/profile scope.
  - Batch 8: added re-protect journal step updates so operators can record pending, resumable, complete, and blocked states after checkpoints, mutation, or readback without exposing secrets.
  - Batch 9: added re-protect final closeout reporting for complete journals, including row totals, incomplete-step detection, and old-key destruction safeguards.
  - Batch 10: added a re-protect journal gate that exits non-zero until every selected ColumnFile step is marked complete, suitable for operator runbooks and CI checks.
  - Batch 11: added redacted re-protect audit event export for per-ColumnFile step state and journal closeout outcomes without key material or checkpoint paths.
  - Batch 12: added re-protect checkpoint manifests with stable checkpoint IDs for each ColumnFile phase while keeping local checkpoint paths out of model-visible output.
  - Batch 13: added an ordered re-protect operator runbook that chains checkpoint, dry-run, commit, journal update, and final gate phases without embedding key material.
  - Batch 14: added re-protect scope diffing so operators can compare current and baseline migration scopes before running key/profile changes.
  - Batch 15: added re-protect journal action-item export for incomplete or blocked ColumnFile steps.
  - Batch 16: added a re-protect handoff pack that bundles journal status, action items, checkpoint IDs, and audit event counts for operator/bot handoff.
  - Batch 17: added a final re-protect completion check for all journal steps, post-readback checkpoint IDs, audit closeout events, and operator-held old-key destruction.

- [x] #103 Harden verifier web startup diagnostics and reliability.
  - Source: `engine_admin.c`, `debug_tests.c`, `TEST/run_debug_components.sh`, libmicrohttpd startup options, generated test certificates, and live verifier logs.
  - Goal: make HTTP/HTTPS verifier startup failures actionable and reduce false failures when local ports, daemon flags, certificates, or environment limits prevent `MHD_start_daemon()` from starting.
  - Plan:
    - Add preflight diagnostics for selected HTTP/HTTPS ports, bind address, process ownership, certificate/key/CA readability, libmicrohttpd version, and relevant daemon flags.
    - Improve `cmeWebServiceSetup()` error reporting with errno-adjacent context where available and distinct diagnostics for HTTP, HTTPS, certificate loading, signal-handler setup, and daemon startup.
    - Add fallback or configurable alternate port selection for verifier runs when the default ports are unavailable.
    - Capture startup diagnostics into dedicated verifier logs and include concise failure hints in `summary.txt`.
    - Add DEBUG component tests for expected startup failure redaction and verifier self-tests for port validation, timeout behavior, and skipped live-flow handling.
  - Batch 1: added webservice preflight self-tests for TCP port validation, a dedicated `webservice-startup-preflight.log` with selected protocol/ports, curl/libmicrohttpd availability, listener diagnostics, and certificate readability/size checks, plus richer `cmeWebServiceSetup()` HTTP/HTTPS daemon-start failure diagnostics with daemon flags, thread limits, connection limits, and errno context.
  - Batch 2: added verifier-side automatic alternate-port selection for occupied default HTTP/HTTPS ports, preserving explicit operator-selected ports as fail-fast choices, recording auto-port settings in the preflight log, and extending preflight helper self-tests for environment flag and avoid-port behavior.
  - Batch 3: added concise `HINT` lines to verifier summaries for web startup, port-selection, invalid-port, occupied-port, and missing-curl failures so operators can jump directly to preflight logs, selected ports, auto-port settings, and errno diagnostics.

- [x] #104 Add a guarded write-capable MCP service sample.
  - Source: `samples/mcp-server/`, `samples/delegated-token-broker/`, `AI_USAGE.md`, `openapi.yaml`, live verifier routes, and delegated-token patterns.
  - Goal: provide an MCP sample that can perform controlled writes while keeping organization keys out of model context and requiring explicit guardrails for mutations.
  - Plan:
    - Keep read-only MCP tools as the default and expose write tools only behind `CDSE_MCP_ENABLE_WRITE_TOOLS=1` plus delegated-token configuration.
    - Add guarded tools for CSV upload, parser candidate upload, parser preview, reviewed metadata update, narrow document deletion, and cleanup of disposable resources.
    - Require explicit tool arguments for organization, storage, document, user, scope, expected status, and idempotency key; reject broad or implicit writes.
    - Integrate with the delegated-token broker sample so MCP clients never receive raw `orgKey` or `newOrgKey`.
    - Add dry-run output, redacted audit correlation, and clear refusal messages for unsafe parser execution or broad data mutation.
    - Add sample README guidance and verifier self-tests that prove write tools are hidden by default and guarded when enabled.
  - Batch 1: tightened the MCP sample so write tools require both `CDSE_MCP_ENABLE_WRITE_TOOLS=1` and `CDSE_MCP_DELEGATED_TOKEN`, added per-call guard fields for exact organization/storage/user/scope, expected status, idempotency key, confirmation, and dry-run mode, documented the write boundary, and added an offline verifier self-test for hidden/default write tools and broad-scope rejection.
  - Batch 2: added guarded `promote_parser_review` and `delete_document` write tools with exact parser-review and document-delete scopes, reviewed metadata dry-run/update plans, request-id audit summaries, document-type limits for narrow deletion, README guidance, and offline self-test coverage for promotion, exact delete, broad delete rejection, and unsupported document-type rejection.
  - Batch 3: integrated broker-style delegated token verification into the MCP write guard when `CDSE_MCP_DELEGATED_TOKEN_SECRET` is configured, checking HMAC signature, expiry, CaumeDSE organization/user binding, and exact write scope before each mutation, with README guidance and offline self-test coverage for accepted and missing-scope tokens.

- [x] #105 Add a policy-as-code authorization tester.
  - Source: roleTables, filterWhitelist/filterBlacklist handlers, `TEST/run_debug_components.sh`, `samples/`, `AI_USAGE.md`, and `API_EXAMPLES.md`.
  - Goal: let operators and AI-assisted workflows declare intended access policy and verify that CaumeDSE role/filter resources enforce it before deployment.
  - Plan:
    - Define a simple JSON or YAML policy format for users, roles, allowed routes, denied routes, methods, storage/document scopes, and expected status codes.
    - Build a CLI/sample runner that creates disposable organizations and resources, applies roleTables and whitelist/blacklist filters, and executes expected allow/deny probes.
    - Emit a redacted report that maps each policy rule to observed HTTP status, request id, route, and relevant audit category.
    - Add negative cases for overbroad roles, missing filters, conflicting whitelist/blacklist rows, unsupported methods, and cleanup failures.
    - Add documentation for AI-generated policy review, including prompt-boundary rules and human approval before applying generated policies to real deployments.
  - Batch 1: added `samples/policy-authz-tester/` with a JSON policy format, setup-plan rendering for roleTables/filterWhitelist/filterBlacklist intent, offline observed-status evaluation, redacted `safeForAgent` reports, documentation, and a verifier self-test for validation, mismatch detection, and secret redaction.
  - Batch 2: added a live-capable `probe` command for executing policy rules against a CaumeDSE base URL, with dry-run URL rendering, auth query redaction, observed status/request-id collection, README guidance, and expanded offline self-test coverage for probe planning.
  - Batch 3: added static policy-risk validation for overbroad role resources, unsupported methods, mutating roles without blacklist controls, and conflicting whitelist/blacklist method rules before probe execution.
  - Batch 4: added `setup-script` rendering for secret-free curl commands that apply roleTables, filterWhitelist, and filterBlacklist setup resources before live authorization probes.
  - Batch 5: added `cleanup-script` rendering for disposable role/filter teardown in reverse setup order with redacted auth query handling and self-test coverage.
  - Batch 6: added an agent-safe human approval review pack with setup/probe plans, policy scope summary, review checklist, and prompt-boundary guidance before live setup or probes.
  - Batch 7: added a policy gate command that exits non-zero when observed probe statuses violate expected allow/deny rules.
  - Batch 8: added JUnit XML output for policy probe results so CI systems can display authorization failures as test cases.
  - Batch 9: added Markdown policy probe reports for human review, including pass/fail totals and per-rule observed status/request IDs.
  - Batch 10: added an ordered live authorization-test runbook that sequences human review, setup, probes, gate, and cleanup with redacted auth handling.
  - Batch 11: added CSV policy probe reports for spreadsheet review and audit handoff.
  - Batch 12: added policy remediation plans that turn failed or missing probe observations into human-approved action items.
  - Batch 13: added policy evidence attestations that summarize probe results, request IDs, gate outcome, and human-approval boundaries.
  - Batch 14: added a final policy tester completion check for validation, setup/probe/cleanup coverage, gate outcome, and human-approval boundaries.

- [x] #106 Add an encrypted backup and restore utility.
  - Source: storage path layout, ResourcesDB/ColumnFile DB handling, `filehandling.c`, `crypto.c`, `samples/`, `README.md`, and verifier fixtures.
  - Goal: provide a portable, integrity-checked backup/restore workflow for CaumeDSE data directories and metadata, including mixed AES/Herradura protected data.
  - Plan:
    - Define a backup manifest containing schema version, file list, sizes, hashes, storage profile metadata, creation time, and redacted organization/storage identifiers.
    - Encrypt backup payloads with the configured storage crypto profile while keeping key handling outside model-visible logs and command lines.
    - Support restore into a fresh prefix with dry-run validation, manifest verification, profile compatibility checks, and explicit overwrite controls.
    - Preserve mixed AES/Herradura data without rewriting protected values unless the operator separately invokes the re-protect workflow.
    - Add verifier coverage for backup creation, tamper detection, wrong-key rejection, restore readback, redaction, and cleanup of temporary archive material.
  - Batch 1: added `samples/encrypted-backup-restore/` with a portable manifest utility that inventories CaumeDSE data directories, records file sizes/SHA-256 hashes/classification, redacts identifier-like labels and paths, verifies tamper/missing-file status, renders dry-run restore plans, documents the workflow, and adds an offline verifier self-test.
  - Batch 2: finished the sample workflow with encrypted backup packages, OpenSSL/PBKDF2 payload encryption with passphrases read from environment or key files, outer HMAC-SHA256 authentication for wrong-key/tamper rejection, restore execution into fresh prefixes with overwrite gates, expected-profile compatibility checks, byte-preserving restore of mixed AES/Herradura data, README operator examples, and expanded offline self-test coverage for backup creation, wrong-key rejection, tamper detection, restore readback, and temporary archive cleanup.

- [x] #107 Add an operational health and readiness service.
  - Source: `engine_admin.c`, `webservice_interface.c`, `config.c`, `runtime.c`, parser policy configuration, storage path checks, TLS/auth configuration, and `AI_USAGE.md`.
  - Goal: expose a safe readiness view for operators and automation without leaking secrets or protected data.
  - Plan:
    - Add a CLI command or authenticated endpoint that reports database accessibility, configured storage crypto profile, Herradura build availability, parser policy, temp-directory safety, TLS-auth state, build mode, storage path readability/writability, and verifier-relevant limits.
    - Redact secret values and avoid returning organization keys, certificate private keys, access passwords, OAuth secrets, or document contents.
    - Include machine-readable JSON output for monitoring and AI-agent preflight checks, plus concise human-readable output for operators.
    - Return distinct status codes or readiness states for healthy, degraded, misconfigured, and unsafe DEBUG-only configurations.
    - Add DEBUG and live verifier coverage for healthy readiness, missing storage path, unsafe parser temp directory, Herradura-disabled profile requests, and redacted output.
  - Batch 1: added `samples/operational-readiness/` with safe JSON/text readiness output, storage path and parser temp checks, storage-profile/Herradura availability checks, TLS-auth/build-mode/parser-policy state reporting, redaction, distinct readiness states, README guidance, and an offline verifier self-test.
  - Batch 2: added readiness JSON config loading plus environment overrides for storage path, parser temp path, crypto profile, Herradura availability, TLS-auth state, build mode, parser policy, and verifier limits.
  - Batch 3: added readiness report comparison for baseline drift detection, including changed-check and regression counts suitable for monitoring gates.
  - Batch 4: added compact agent-safe readiness context output for preflight automation, highlighting only unsafe/misconfigured/degraded checks and prompt-boundary guidance.
  - Batch 5: added Prometheus-style readiness metrics for aggregate state, per-check state, and verifier/runtime limits.
  - Batch 6: added compact readiness state-count summaries for dashboards and CI logs.
  - Batch 7: added Nagios-compatible one-line readiness output with standard exit codes for healthy, degraded, misconfigured, and unsafe states.
  - Batch 8: added an ordered readiness monitoring runbook covering JSON, agent context, Prometheus metrics, summaries, Nagios checks, and baseline comparison.
  - Batch 9: added SARIF readiness findings for security review tooling, mapping degraded checks to warnings and misconfigured/unsafe checks to errors.
  - Batch 10: added readiness remediation action items for degraded, misconfigured, and unsafe checks.
  - Batch 11: added a configurable readiness threshold gate for CI and monitoring policies.
  - Batch 12: added a final readiness completion check for safe JSON, required checks, monitoring outputs, agent context, remediation output, and threshold policy.

- [x] #108 Add automated GitHub Actions CI tests for pull requests.
  - Source: `.github/workflows/`, `configure.ac`, `Makefile.am`, `TEST/run_debug_components.sh`, sample self-tests under `samples/`, and project documentation.
  - Goal: run repeatable automated checks for every pull request so build, DEBUG component coverage, sample workflows, and verifier regressions are caught before merge.
  - Plan:
    - Add a pull-request GitHub Actions workflow that installs required Linux packages for CaumeDSE, configures the DEBUG test build, runs `make`, and runs `make check`.
    - Run the CI-friendly verifier profile, preferring `TEST/run_debug_components.sh --ci-smoke` when GitHub-hosted runners permit local web sockets and falling back to a documented `--skip-web` component profile when networking is unavailable.
    - Run standalone sample self-tests for re-protect workflow, policy authorization tester, operational readiness, encrypted backup/restore, MCP write guards, agent RAG connector, review workspace, audit dashboard, and delegated token broker.
    - Upload redacted verifier summaries/logs as CI artifacts, using `CDSE_VERIFY_REDACT=1` for shared logs and preserving enough failure context for PR review.
    - Add workflow path filters or job grouping so documentation-only PRs can run lightweight checks while code, build, test, and sample changes run the full suite.
    - Document local parity commands and GitHub runner limitations in the contributor guidance.
  - Batch 1: added `.github/workflows/pr-ci.yml` with pull-request change classification, lightweight documentation checks, DEBUG configure/build/check coverage, standalone sample self-tests, redacted non-web verifier coverage, web-smoke fallback for socket-denied runners, uploaded verifier artifacts, README CI guidance, and local syntax validation.
  - Batch 2: refreshed autotools files in CI with the runner-provided toolchain before the build, reconfigured afterward, cleaned generated outputs before compilation, and enabled verbose make logs for clearer PR failure diagnostics.
  - Batch 3: installed the DEBUG build before running the `--skip-build --skip-web` component verifier so installed harness paths under `CDSE_VERIFY_PREFIX` are available in CI.
  - Batch 4: reused the installed DEBUG prefix for focused live HTTP web-smoke verification and capped the smoke step runtime so GitHub PR checks do not linger indefinitely.

- [x] #109 Add fuzz testing for request parsing and CSV handling.
  - Source: `webservice_interface.c`, `strhandling.c`, `filehandling.c`, `debug_tests.c`, `function_tests.c`, `TEST/`, and `.github/workflows/`.
  - Goal: catch malformed-input crashes, parser inconsistencies, bounds bugs, and memory-safety defects in URL/query parsing, CSV import, secure DB reconstruction, and parser-script request handling before they reach live deployments.
  - Plan:
    - Batch 1: identify pure or near-pure entry points for URL token validation, query-parameter parsing, response-format selection, CSV row/column import, and secure DB metadata loading; add small harness wrappers where current functions require full engine state.
    - Batch 2: add libFuzzer-compatible harnesses under `TEST/fuzz/` with seed corpora built from committed API verifier URLs, CSV fixtures, parser-script requests, and known negative cases.
    - Batch 3: add sanitizer-friendly build flags and local scripts for short smoke fuzz runs plus longer developer runs, keeping generated corpora and crash artifacts out of commits.
    - Batch 4: add regression tests for any discovered crashes or hangs, then document triage steps, corpus refresh rules, and expected resource limits.
    - Batch 5: wire a bounded fuzz smoke profile into CI when compiler support is available, with clean skip behavior on unsupported runners.
  - Done: added focused libFuzzer-compatible harnesses under `TEST/fuzz/` for
    URL/query parsing and unsafe-input validation, CSV row loading, and
    response/table formatting. Added committed seed corpora from representative
    API, CSV, quoted CSV, malformed CSV, and output-format inputs. Added
    `TEST/fuzz/run_fuzz_smoke.sh`, which compiles with
    `clang -fsanitize=fuzzer,address,undefined` when available and falls back
    to standalone ASAN/UBSAN seed execution when libFuzzer is unavailable.
    Hardened CSV loading against empty files, oversized cells, short rows, wide
    rows, and malformed headers discovered during harness review. Wired a
    bounded fuzz smoke step into pull-request CI and documented local usage,
    corpus handling, and crash triage in `TEST/fuzz/README.md`.

- [x] #110 Add AddressSanitizer and UndefinedBehaviorSanitizer CI profiles.
  - Source: `.github/workflows/`, `configure.ac`, `Makefile.am`, `TEST/run_debug_components.sh`, and DEBUG test harnesses.
  - Goal: run memory and undefined-behavior checks automatically for C changes, covering core unit/component tests and a bounded verifier profile without making normal release builds depend on sanitizer flags.
  - Plan:
    - Batch 1: add documented configure/build flags for `ASAN` and `UBSAN` DEBUG builds, including frame pointers, no-omit settings, and clear interaction with optimization levels.
    - Batch 2: verify `make`, `make check`, and `TEST/run_debug_components.sh --skip-web` under sanitizer builds; suppress or fix legitimate third-party noise only when it is clearly external.
    - Batch 3: add GitHub Actions jobs that run sanitizer builds for code/test changes, upload redacted failure logs, and preserve existing non-sanitizer CI as the compatibility baseline.
    - Batch 4: add sanitizer runtime options that fail on invalid accesses,
      integer undefined behavior, and use-after-scope where supported; keep
      LeakSanitizer available for focused C-only reproductions because the
      verifier still exercises legacy embedded-Perl helper tests.
    - Batch 5: document local parity commands, known platform limits, and how to reproduce sanitizer failures from CI artifacts.
  - Done: added DEBUG-only `--enable-SANITIZERS=address,undefined` configure
    support with sanitizer compile/link flag checks, frame pointers,
    undefined-behavior fail-fast, and stack use-after-scope checking where the
    compiler supports it. `Makefile.am` now keeps sanitizer flags separate from
    normal build flags, and `TEST/run_debug_components.sh` accepts
    `CDSE_VERIFY_SANITIZERS` for verifier-managed sanitizer builds. Added a
    separate GitHub Actions sanitizer job using `CC=clang`, DEBUG/test
    configuration, redacted logs, ASAN/UBSAN runtime options with full-verifier
    leak detection disabled for legacy embedded-Perl helper noise, `make`, `make check`,
    installation, and `TEST/run_debug_components.sh --skip-build --skip-web`,
    while preserving the existing non-sanitizer CI baseline. Documented local
    parity commands, LeakSanitizer scope limits, and CI artifact expectations in
    README and AGENTS.

- [x] #111 Add structured runtime metrics for operational visibility.
  - Source: `webservice_interface.c`, `engine_admin.c`, `runtime.c`, transaction logging, parser policy code, readiness samples, `README.md`, and `AI_USAGE.md`.
  - Goal: expose secret-free counters and gauges for operators, CI, and AI-assisted monitoring without requiring log scraping.
  - Plan:
    - Batch 1: define a small metrics schema for request totals by method/status, authentication failures, authorization denials, parser policy denials, parser timeouts, DB open/save failures, crypto verification failures, readiness state, and verifier/runtime limits.
    - Batch 2: add thread-safe in-process counters with low overhead and no sensitive labels such as organization keys, document contents, raw URLs, certificate paths, or user-provided query values.
    - Batch 3: expose metrics through an authenticated or explicitly public-safe endpoint and a CLI/readiness sample output, supporting Prometheus text and compact JSON formats.
    - Batch 4: add DEBUG/live verifier coverage that exercises representative success/failure paths and checks counter increments, redaction, and stable field names.
    - Batch 5: document deployment guidance, retention expectations, and how metrics relate to existing LogsDB and `CaumeDSE AuditJSON` events.
  - Done: added public-safe in-process runtime metrics with fixed method/status labels only, covering request totals, authentication failures, authorization denials, parser policy denials, parser timeouts, parser limit rejections, placeholder DB/crypto failure counters, uptime, and runtime/parser limits. Exposed `/metrics` with JSON by default and Prometheus text via `outputType=prometheus`, advertised it from `/agentCapabilities` and OpenAPI, documented process-local retention and LogsDB/AuditJSON correlation boundaries, and added live HTTP(S) verifier checks for both formats.

- [x] #112 Add explicit internal database schema versioning and migration checks.
  - Source: ResourcesDB, AdminDB, RolesDB, LogsDB, ColumnFile DB creation/open paths, `db.c`, `engine_admin.c`, `engine_interface.c`, `filehandling.c`, docs, and verifier fixtures.
  - Goal: make schema compatibility explicit so future table or metadata changes fail clearly, support planned migrations safely, and avoid implicit assumptions when opening older or partially upgraded databases.
  - Plan:
    - Batch 1: inventory current schemas for ResourcesDB, AdminDB, RolesDB, LogsDB, and secure ColumnFile DBs, including required tables, columns, indexes, metadata rows, and crypto profile fields.
    - Batch 2: add version metadata to newly created databases and strict startup/open validation for existing databases, with distinct diagnostics for missing version, unsupported future version, legacy compatible version, and corrupt schema.
    - Batch 3: define migration policy for each database class: read-compatible legacy opens, explicit upgrade command/sample workflow, and fail-closed behavior for ambiguous or partially migrated states.
    - Batch 4: add DEBUG/component fixtures for current, legacy, missing-version, future-version, missing-column, wrong-type, and partial-migration cases.
    - Batch 5: document operator upgrade and rollback expectations, including how schema versioning interacts with key re-protect, backups, Herradura profiles, and CI verifier data.
  - Done: added `schema_meta` metadata with schema class/version/definitions/state fields, public DB helpers for stamping and validating internal SQLite schemas, startup validation for ResourcesDB/RolesDB/LogsDB, explicit legacy upgrade handling for ResourcesDB lookup columns and LogsDB transaction columns, and strict failure for future versions, incomplete metadata, partial migration state, missing columns, and wrong column types. Added DEBUG/component fixtures for current, legacy missing-version, future-version, missing-column, wrong-type, partial-migration, and ColumnFile cases, plus README operator guidance for backup/readback/rollback expectations.

- [x] #113 Add negative and tamper fixtures for secure database files.
  - Source: `TEST/testfiles/`, `debug_tests.c`, `function_tests.c`, `filehandling.c`, `db.c`, `crypto.c`, and `TEST/run_debug_components.sh`.
  - Goal: prove protected SQLite-backed storage fails closed with useful diagnostics when salts, MACs, signatures, profile metadata, frames, column files, or SQLite contents are modified or truncated.
  - Plan:
    - Batch 1: create a small fixture generator that starts from a known secure CSV document and produces deterministic tamper cases for row salts, protected values, `MAC`, `MACProtected`, `sign`, `signProtected`, missing metadata, malformed profile ids, truncated `CDSEHKX1` frames, and missing ColumnFile DBs.
    - Batch 2: commit only compact, non-secret fixture databases or generator inputs that can be reproduced under DEBUG test keys; keep generated build/runtime artifacts out of source control.
    - Batch 3: add DEBUG tests that attempt normal read, content row/column read, DB browsing, parser execution, and delete/cleanup paths against each tampered fixture and assert authentication or integrity failure.
    - Batch 4: extend live verifier coverage with a focused tamper profile that operates on disposable storage, mutates backing files between requests, and verifies safe HTTP error envelopes for JSON clients.
    - Batch 5: document expected failure diagnostics and maintain a fixture matrix so new storage profiles, schema versions, and integrity attributes add matching tamper coverage.
  - Done: added deterministic DEBUG secure-DB tamper fixtures for row salt, protected value, `MAC`, `MACProtected`, `sign`, `signProtected`, missing metadata, malformed profile ids, and schema metadata changes. Protected-value unprotect failures now propagate as integrity failures instead of silently returning an empty value, and the DEBUG component verifier records a `securedb_tamper_fixtures` matrix with expected fail-closed diagnostics suppressed only around intentional negative checks.

- [x] #114 Add focused content-column DEBUG progress tracing.
  - Source: `function_tests.c`.
  - Goal: identify the exact `testContentColumns()` request that causes sanitizer CI to run until the verifier timeout.
  - Plan:
    - Add temporary progress lines before and after each major request.
    - Include method, marker, expected response code, actual response code, result, and elapsed milliseconds.
    - Keep traces scoped to DEBUG test output so production behavior is unchanged.
  - Done: added request-level `TRACE` output around the content-column test helper during CI isolation; removed the temporary traces after #117 identified the timeout cause.

- [x] #115 Add content-column route elapsed-time diagnostics.
  - Source: `webservice_interface.c`.
  - Goal: distinguish slow test harness calls from slow internal content-column route processing under sanitizer builds.
  - Plan:
    - Time `cmeWebServiceProcessContentColumnResource()` with a monotonic clock.
    - Emit a DEBUG/noninteractive trace line during resource cleanup with method, response code, result, elapsed milliseconds, and URL.
    - Preserve current response behavior and cleanup ownership.
  - Done: added route-level elapsed tracing during CI isolation; removed the temporary trace hook after #117 identified the timeout cause.

- [x] #116 Expand verifier timeout diagnostic artifacts.
  - Source: `TEST/run_debug_components.sh`.
  - Goal: make CI timeout artifacts show the last useful progress markers and repeated log tail patterns without requiring manual full-log downloads.
  - Plan:
    - Include the last 150 `TESTS` and section markers.
    - Include the last 300 lines of the full debug log.
    - Add a compact frequency summary for repeated lines in the log tail.
  - Done: expanded timeout diagnostics to include stable test markers, a larger log tail, and repeated-tail summaries.

- [x] #117 Reproduce and isolate sanitizer content-column timeout.
  - Source: sanitizer CI artifacts, local sanitizer build, `function_tests.c`, and `webservice_interface.c`.
  - Goal: use the added traces to determine whether the timeout is a single route call, repeated MAC/HMAC scanning, excessive DEBUG output, or a test data cleanup issue.
  - Plan:
    - Rerun sanitizer CI and inspect `debug_engine-timeout-diagnostics.log`.
    - Compare local and CI sanitizer traces for the last completed request and the first missing request.
    - If needed, run a focused local sanitizer DEBUG test around content-column calls.
  - Done: CI timeout diagnostics isolated the hang to the `contentColumns last column DELETE` request after the preceding missing-column HEAD completed; the repeated tail showed MAC/HMAC work inside the protected DB delete path rather than an ASAN/UBSAN/LSAN crash.

- [x] #118 Fix the confirmed sanitizer content-column timeout cause.
  - Source: the component identified by #117.
  - Goal: make sanitizer CI pass for the content-column verifier without hiding real memory or undefined-behavior defects.
  - Plan:
    - If tracing shows legitimate sanitizer overhead, adjust only the sanitizer verifier timeout or split the verifier profile.
    - If tracing shows repeated DB/HMAC scanning or a loop, bound or optimize the route path.
    - If tracing shows marker interleaving only, relax markers to stable substrings while keeping meaningful coverage.
  - Done: optimized last-content-column DELETE to delete the already-matched document rows directly by SQLite id and remove their column files, avoiding a second generic protected DB scan; corrected content-column cleanup exits and removed the temporary trace instrumentation after the fix was verified.

- [x] #119 Add live secure-DB tamper JSON coverage.
  - Source: `TEST/run_debug_components.sh`.
  - Goal: prove live HTTP(S) JSON clients receive safe structured errors when backing secure DB storage is modified between requests.
  - Done: added a disposable per-protocol tamper storage profile to the live verifier, uploads a small CSV, verifies a baseline JSON read, mutates one protected SQLite `data.value` field under that storage path, and checks content-row and DB-browse JSON reads fail closed with safe internal-error envelopes.

- [x] #120 Reconcile Perl parser isolation documentation.
  - Source: `TODO.md`, `README.md`.
  - Goal: remove stale notes that describe process-level Perl parser isolation as future work after #73 and #74 moved parserScripts Perl execution to the child-process runner.
  - Done: updated the parser-limit and sanitizer notes so they distinguish legacy/debug embedded-Perl helper coverage from live parserScripts, which now run Perl parser code in child processes with the common parser-child controls.

- [x] #121 Add release readiness verification documentation.
  - Source: `README.md`, `.github/workflows/pr-ci.yml`, `TEST/run_debug_components.sh`.
  - Goal: make the release gate clear for local validation and pull-request review.
  - Done: added a release readiness checklist covering DEBUG and component verification, HTTP/HTTPS live verification, sanitizer conditions, CI web-smoke limitations, redaction, retained artifacts, and required pull-request validation evidence.

- [x] #122 Add release-mode CI build verification.
  - Source: `.github/workflows/pr-ci.yml`, `configure.ac`, `README.md`.
  - Goal: enforce default release-build compatibility independently from DEBUG and sanitizer CI profiles.
  - Done: added a non-documentation PR job that checks release-mode rejection of the DEBUG-only HTTP TLS-auth bypass, runs default configure, build, and `make check`, stages installation, confirms the release binary is installed, and retains diagnostics as short-lived CI artifacts.

- [x] #123 Add a standalone OpenAPI contract check to lightweight CI.
  - Source: `.github/workflows/pr-ci.yml`, `TEST/validate_openapi_routes.sh`, `openapi.yaml`.
  - Goal: catch OpenAPI route, documentation-link, and live-verifier marker drift on every pull request without waiting for the build matrix.
  - Done: added the dependency-free OpenAPI route validator to the always-on lightweight job, including documentation-only pull requests, and documented the expanded lightweight gate.

- [x] #124 Add scheduled dual-protocol live API CI verification.
  - Source: `.github/workflows/scheduled-live-api.yml`, `TEST/run_debug_components.sh`, `README.md`.
  - Goal: catch HTTP, HTTPS, TLS client-certificate, and protocol-specific API regressions outside the faster pull-request smoke profile.
  - Done: added a weekly Monday UTC and manual-dispatch workflow that builds and installs the DEBUG/test profile, requires the full HTTP and HTTPS live verifier flows, and uploads redacted artifacts for 14 days.

- [x] #125 Add release tarball `make distcheck` CI verification.
  - Source: `.github/workflows/pr-ci.yml`, `Makefile.am`, `README.md`.
  - Goal: verify the generated source archive supports a clean default release configure, build, check, install, and uninstall cycle.
  - Done: removed stale nonexistent distribution entries, corrected custom install/uninstall paths to honor `DESTDIR`, extended the release CI job with `make distcheck`, retained its output with release diagnostics, and documented the release-archive gate.

- [x] #126 Pin GitHub Actions dependencies to immutable commit SHAs.
  - Source: `.github/workflows/`, `.github/dependabot.yml`, `README.md`.
  - Goal: prevent mutable action tags from changing CI behavior without a reviewed repository update.
  - Done: pinned checkout and artifact-upload actions to reviewed immutable SHAs in both workflows, added weekly GitHub Actions Dependabot updates, and documented the update process.

- [x] #127 Add CI enforcement for immutable GitHub Action references.
  - Source: `TEST/validate_workflow_actions.sh`, `.github/workflows/pr-ci.yml`, `README.md`.
  - Goal: prevent future workflow edits from reintroducing mutable external action tags.
  - Done: added a dependency-free lightweight CI validator that scans all workflow `uses:` entries, permits repository-local actions, and requires external references to use 40-character commit SHAs with file-and-line diagnostics.

- [x] #128 Add fixture-based tests for the workflow-action policy validator.
  - Source: `TEST/test_validate_workflow_actions.sh`, `TEST/testfiles/workflow-action-validator/`, `.github/workflows/pr-ci.yml`, `README.md`.
  - Goal: prevent the immutable GitHub Action reference policy checker from silently regressing.
  - Done: added committed root and nested valid workflow fixtures with local actions, plus mutable-tag and malformed 39/41-character SHA fixtures; the lightweight CI test runner asserts the expected pass/fail behavior and diagnostics.

- [x] #129 Harden workflow-action parsing for quoted references and inline comments.
  - Source: `TEST/validate_workflow_actions.sh`, `TEST/test_validate_workflow_actions.sh`, `TEST/testfiles/workflow-action-validator/`, `README.md`.
  - Goal: accept valid YAML scalar syntax without weakening immutable external action enforcement.
  - Done: normalizes strict single/double-quoted and unquoted action references with optional trailing comments, and adds fixtures proving quoted immutable SHA pins pass while a quoted mutable tag is rejected.

- [x] #130 Synchronize public release version metadata.
  - Source: `configure.ac`, `configure`, `README.md`, `openapi.yaml`.
  - Goal: prevent package, human-facing, and machine-readable versions from drifting.
  - Done: advanced the patch release to `1.0.11`, synchronized README and OpenAPI metadata with the Autoconf package version, and extended the OpenAPI validator to enforce that alignment.

- [x] #131 Complete OpenAPI coverage for implemented top-level endpoints.
  - Source: `openapi.yaml`, `README.md`, `webservice_interface.c`, `TEST/validate_openapi_routes.sh`.
  - Goal: keep the declared stable API reference aligned with implemented and README-documented routes.
  - Done: documented `engineCommands`, `transactions`, and `favicon.ico` in OpenAPI and required their paths in the lightweight contract validator.

- [x] #132 Remove stale resource-marker guidance.
  - Source: `README.md`.
  - Goal: avoid documenting an obsolete `[not implemented]` resource convention after all hierarchy markers were removed.
  - Done: removed the stale marker guidance from the resource hierarchy documentation.

- [x] #133 Enforce Linux-style release version increments for pull requests.
  - Source: `TEST/validate_version_bump.sh`, `.github/workflows/pr-ci.yml`, `.github/dependabot.yml`, `README.md`, `AGENTS.md`.
  - Goal: require every pull request to declare its impact and advance the release version consistently.
  - Done: added a lightweight PR gate that requires exactly one version-impact label and verifies the exact next major, minor, or patch number against the PR base; Dependabot updates receive `version:patch` and contributor guidance documents the policy.

- [x] #134 Add fixture-based tests for the pull-request version validator.
  - Source: `TEST/test_validate_version_bump.sh`, `TEST/testfiles/version-bump/`, `TEST/validate_version_bump.sh`, `.github/workflows/pr-ci.yml`, `README.md`.
  - Goal: prevent the release version gate from silently accepting an invalid impact label or release transition.
  - Done: added committed fixtures covering valid patch/minor/major increments plus skipped, reset, malformed, missing-label, and duplicate-label failures; the lightweight CI job executes the fixture runner on every pull request.

- [x] #135 Add operation-level OpenAPI contract checks.
  - Source: `TEST/validate_openapi_routes.sh`, `openapi.yaml`, `README.md`.
  - Goal: prevent documented HTTP methods from drifting while path-only OpenAPI validation still passes.
  - Done: added structural path-and-method validation for every declared stable OpenAPI endpoint, including `engineCommands`, `transactions`, and `favicon.ico`.

- [x] #136 Add fixture-based tests for the OpenAPI operation validator.
  - Source: `TEST/validate_openapi_operations.sh`, `TEST/test_validate_openapi_operations.sh`, `TEST/testfiles/openapi-operation-validator/`, `.github/workflows/pr-ci.yml`, `README.md`.
  - Goal: prevent route-method validation from silently regressing when OpenAPI uses direct methods, YAML anchors, or aliases.
  - Done: extracted the reusable operation validator and checked-in contract, then added fixtures for direct, anchored, alias, and missing-method behavior; lightweight CI runs the fixture suite on every pull request.

- [x] #137 Validate the agent capability manifest against OpenAPI.
  - Source: `webservice_interface.c`, `openapi.yaml`, `TEST/validate_agent_capabilities_manifest.py`, `TEST/test_validate_agent_capabilities_manifest.py`, `.github/workflows/pr-ci.yml`, `README.md`.
  - Goal: prevent AI and MCP client discovery metadata from advertising routes or methods that the public API contract does not document.
  - Done: added source-to-OpenAPI manifest validation and fixtures for documented routes plus missing paths/methods; corrected stale organizations, documents, and content-column method lists and documented the DB-table resource in OpenAPI.

- [x] #138 Add live agent-capability contract verification.
  - Source: `TEST/run_debug_components.sh`, `TEST/validate_live_agent_capabilities.py`, `TEST/test_validate_live_agent_capabilities.py`, `openapi.yaml`, `.github/workflows/pr-ci.yml`, `README.md`.
  - Goal: verify deployed HTTP and HTTPS `/agentCapabilities` responses advertise exactly the documented agent route and method surface.
  - Done: added a dependency-free response validator and fixtures for matching, missing-method, unexpected-route, and malformed-manifest cases; the dual-protocol live verifier now compares the saved response with the source manifest and OpenAPI contract.

- [x] #139 Align the README CI verifier commands with the workflow.
  - Source: `README.md`, `.github/workflows/pr-ci.yml`.
  - Goal: replace the stale claim that PR CI runs `--ci-smoke` with the separate component and HTTP live verifier commands actually used by the workflow.
  - Done: documented `--skip-build --skip-web` followed by `--live-only --web-protocol=http`, retaining the socket-denial fallback description and the scheduled dual-protocol verification guidance.

- [x] #140 Refresh and verify the HerraduraKEx integration against current upstream.
  - Source: `configure.ac`, `herradura_compat.h`, `crypto.c`, `db.c`, `function_tests.c`, `TEST/herradura_compat_probe.c`, `TEST/run_debug_components.sh`, `TEST/validate_herradura_storage.py`, `TEST/test_validate_herradura_storage.py`, `.github/workflows/herradurakex-ci.yml`, `HERRADURAKEX_AT_REST_PLAN.md`, `README.md`.
  - Goal: support the width-aware upstream C API, prevent incompatible duplex revisions from sharing a stored profile, consider the v3 algorithms and current research classifications, and continuously test pinned upstream headers.
  - Done: initialized width-aware BitArrays and added native configure compatibility probes; preserved NLA1 vectors; made historical duplex migration-read-only with fixture-backed read and migration checks, rejecting writes, defaults, and re-protection destinations including dry-runs. Reviewed upstream v9.5.23 and documented the research/demo-only v3 exclusions and migration requirements. Added hash-pinned historical/current CI, fixed the bounded large-upload check and scoped at-rest scanner with eight regression tests, and advanced synchronized release metadata to 2.0.0 for the incompatible duplex write restriction.
  - Validation: historical/current provider builds and component verification, current-provider ASAN/UBSAN verification, HTTP and HTTPS live verification (208 passed, zero failed), provider-disabled release build and distribution checks, storage-validator regressions, OpenAPI routes, immutable action references, and major-version increment validation.

- [x] #141 Align crypto profile documentation and operational samples with the runtime.
  - Source: `crypto.h`, `TUTORIAL.md`, `API_EXAMPLES.md`, `AI_USAGE.md`, `samples/reprotect-workflow/`, `samples/operational-readiness/`, `TEST/test_sample_crypto_profiles.py`, `.github/workflows/pr-ci.yml`.
  - Goal: use canonical AES-GCM and NLA1 profile names, remove fictitious aliases, and describe duplex as legacy migration-only and NLA2 as unimplemented/demo-only.
  - Done: corrected sample targets, AES-GCM defaults, and mixed-profile fixtures; retained real AES-CBC compatibility and removed fictitious aliases. AES readiness no longer requires the optional Herradura provider; NLA1 still does. Updated tutorial/API/AI policy for migration-only duplex and unimplemented/demo-only NLA2, and added a ten-test C-header/sample/documentation contract suite to lightweight CI. Advanced synchronized release metadata to 2.0.1.
  - Validation: the new suite detects the pre-change mismatches and passes after the fix; both affected sample self-tests and the full non-web build/component verifier pass (45 passed, zero failed, nine expected skips). Existing storage/contract/validator fixtures, route/action validation, shell syntax, and exact patch-version increment checks pass.

- [x] #142 Provide a runnable, scoped ColumnFile migration interface.
  - Source: `admin.c`, `samples/reprotect-workflow/reprotect_workflow.py`, `db.c`, `Makefile.am`, `README.md`, `TEST/test_reprotect_cli.py`.
  - Goal: replace the nonexistent `caumedse-admin reprotect-columnfile` command templates with an installed, documented interface to the existing C helpers.
  - Done: installed `caumedse-admin reprotect-columnfile` for exact-realpath-confirmed offline staging, owner-only key-file inputs, fully verified in-memory dry-run, explicit commit into an exclusive private checkpoint directory, synced before/after snapshots and verified status, and persisted plaintext-equivalence readback. Source files remain untouched; unsafe schemas, shuffle, MAC/sign, malformed protected values and unsupported destinations fail closed without secret diagnostics. Updated planner commands with quoted required path/key variables and documented operator inventory versus verified file scope, recovery, and the registered-resource boundary. Advanced synchronized release metadata to 2.1.0.
  - Validation: nine synthetic end-to-end tests cover CLI/refusal cases, AES-CBC and optional NLA1 migration, installed command execution, checkpoint persistence, source immutability, redaction, and generated planner commands with spaces in paths. Default non-web verifier: 45 passed, zero failed; Clang ASAN/UBSAN with current Herradura provider: nine command tests and 42 component checks passed, zero failed. Release out-of-tree `make distcheck`, profile-contract tests, planner self-test, shell syntax and exact minor-version increment checks pass.
  - Boundary: this command stages standalone legacy-layout ColumnFiles only. It does not replace registered storage, recompute file/resource MACs, migrate shuffle metadata, or close out whole-storage upgrades; TODO #143/#144 remain pending.

- [x] #143 Support integrity-preserving key/profile migration for MAC/sign metadata.
  - Source: `db.c`, `db.h`, `admin.c`, `reprotect_fixture.c`, `TEST/test_reprotect_cli.py`, `samples/reprotect-workflow/`, `function_tests.c`, `README.md`.
  - Goal: implement the dedicated recomputation workflow currently required but unavailable when ColumnFile MAC/sign metadata blocks migration.
  - Done: verify all declared legacy value HMAC/sign tags before mutation, recompute plaintext/ciphertext tags with the target key and row salt, verify target integrity and inventory before committing, and verify persisted CLI readback. Migration reads and writes share one transaction; duplicate/missing/undeclared tags and embedded-NUL suffixes fail closed. Enabled planner scopes and documented legacy keyed-signature semantics. Advanced synchronized release metadata to 2.2.0.
  - Validation: thirteen command tests cover AES-GCM/CBC and optional NLA1 rotation, tampering, wrong keys, duplicate/missing tags, source immutability, and complete rollback on data/meta/tag SQL failures and injected SQLite interruption. Default and current-Herradura Clang ASAN/UBSAN command suites pass all thirteen tests; release `make distcheck` passes. Final non-web verifiers pass 39 default and 42 sanitizer checks with zero failures (360-second timeout). Planner/profile-contract, shell syntax and exact minor-version increment checks pass.
  - Boundary: shuffle, extra schemas and unsupported integrity fields still fail closed. Registered-resource publication, file/resource MACs, internal DBs and raw parts remain TODO #144; legacy sign fields are HMACs, not asymmetric signatures.

- [x] #144 Cover internal databases and raw-file parts in complete storage migration.
  - Source: `engine_interface.c`, `engine_admin.c`, `filehandling.c`, `db.c`, `README.md`, `HERRADURAKEX_AT_REST_PLAN.md`.
  - Goal: make the documented legacy duplex upgrade achievable for every protected value, beyond the current ColumnFile helpers.
  - Plan: inventory exact profile ids across ResourcesDB, RolesDB, LogsDB, ColumnFile metadata/data, and raw parts; implement scoped re-protection with MAC/lookup consistency, durable checkpoints, restart/resume, and complete readback. Refuse upgrade closeout while any legacy duplex artifact remains.
  - Done: installed `caumedse-admin reprotect-storage` for exact-path-confirmed, private, complete flat single-key offline exports. Verify every internal field and payload MAC, inventory exact source frame ids, rotate internal DBs, ColumnFile data/metadata/integrity/shuffle and raw parts, verify/regenerate ResourcesDB lookups and payload registrations, and check persisted target readback. Protected before/after snapshots, authenticated parameter/source bindings and synced status support restart after complete source capture. Target SQLite compaction removes retired pages; source files remain unchanged. Target-profile checks refuse legacy duplex closeout, with historical reads gated on a compatible provider. Advanced synchronized release metadata to 2.3.0.
  - Validation: all twenty command tests (thirteen standalone and seven whole-export) pass in default, historical-provider and current-provider strict Clang ASAN/UBSAN builds. Coverage includes independent runtime readers, AES-CBC/NLA1 and AES fallback, historical duplex removal/current-provider refusal, tampering, wrong keys/lookups, source immutability, nullable/empty fields, closed WAL exports, retired-page removal and real process-kill/resume. Non-web component verifiers pass 39 default and 42 sanitizer checks with zero failures. Serialization-disabled builds retain thirteen passing standalone tests and explicitly skip seven unavailable storage tests. Clang static analysis, planner/profile-contract checks, shell syntax and exact minor-version increment checks pass.
  - Boundary: no automatic live cutover or external key-manager update. Records encrypted with another key, remote storage, unaccounted files, incomplete part groups and unsupported schemas fail closed; closeout covers only the confirmed complete export. Preserve the staged absolute accessPath and publish DBs/payloads consistently while stopped. An interrupted partial initial snapshot requires a new checkpoint directory. SQLite serialization is optional at configure time; its absence disables this command only. The planner still emits standalone ColumnFile scopes, not whole-export execution.

- [x] #145 Modernize the four-client sample test manager and fixture guidance.
  - Source: `samples/hsm-db-crypto/cdse_test_manager.py`, `samples/hsm-db-crypto/README`, `samples/hsm-db-crypto/env.sh`, `debug_tests.c`.
  - Goal: replace obsolete root-binary startup markers and Enter-driven HTTP/HTTPS transitions with the current dedicated DEBUG runner and signal-based shutdown.
  - Plan: isolate test data, use configurable free ports and explicit protocol startup, fail promptly when children exit, handle help without launching services, reconcile documented fixture credentials, and test Python/Go/Perl/web secret lifecycles against a fresh build.
  - Done: use the dedicated runner with capability checks and an explicit DEBUG-only private data-directory override. Start HTTP/HTTPS independently on distinct selectable ports; capture fresh credentials without retaining raw output; generate and verify mTLS certificates; verify all four secret lifecycles byte-for-byte, including listing and deletion. Reject legacy/release runners, unavailable dependencies and unsuccessful child shutdowns; clean up process groups and temporary data on failure, SIGINT or SIGTERM. Add CA/client-certificate environment support to all clients/proxy, remove stale universal-key guidance, and advance synchronized metadata to 2.4.0 with minor impact.
  - Validation: default and Clang ASAN/UBSAN make check pass three suites, including twenty manager/runner checks and twenty existing migration command tests; sanitizer runs explicitly use detect_leaks=0, matching CI. All four clients pass over HTTP and HTTPS in both builds; real SIGTERM cleanup reaps the child and removes private data. Default and sanitizer non-web verifiers each pass 39 checks with zero failures; existing HTTP/HTTPS live verifiers pass 106/107 checks with zero failures. Release make distcheck, shell/Perl/Python syntax, OpenAPI/workflow contracts and the exact minor version gate pass.
  - Boundary: web coverage exercises the real proxy with browser-equivalent requests, not browser JavaScript automation. Production and normal compiled data paths remain unchanged; manual HTTP proxy recipes remain #146. Leak-enabled testing exposes allocations in existing initialization/permission/audit paths, tracked separately as #152; ASAN/UBSAN verification follows CI's explicit detect_leaks=0 setting and is not leak-clean verification.

- [x] #146 Fix conflicting HTTP proxy examples.
  - Source: `samples/hsm-db-crypto/README`, `samples/hsm-db-crypto/a-web/README`, `samples/hsm-db-crypto/a-web/proxy.py`.
  - Goal: avoid binding both the sample proxy and its CaumeDSE HTTP upstream to port 8080.
  - Plan: consistently use a separate proxy port such as 8088 in HTTP recipes and browser URLs; validate each startup recipe and reject self-forwarding configuration where practical.
  - Done: default the browser proxy to 8088, align both sample READMEs and browser URLs, validate configured/ephemeral listener ports against known same-port upstream addresses, and close listeners on shutdown. Keep explicit port overrides and TLS/client-certificate behavior; clarify that browser certificate exceptions do not affect Python TLS trust.
  - Validation: default DEBUG `make check` passes 3 suites / 49 tests (14 command, 7 migration, 28 manager/proxy/runner). Eight proxy regressions cover documented startup recipes, aliases, distinct endpoints, environment overrides, invalid options and ephemeral listeners. Real web-client HTTP/mTLS HTTPS lifecycles pass on automatic ports and at HTTP 8080 / HTTPS 8443 with proxy 8088, using the unchanged leak-enabled sanitizer engine. The fixed HTTPS check passes after waiting for HTTP socket reuse state to expire. Version 2.4.1 -> 2.4.2, OpenAPI validation and Python syntax checks pass.
  - Boundary: startup address checks reject known self-forwarding configurations, not arbitrary DNS rebinding or every local interface alias. Live checks exercise browser-equivalent requests through the real proxy, not browser JavaScript automation.

- [x] #147 Bind future Herradura frames to stable storage context.
  - Closed after phase 73 in `2.73.0`. The completed scope covers context-bound frames, witnessed floor-2 migration and readback, and the witness-key cutover workflow. Production custody and broader migration acceptance now have their own entries in #159 and #160.
  - Source: `crypto.c`, `db.c`, `engine_interface.c`, `filehandling.c`, `HERRADURAKEX_AT_REST_PLAN.md`.
  - Goal: complete the documented associated-data design beyond the current domain/algorithm/salt binding.
  - Plan: define immutable database/table/field and resource identifiers available on every encrypt/decrypt path, version the frame/AAD contract without reinterpreting existing frames, and test cross-context substitution plus legacy readback. Preserve current compatibility until the design is reviewed.
  - Progress: draft `CDSEHKX2`/AAD schema 1, stable identity/trusted registry requirements, caller inventory, format-floor policy and rollout gates are documented in `HERRADURAKEX_AT_REST_PLAN.md`. Eleven executable reference tests cover serialization separation, bounds, legacy AAD and proposed version dispatch; CI runs them. No production format/schema/API changes or provider authentication proof. Review and runtime integration, including actual cross-context rejection and persisted legacy readback tests, remain required; item stays open.
  - Design validation: 11 reference, 10 sample profile and 8 storage-artifact tests pass; default DEBUG `make check` passes all 3 suites / 49 tests. `make dist` includes the reference modules and plan. Version, OpenAPI, immutable-action, Python syntax and TODO ordering checks pass. Live/provider authentication tests are deliberately deferred because this patch changes no runtime cryptographic path.
  - Phase 2: add a separate-key HMAC registry reference with externally pinned scope/generation/digest, immutable lookup contexts, revocation tombstones and monotonic format floors. Twelve tests cover authentication, substitution, replay against a current pin and lifecycle transitions. Document external-manager ownership, durable anchor publication and recovery; no production registry service/key handling is enabled. C decryption now rejects unsupported/truncated `CDSEHKX*` frames before AES fallback, with repeated ownership regressions. Production registry/UUID allocation, V2 provider operations and whole-storage migration integration remain pending.
  - Phase 2 validation: 12 registry and 11 context reference tests pass. Default DEBUG and Clang ASAN/UBSAN `make check` each pass 3 suites / 49 tests (14 command, 7 migration, 28 manager), with leak detection enabled for sanitizer suites. Installed non-web sanitizer components pass 39 checks with 14 skips and the documented legacy Perl leak-check exception. Optional Herradura providers are not enabled in these local builds; no V2 provider authentication claim. Distribution members, version 2.4.4, OpenAPI, immutable-action, syntax and diff checks pass.
  - CI follow-up: both provider jobs passed their crypto checks but failed the forbidden-marker scan on the expected truncated-frame diagnostic. Allow that exact line only once, in provider mode and with its negative-test PASS marker. Both downloaded provider logs pass the corrected scan and reproduce failure with the previous scan. All 29 manager/runner tests pass, including nine filter cases that retain rejection of duplicate/unexpected diagnostics, missing PASS markers and unrelated errors. Runtime crypto and the PR's single 2.4.4 patch increment are unchanged.
  - Phase 3: add `context_registry.h/.c` with a trusted per-open manager-anchor callback, C HMAC/pin verification, SQLite JSON parsing and exact canonical reconstruction, opaque operation-scoped handles, active-only context/floor lookup and explicit cleanup. Python-issued snapshots exercise C interoperability, schema/authentication rejection, all roles, revocation, scope, ownership and uint64 boundaries through a new `make check` suite. No transport, durable manager CAS, UUID allocation or V2 storage writes are enabled; issuer history and freshness remain independent manager responsibilities. Advance the additive internal API release to 2.5.0; item remains open for end-to-end integration.
  - Phase 3 validation: final default DEBUG and Clang ASAN/UBSAN `make check` each pass 4 suites / 60 tests (14 command, 7 migration, 29 manager/runner, 10 C registry). All sanitizer check suites and standalone registry tests use leak detection. Installed legacy non-web sanitizer components pass 39 checks with 14 skips using the documented Perl leak-check exception; these paths do not call the new API. Both Python references pass 23 tests; Clang analysis reports zero diagnostics. Distribution comparison verifies 15 required members; version 2.5.0, OpenAPI, immutable-action, syntax, TODO ordering and diff checks pass. Optional Herradura providers and live HTTP/HTTPS flows were not rerun locally for this internal reader-only change.

  - Phase 4: add a trusted local manager core with private SQLite snapshot/anchor publication, full-anchor CAS, sequential generations, immutable lookup contexts, irreversible revocation and monotonic floors. A persistent initialization marker prevents missing publications from becoming fresh bootstrap state. The C reader adapter authenticates committed manager state on every fetch, including through existing handles after another connection publishes. The registry key is supplied separately, not stored in the database. This is not a network service or production V2 storage integration; operator protection against whole-manager rollback and issuer approval of floor-2 inventory remain required. Advance the additive internal API release to 2.6.0; item remains open.

  - Phase 4 validation: default DEBUG and Clang ASAN/UBSAN `make check` each pass 5 suites / 73 tests (14 command, 7 migration, 29 manager/runner, 10 C registry, 13 publication). All sanitizer suites and the standalone publication run use leak detection. Installed default non-web components pass 39 checks with 14 skips. Both Python references pass 23 tests; Clang manager analysis reports zero diagnostics. Distribution validation checks 15 byte-identical source members plus two generated files differing only in trailing whitespace. Version 2.5.0 -> 2.6.0, OpenAPI (120 operations / 9 capability routes), 12 immutable workflow references, syntax, TODO identity and diff checks pass. Optional Herradura providers and live HTTP/HTTPS flows were not rerun for this internal manager-only change; process-crash tests do not certify physical power-loss recovery.

  - Phase 4 component follow-up: installed Clang ASAN/UBSAN non-web verification also passes 39 checks with 14 skips, using only the documented legacy embedded-Perl `detect_leaks=0` exception. All five sanitizer check suites retain `detect_leaks=1`.

  - Phase 5: add trusted manager provisioning of random UUIDv4 storage/resource/record IDs with explicit storage/resource/record/field allocation levels. Reuse authenticated registry mappings instead of introducing a second catalog; preserve IDs across reopen and field registration. Allocate and sign candidates before the existing CAS publication, so conflicts/crashes cannot commit partial ID reservations. Reject duplicate contexts, reused/revoked lookups, revoked parents, RNG failures and retained-ID collisions. Add owner-side noncascading single-field revocation, preserve format floors, and keep schema/publication-only compatibility. Deployment/organization provisioning, owner authentication, real storage-handle mapping and V2 end-to-end integration remain pending; item stays open. Advance the additive internal API release to 2.7.0.

  - Phase 5 validation: default DEBUG and Clang ASAN/UBSAN `make check` each pass 5 suites / 88 tests (14 command, 7 migration, 29 manager/runner, 10 C registry, 28 publication/provisioning). All sanitizer suites use leak detection; the final standalone manager suite also passes with strict Python resource warnings. UUID hierarchy/persistence, all roles, revoked parents/IDs, RNG failure/collision, capacity, CAS, maximum uint64 issuance/overflow and provisioning/revocation crash checks pass. Installed default and sanitizer non-web components each pass 39 checks with 14 skips; only legacy embedded-Perl components use the documented leak-check exception. Both Python references pass 23 tests; Clang manager analysis reports zero diagnostics. Distribution validation checks 15 byte-identical source members and two normalized generated files; object inspection confirms RNG/crash hooks are fixture-only. Version 2.6.0 -> 2.7.0, OpenAPI (120 operations / 9 capability routes), 12 immutable workflow references, syntax, TODO identity and diff checks pass. Optional providers and live HTTP/HTTPS flows were not rerun for these internal-only APIs; process crashes do not certify physical power-loss recovery.

  - Phase 6: add trusted atomic resource/storage scope revocation using an active authenticated seed. Resource scope matches role/storage/resource across records, tables and fields; storage scope covers both external roles and rejects internal zero-storage identities. Preserve contexts, tombstones and floors in one generation/CAS, including races with child provisioning. This is a deletion-lifecycle prerequisite, not live storage mapping, file deletion, permanent scope bans or V2 integration; item stays open. Advance the additive internal API release to 2.8.0.

  - Phase 6 validation: default DEBUG and Clang ASAN/UBSAN `make check` each pass 5 suites / 98 tests (14 command, 7 migration, 29 manager/runner, 10 C registry, 38 publication/provisioning/revocation). All sanitizer suites retain leak detection; the standalone 38-test manager run also passes with strict Python resource warnings. Ten new regressions cover group membership/isolation, CAS races, crash/lost-ack recovery, tombstones/floors, invalid inputs, output aliasing, generation overflow, corrupt authority and capacity failure without partial revocation. Both Python references pass 23 tests; Clang manager analysis reports zero diagnostics. Distribution comparison verifies 15 identical source members and two normalized generated files; production object inspection confirms RNG/crash hooks remain fixture-only. Version 2.7.0 -> 2.8.0, OpenAPI (120 operations / 9 capability routes), 12 immutable workflow references, syntax, TODO identity and diff checks pass. Optional providers and live HTTP/HTTPS flows were not rerun for this internal-only API; process crashes do not certify physical power-loss behavior.

  - Phase 6 components: installed default and Clang ASAN/UBSAN non-web verifiers each pass 39 checks with 0 failures and 14 skips. Only the legacy embedded-Perl component flow uses the documented `detect_leaks=0` exception; all five sanitizer check suites and the standalone manager run retain `detect_leaks=1`.

  - Phase 7: add an immutable operation-scoped binding of an independently owner-approved schema/row/field map to current authenticated resource registrations. Require a full expected anchor, active seed/slots, matching resource/storage/role and canonical schema names; reject duplicate slots, mixed records at a row and split record IDs within a table. Copy input ownership, retain the format floor, provide binary-search slot lookup and an explicit full-anchor freshness recheck. Seventeen regressions include a valid 1024-slot map and synthetic SQLite path rename, row permutation and staging without deriving authority from candidate lookup columns. The API validates but does not authenticate/persist the owner's map; live owner adapters, atomic storage lifecycle ordering and V2 integration remain required. Advance the additive internal API release to 2.9.0; item stays open.

  - Phase 7 validation: default DEBUG and Clang ASAN/UBSAN `make check` each pass 5 suites / 115 tests (14 command, 7 migration, 29 manager/runner, 10 C registry, 55 manager lifecycle/binding). All sanitizer suites retain leak detection; the standalone 55-test manager run passes with strict Python resource warnings after rerunning an initial fixture-relink race. Both Python references pass 23 tests; Clang manager analysis reports zero diagnostics. The release archive contains 15 byte-identical checked source members and two normalized generated files; production object inspection confirms manager/binding test hooks are absent. Installed default non-web components pass 39 checks with 0 failures and 14 skips. Version 2.8.0 -> 2.9.0, OpenAPI (120 operations / 9 capability routes), 12 immutable workflow references, syntax, TODO identity and diff checks pass. Optional providers and live HTTP/HTTPS flows were not rerun for this internal-only API; synthetic SQLite mapping tests do not prove V2 authentication or owner-map provenance.

  - Phase 7 components: installed Clang ASAN/UBSAN non-web verification also passes 39 checks with 0 failures and 14 skips. Only this legacy embedded-Perl component flow uses the documented `detect_leaks=0` exception; all five sanitizer check suites and the standalone manager/binding run retain `detect_leaks=1`.

  - Phase 8: add an opt-in durable HMAC-authenticated owner-map catalog in the protected manager database, with independent uint64 revision/digest and dual registry/catalog CAS. Atomically initialize, replace whole approved slot maps and retain permanent name tombstones; never silently reset missing/corrupt state or retarget a map's resource handle/role. Stored binding authenticates catalog rows, revalidates current contexts and pins both anchors; freshness checks read both authorities in one transaction. Nineteen new regressions cover codec interoperability, lifecycle/CAS/crashes, cross-connection freshness, invalid/corrupt/foreign state, limits, overflow and registry races. Live owner authentication, storage mutation ordering, independent rollback recovery and V2 integration remain required; item stays open. Advance the additive internal API release to 2.10.0.

  - Phase 8 validation: default DEBUG and Clang ASAN/UBSAN `make check` each pass 5 suites / 134 tests (14 command, 7 migration, 29 manager/runner, 10 C registry, 74 manager lifecycle/catalog). All sanitizer suites retain leak detection; a standalone 74-test manager run also passes with strict Python resource warnings. An independent encoder verifies the complete catalog HMAC/digest, including tombstones and signed row extrema. Exact owner metadata reads support reconciliation without bypassing active-context binding. Both Python references pass 23 tests; Clang analysis reports zero diagnostics. Distribution comparison verifies 15 byte-identical source members and two normalized generated files; production object inspection confirms test hooks are absent. Installed default non-web components pass 39 checks with 0 failures and 14 skips. Version 2.9.0 -> 2.10.0, OpenAPI (120 operations / 9 capability routes), 12 immutable workflow references, syntax, TODO identity and diff checks pass. Optional providers/live HTTP(S) were not rerun for these internal-only APIs; process crashes do not certify power-loss recovery, and backing files are not part of the catalog transaction.

  - Phase 8 final components: installed default and Clang ASAN/UBSAN non-web verifiers against the final type-hardened build each pass 39 checks with 0 failures and 14 skips. Only legacy embedded-Perl components use the documented `detect_leaks=0` exception; all five sanitizer suites and the final strict 74-test manager run retain `detect_leaks=1`. BLOB-in-text/integer regressions enforce SQL type checks before conversion.

  - Phase 9: add explicit opt-in catalog-v2 authentication and crash-recoverable offline ColumnFile shuffle intents. Verify owner-approved file digest pins and identity-preserving slot permutations, sync private files/directories before intent publication, block stored binding/map edits while prepared, atomically install the target and sync directories before publishing its map and signed completion receipt. Recover interrupted installations forward; abort only with approved source still active. Exact revision/job receipts reconcile lost acknowledgements without reviving map tombstones. Nineteen new regressions exercise real SQLite readback, independent catalog encoding, CAS/concurrency, revocation, unsafe files, corruption, overflow and crashes around rename/sync/commit. Advance synchronized additive release metadata to 2.11.0. Item stays open: no live adapter or V2 writes, payload-integrity proof, automatic restore, cross-file transaction, independent rollback protection or power-loss certification.

  - Phase 9 validation: default DEBUG and Clang ASAN/UBSAN `make check` each pass 5 suites / 153 tests (14 command, 7 migration, 29 manager/runner, 10 C registry, 93 manager lifecycle/catalog/shuffle). All sanitizer suites retain `detect_leaks=1`; strict Python resource-warning runs pass all 93 default manager tests and the 19 new sanitizer shuffle tests. Independent catalog encoding verifies v2 HMAC/digest, including signed intents and receipts; full-width SQLite state checks reject truncation aliases. Both Python references pass 23 tests; Clang analysis reports zero diagnostics in manager and file helper. Distribution comparison verifies 17 byte-identical source members and two normalized generated files; production object inspection confirms crash/RNG hooks are absent. Installed default and sanitizer non-web components each pass 39 checks with 0 failures and 14 skips; only the legacy embedded-Perl component flow uses the documented `detect_leaks=0` exception. Version 2.10.0 -> 2.11.0, OpenAPI (120 operations / 9 capability routes), 12 immutable workflow references, syntax, TODO identity and diff checks pass. Optional providers/live HTTP(S) were not rerun for these internal-only APIs; existing Clang warnings in unchanged signal-action code remain unrelated.

  - Phase 10: expose an installed `caumedse-admin context-shuffle` offline owner adapter for existing provisioned manager catalogs. Require private canonical owner-approved JSON, a separate protected manager-key file, exact offline confirmation and explicit scope/registry/catalog/digest/slot pins. Verify full data/meta row coverage, matching supported schemas, SQLite integrity and typed cell equivalence before preparing a byte-preserving primary-key permutation. Status/complete/abort reconcile exact signed intent metadata without automatic pin refresh or authority reset. Eighteen command regressions include encrypted persisted readback, unsafe/malformed approvals, wrong mappings, altered cells/schema, stale pins, revocation and interrupted-install roll-forward. Advance synchronized release metadata to 2.12.0; #147 stays open for live adapters, independent monotonic recovery, V2 operations and migration/floor/provider acceptance gates. No key rotation, tag verification, candidate generation, registered-resource MAC updates or live-use claim.

  - Phase 10 validation: final default DEBUG and Clang ASAN/UBSAN `make check` each pass 6 suites / 171 tests (14 command, 7 migration, 29 manager/runner, 10 C registry, 93 manager lifecycle/catalog/shuffle, 18 owner command). All sanitizer suites retain leak detection. The 18 owner tests also pass against installed default, sanitizer and true non-DEBUG release binaries with strict Python resource warnings; installed sanitizer checks retain `detect_leaks=1`. Strict JSON rejects comments/trailing commas, duplicate keys/slots, mistyped rows and oversized approvals/cells. Installed default and sanitizer non-web components each pass 39 checks with 0 failures and 14 skips; only the unchanged embedded-Perl flow uses the documented `detect_leaks=0` exception. Both references pass 23 tests; release-mode Clang analysis reports zero adapter diagnostics. Distribution comparison verifies 22 identical source members and two normalized generated files, including the executable new suite; production test hooks are absent. Version 2.11.0 -> 2.12.0, OpenAPI (120 operations / 9 capability routes), 12 immutable workflow references, syntax, TODO identity and diff checks pass. Optional providers/live HTTP(S) were not rerun. True release validation uses default configure feature switches: existing explicit `--disable-DEBUG`/`--disable-TESTDATABASE` handling incorrectly enables those modes and is not changed here; existing unrelated Clang signal-action warnings remain.

  - Phase 11: add an opt-in separately keyed local anchor witness and guarded schema-2 owner approvals. Independently select the witness directory outside manager/export/staging trees; authenticate both manager pins in one read transaction and require exact witness agreement before guarded actions. Explicit witness advance accepts one manager counter increment with full previous-token CAS and unchanged other anchor/floor monotonicity; signed last-transition receipts handle lost acknowledgements. Durable initialization marker prevents missing DB from becoming fresh bootstrap. Twenty-four tests cover independent encoding, types/corruption/overflow, crashes/concurrency, manager/approval rollback, witness redirect rejection, separate key protection, skipped-publication refusal and guarded interrupted-target recovery. Advance synchronized additive release metadata to 2.13.0; item remains open. This is not hardware monotonic storage or an atomic manager/witness transaction; whole-witness/configuration rollback, key compromise and unguarded APIs remain outside the guard. Production key custody/rotation, independent recovery deployment, live/V2 integration and acceptance gates still require review.

  - Phase 11 validation: final default DEBUG and Clang ASAN/UBSAN `make check` each pass 7 suites / 195 tests (14 command, 7 migration, 29 manager/runner, 10 C registry, 93 manager lifecycle/catalog/shuffle, 18 owner command, 24 witness/guarded owner). All sanitizer suites retain `detect_leaks=1`. Installed default, sanitizer and true RELEASE commands each pass the 24 witness tests with strict Python resource warnings; installed sanitizer tests retain leak detection. Independent encoding verifies witness HMAC/digest and receipts; rollback tests distinguish retained-newer-witness rejection from the unsupported replay of the witness itself. Bidirectional ancestor/descendant boundaries keep witness out of manager/export/staging trees. Both installed DEBUG component profiles pass 39 checks with 0 failures and 14 skips; only unchanged legacy embedded-Perl components use the documented leak-check exception. Both references pass 23 tests; Clang analysis reports zero diagnostics in witness, owner and manager. Distribution comparison checks 26 identical source members and two normalized generated files, with executable test wrapper and fixture-only crash hooks. Version 2.12.0 -> 2.13.0, OpenAPI (120 operations / 9 capability routes), 12 immutable workflow references, syntax, TODO identity and diff checks pass. Optional providers/live HTTP(S) were not rerun; existing configure disable-flag behavior and unrelated warnings remain unchanged. Process-crash tests do not certify physical power-loss or hardware monotonic recovery.

  - Phase 12: add read-only authenticated witness reconciliation against an independently retained token and explicitly reapproved manager pair. Classify current, advance-required or already-advanced last receipt without refreshing pins, publishing state or bypassing guards; reject rollback/forks/skips and expired tokens. Document an offline restoration procedure with independent selector/key/token retention, fail-closed recovery and no force/reset. Advance additive release metadata to 2.14.0; #147 remains open for production custody/rotation and monotonic deployment, live lifecycle adapters, V2 crypto and migration/provider acceptance gates.

  - Phase 12 validation: default DEBUG and Clang ASAN/UBSAN `make check` each pass 7 suites / 207 tests, including 36 witness/guarded owner tests (12 new). Installed default, sanitizer and true RELEASE commands each pass all 36 witness tests with strict Python resource warnings; sanitizer suites retain leak detection. Both installed non-web component profiles pass 39 checks / 0 failures / 14 skips, with only the unchanged embedded-Perl component flow using the documented leak-check exception. Tests verify unchanged witness/manager/approval/payload bytes, alias/null-output contracts, lost-ack classification, forks/skips/floors/overflow, expired tokens and restore rejection against independently retained witnesses/tokens. Both references pass 23 tests; Clang analysis reports zero diagnostics in witness/owner. Distribution comparison verifies nine changed source members and whitespace-normalized generated configure. Exact 2.13.0 -> 2.14.0 minor increment, OpenAPI (120 operations / 9 routes), 12 workflow pins, syntax, 152 ordered unique TODO identities and diff checks pass. Initial sandboxed LeakSanitizer runs failed thread inspection and were rerun outside the sandbox; an overflow fixture was corrected before final passing runs. Optional providers/live HTTP(S) were not rerun; existing configure disable-flag behavior and unrelated signal-action warnings remain unchanged. This validates local reconciliation, not physical power loss, independent monotonic deployment or production V2 use.

  - Phase 13: add a guarded, read-only registered ColumnFile/ResourcesDB paired-artifact preflight. Strict schema-3 owner approval binds both file pairs, selected registration/profile and a separately supplied retained current witness token; verify complete ciphertext-preserving slot permutation, selected field/file MACs, all three lookups and persisted data/meta/logical row-order integrity. Only the selected encrypted partMAC may change; schema, salts, identity, lookup/timestamp values and unrelated records remain exact. Existing publishers reject schema 3; new command is check-only and cannot install either artifact. Advance additive metadata to 2.15.0. #147 remains open: durable authenticated two-file publication/blocking and crash reconciliation are required next, before live use, alongside production custody/monotonic deployment, V2 crypto and migration/provider acceptance gates.

  - Phase 13 validation: final default DEBUG and Clang ASAN/UBSAN `make check` each pass 8 suites / 228 cases (227 pass, 1 optional NLA1-provider skip). The new suite has 21 cases (20 pass, 1 skip), including AES-GCM/CBC, encrypted rowOrder, MAC/sign integrity, unchanged artifacts, registration/lookup/MAC mismatch, recomputed file MAC over corrupt/NUL/native-mislabelled payloads, invalid schemas/keys/paths/sidecars, stale pins, floor-2 refusal and interrupted read-only retries. Installed DEBUG, sanitizer and true RELEASE commands each pass the same 21-case strict resource-warning suite; full/focused sanitizer runs retain leak detection. Both installed non-web profiles pass 39 checks / 0 failures / 14 skips; only unchanged embedded-Perl component flow uses the documented leak-check exception. Both references pass 23 tests; final owner Clang analysis reports zero diagnostics. Distribution verifies ten changed source members, two normalized generated files and executable wrapper. Exact 2.14.0 -> 2.15.0 minor increment, OpenAPI (120 operations / 9 routes), 12 workflow pins, syntax, 152 ordered unique TODO identities and diff checks pass. Early validation corrected fixture metadata ordering and tightened schema/floor/frame gates; overlapping recursive build targets were rerun separately after transient linker failures. Optional provider builds/live HTTP(S) were not rerun; existing configure disable-flag behavior and unrelated warnings remain unchanged. This verifies preflight only, not two-file installation, V2 binding or physical power-loss recovery.

  - Phase 14: add opt-in authenticated catalog-v3 paired manager intents and offline forward recovery for ColumnFile/ResourcesDB. Persist both path/digest pairs, an opaque owner-reviewed registration/profile commitment, target slots, random job and exact-revision receipts. Block all stored maps while paired publication is pending; verify remaining candidates before install, sync ColumnFile then ResourcesDB, publish the map only after both, and permit abort only with both sources. Single-file recovery rejects paired jobs. Advance additive metadata to 2.16.0. Item stays open: the installed command remains check-only; canonical commitment/preflight handoff, guarded owner recovery with explicit witness approval at each revision, live/V2 integration and production custody/monotonic deployment still require implementation.

  - Phase 14 validation: default DEBUG and Clang ASAN/UBSAN `make check` each pass 8 suites / 265 cases (264 pass, 1 optional NLA1-provider skip), including 130 manager cases and 37 new paired-intent cases. A separate strict-resource-warning sanitizer run passes all 37 new cases with explicit leak detection and UBSAN halt-on-error. Tests cover independent catalog-v3 encoding, global map blocking, single/pair recovery isolation, exact receipts/CAS, malformed/unsafe companions, candidate checks before install, both rename-before-sync crashes, partial-install forward recovery, prepare/complete/abort/upgrade crashes and lost acknowledgements, revocation/overflow, and explicit witness advancement/reconciliation. Installed default non-web verification passes 39 checks / 0 failures / 14 skips. Both reference suites pass 23 tests, manager Clang analysis reports zero diagnostics, and a prior catalog-v2 reader rejects upgraded authority. Distribution comparison verifies nine changed source members plus normalized generated configure; production objects contain no crash/RNG hooks. Exact 2.15.0 -> 2.16.0 minor increment, OpenAPI (120 operations / 9 routes), 12 workflow pins, syntax, 152 ordered unique TODO identities and diff checks pass. Optional provider builds and live HTTP(S) flows were not rerun for these internal-only APIs. No guarded installed publication, V2 authentication or physical power-loss claim is added.

  - Phase 14 installed sanitizer validation: the installed ASAN/UBSAN non-web component flow also passes 39 checks / 0 failures / 14 skips. Only this unchanged embedded-Perl component flow uses the documented `detect_leaks=0` exception; full and focused sanitizer test suites retain leak detection.

  - Phase 15: expose guarded registered owner init/prepare/status/complete/abort actions using the paired manager core. Reverify full crypto preflight at init/prepare, commit canonical typed registration/profile SHA256, and match authenticated paired receipts before recovery without requiring deleted candidates. Require exact current manager/witness pins, independently retained current witness tokens and separately approved witness advancement after each publication. Single-file commands reject paired metadata. Advance additive release metadata to 2.17.0. #147 stays open for production custody/rotation and independent monotonic recovery deployment, live lifecycle/UUID adapters, V2 crypto and migration/floor/provider acceptance. Status is metadata only; no live lease, key rotation, automatic pin refresh, unguarded-reader atomic visibility or physical power-loss claim is added.

  - Phase 15 validation: default DEBUG and Clang ASAN/UBSAN `make check` each pass 8 suites / 290 cases (288 pass, 2 optional NLA1-provider skips), including 46 registered cases with 25 new guarded owner cases. Installed DEBUG and true RELEASE commands each pass the same 46-case suite (44 pass, 2 skips) with strict Python resource warnings. Installed sanitizer new-owner coverage passes 25 cases (24 pass, 1 skip) with explicit leak detection and UBSAN halt-on-error. Both installed non-web component profiles pass 39 checks / 0 failures / 14 skips; only unchanged embedded-Perl component flow uses the documented leak-check exception. Tests cover canonical independent selection encoding/JSON equivalence, init/prepare crypto handoff, explicit witness reapproval, both rename boundaries and catalog-write/commit crash recovery, lost acknowledgements, receipt expiry, blocked/unknown bytes, selector/path/digest/slot/profile substitution, single/pair separation, raised-floor refusal and retained-witness rollback rejection. Both references pass 23 cases; owner Clang analysis reports zero diagnostics. Distribution matches seven changed source members plus whitespace-normalized generated configure; production objects contain no test crash hooks. Exact 2.16.1 -> 2.17.0 minor increment, OpenAPI (120 operations / 9 routes), 12 workflow pins, validator fixtures, syntax, 152 ordered unique TODO identities and diff checks pass. Initial reused-build setup failures (missing sanitizer autotools metadata and stale RELEASE fault-injection fixture) were corrected before passing reruns. Optional provider builds and live HTTP(S) flows were not rerun for this offline CLI change; no V2/provider authentication or physical power-loss claim is added.

  - Phase 15 strict sanitizer validation: repeat the 25-case installed owner suite with CI's abort/string/stack-use-after-return checks, `LSAN_OPTIONS=exitcode=97` and `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1:exitcode=98`; 24 pass and 1 optional-provider skip. Distinct sanitizer failure codes prevent expected command rejections from masking findings when private-command diagnostics are suppressed.

  - Phase 16: add trusted same-storage ColumnFile copy-identity preparation from an authenticated active owner map. Allocate one fresh resource and grouped fresh record UUIDs in one registry generation, preserving source contexts/catalog and retaining scope/storage/schema/slots. Recheck both registry/catalog pins and shuffle blocking under the final publication lock; publish no partial IDs on RNG, collision, capacity, stale-map or crash failures. Return an owned allocation descriptor, not a stored map/file-copy authorization. Keep registry and later catalog/witness advances explicit and separate. Advance additive release metadata to 2.18.0. #147 remains open for guarded copy allocation recovery, complete inventory/context-aware re-encryption and durable publication, rename/delete adapters, production custody/monotonic deployment, V2 and migration/provider acceptance. No physical copy, live route or V2 write is enabled; legacy clone readback is compatibility, not AEAD substitution resistance.

  - Phase 16 validation: default DEBUG, true RELEASE and strict Clang ASAN/UBSAN `make check` each pass 8 suites / 308 cases (306 pass, 2 optional NLA1-provider skips), including 148 manager cases and 18 new copy cases. Full sanitizer checks retain leak detection, abort/string/stack-use-after-return checks and distinct LSAN/UBSAN failure codes. The separate focused run passes all 18 cases with strict Python resource warnings. Tests independently verify canonical snapshots/UUID grouping, source/catalog retention, stale pins and concurrent catalog/removal/revocation, retained names, RNG/batch collisions, capacity/floor/overflow, shuffle blocking, pre/post-commit crash atomicity, explicit witness sequencing and legacy renamed/copied readback without a V2 claim. Both installed non-web component profiles pass 39 checks / 0 failures / 14 skips; only the unchanged embedded-Perl component flow uses the documented leak-check exception. Both references pass 23 cases and manager Clang analysis reports zero diagnostics. Distribution matches eight changed source members plus normalized generated configure; all three production manager objects contain no fault-injection hooks. Exact 2.17.0 -> 2.18.0 minor increment, OpenAPI (120 operations / 9 routes), 12 workflow pins, validator fixtures, syntax, 152 ordered unique TODO identities and diff checks pass. Initial focused-test helper/fixture attribute collision was fixed before passing reruns. Optional providers and live HTTP(S) flows were not rerun for this internal API; no physical copy authorization, V2 authentication or power-loss guarantee is added.

  - Phase 17: add optional signed caller-retained copy allocation plans. Prepare fixes UUIDs/descriptor/next snapshot without publication; status and commit authenticate independently retained digests and original pins, permit exact lost-ack retry only at the planned next registry with unchanged catalog, and reject competing/later authority. Add a trusted witness-gated commit wrapper requiring exact current approval before allocation and explicit separate witness advancement afterward. No manager schema upgrade or receipt table is introduced; the owner must privately persist/fsync the reviewed plan before commit. Advance additive metadata to 2.19.0. #147 stays open for an installed durable-plan handoff/recovery command, physical copy inventory/re-encryption/publication, rename/delete adapters, production custody/monotonic deployment and V2/migration/provider acceptance. No physical file copy, automatic witness advance or V2 write is enabled.

  - Phase 17 validation: final default DEBUG, true RELEASE and strict Clang ASAN/UBSAN `make check` each pass 8 suites / 327 cases (325 pass, 2 optional NLA1-provider skips), including 167 manager cases and 19 new plan/guard cases. Final focused default and sanitizer runs pass all 19 with strict Python resource warnings; full/focused sanitizer checks retain leak detection, abort/string/stack-use-after-return checks and distinct LSAN/UBSAN exit codes. Tests independently verify plan/snapshot encoding, fsynced retained bytes, prepare without publication, unchanged-byte exact retries, competing plans, rehashed tampering, signed malformed metadata/limits/order, signed-row extremes, stale/source changes, explicit witness approval/rollback and write/commit crash recovery. Review found generic witness step reconciliation did not alone enforce the original registry digest; a failing regression confirmed it, and final guard tests require the full original witness pair for advance-required recovery. Initial duplicate-field test setup was corrected to use an unrelated record. Both final installed non-web profiles pass 39 checks / 0 failures / 14 skips; only unchanged embedded-Perl component flow uses the documented leak-check exception. Both reference suites pass 23 cases; manager/witness Clang analyses report zero diagnostics. Distribution matches ten changed source members plus normalized generated configure; all tested source copies match and production objects contain no fault-injection hooks. Exact 2.18.0 -> 2.19.0 minor increment, OpenAPI (120 operations / 9 routes), 12 workflow pins, validator fixtures, syntax, 152 ordered unique TODO identities and diff checks pass. Optional providers and live HTTP(S) flows were not rerun for these internal APIs. No installed copy command, physical copy authorization, V2 authentication or power-loss guarantee is added.

  - Phase 18: expose installed `context-copy-plan` prepare/status/commit and separately approved witness advancement. Require a strict independent request manifest, original pins, retained plan digest/witness token and disjoint private custody/authority/export paths. Prepare exclusively creates/syncs a private plan without registry publication or overwriting uncertain evidence; status/commit authenticate the source name and lookup vector as well as the retained plan/pins. Explicit witness advancement requires the separately approved exact next registry token. Add binary private-file reading and request matching without changing backing-file formats or live routes. Advance additive metadata to 2.20.0. #147 remains open for guarded physical-copy inventory/preflight/recovery, context-aware re-encryption and durable artifact/catalog publication, rename/delete adapters, production custody/monotonic deployment and V2/provider/migration acceptance. No physical file copy or V2 write is enabled.

  - Phase 18 validation: default DEBUG, true RELEASE and strict Clang ASAN/UBSAN `make check` each pass 8 suites / 347 cases (345 pass, 2 optional NLA1-provider skips), including 38 owner cases with 20 new installed-command cases and 167 manager cases. Installed DEBUG, RELEASE and sanitizer commands each pass all 20 new cases with strict Python resource warnings; full/installed sanitizer runs retain leak detection, abort/string/stack-use-after-return checks and distinct LSAN/UBSAN failure codes. Tests cover explicit prepare/status/commit/witness advancement and retry, exclusive private-file durability, actual partial-write retention with no allocation, valid-source/request substitution, unsafe receipt types/modes/links, canonical/disjoint directories, strict schema/options, missing/stale/replayed authority and installed recovery after fixture-injected write/commit crashes. Both installed non-web component profiles pass 39 checks / 0 failures / 14 skips; only unchanged embedded-Perl component flow uses the documented leak-check exception. Both references pass 23 cases and owner/manager Clang analyses report zero diagnostics. Distribution matches nine changed source members plus normalized generated configure; tested source copies match and production objects contain no fault-injection hooks. Exact 2.19.0 -> 2.20.0 minor increment, OpenAPI (120 operations / 9 routes), 12 workflow pins, validator fixtures, syntax, 152 ordered unique TODO identities and diff checks pass. Initial sanitizer checks found missing contract/sample Python files in the reused temporary build tree; repository inputs were restored before the passing rerun. Optional providers and live HTTP(S) flows were not rerun for this offline command. No physical copy, complete payload inventory, V2 authentication or power-loss guarantee is claimed.

  - Phase 19: add schema-2 check-only `context-copy-plan --check-candidate` for a retained allocation plan, complete selected ColumnFile cell coverage and a distinct byte-exact legacy candidate. Require independently approved source/candidate hashes and profile, private/disjoint artifacts and organization-key handling, current source/destination bindings where applicable, and exact manager/witness reconciliation before/after. Reuse strict bounded read-only SQLite/legacy crypto/integrity verification; reject partial maps, unexpected cells/schema and unsupported/V2 frames. Report context authentication absent and publication disabled. Preserve schema-1 allocation actions; schema 2 cannot mutate authority. Advance additive metadata to 2.21.0. #147 remains open for ResourcesDB/whole-export association and inventory, physical-copy recovery/publication, context-aware re-encryption, V2/provider/migration acceptance, rename/delete adapters and production custody/monotonic deployment. No file copying or V2 write is enabled.

  - Phase 19 validation: default DEBUG, true RELEASE and strict Clang ASAN/UBSAN `make check` each pass 8 suites / 365 cases (363 pass, 2 optional NLA1-provider skips), including 56 owner cases with 18 new candidate-preflight cases and 167 manager cases. Installed DEBUG, RELEASE and sanitizer commands each pass all 18 new cases with strict Python resource warnings; full/installed sanitizer checks retain leak detection, abort/string/stack-use-after-return checks and distinct LSAN/UBSAN failure codes. Tests cover complete ready/committed maps, AES-GCM/CBC, unchanged files/authority, partial/missing/unknown cells, unmapped rows despite reapproved hashes, ciphertext/forged-V2-header tampering, changed clones, schema objects, stale pins, unsafe paths/files/sidecars and request substitution. Clean installed non-web component profiles each pass 39 checks / 0 failures / 14 skips; only the unchanged embedded-Perl sanitizer component flow uses the documented leak-check exception. Initial reused RELEASE/sanitizer trees lacked autotools inputs; these were restored before passing reruns. A default component timeout left incomplete markers and a subsequently malformed installed ResourcesDB; the old prefix was retained, fresh installed DBs were integrity-checked and component checks rerun with explicit longer timeouts (360s DEBUG / 600s sanitizer), without engine/default-timeout changes. Both references pass 23 tests; owner Clang analysis reports zero diagnostics. Distribution matches six changed source members plus normalized generated configure, tested copies match, and production owner objects contain no fault-injection hooks. Exact 2.20.0 -> 2.21.0 minor increment, OpenAPI (120 operations / 9 routes), 12 workflow pins, validator fixtures, syntax, 152 ordered unique TODO identities and diff checks pass. Optional provider builds and live HTTP(S) flows were not rerun for this offline check. No ResourcesDB/whole-export acceptance, V2 authentication, file publication or power-loss guarantee is added.

  - Phase 20: add schema-3 read-only `context-copy-plan --check-registration` on top of complete legacy candidate preflight. Pin the source ResourcesDB, require independent row/document/storage/org-resource/column selectors and stored access path, reuse strict schema/field-MAC/lookup/whole-file partMAC verification, and reject duplicate filenames/selector groups, multipart, remote/duplicate/mismatched storage associations. Hold all three artifact snapshots through checks and reverify file identities plus original plan/manager/witness approval; publish nothing and report context authentication absent. Preserve schema-1/2 contracts and advance additive metadata to 2.22.0. #147 stays open for whole-export inventory, destination registration, guarded physical-copy recovery/publication, context-aware V2 re-encryption and provider/migration/floor acceptance, rename/delete adapters and production custody/monotonic deployment. No candidate ResourcesDB publication or V2 write is enabled.

  - Phase 20 validation: default DEBUG, true RELEASE and strict Clang ASAN/UBSAN `make check` each pass 8 suites / 384 cases (382 pass, 2 optional NLA1-provider skips), including 75 owner cases with 19 new source-registration cases, 167 manager cases and all 46 registered-owner regressions. Installed DEBUG, RELEASE and sanitizer commands each pass all 19 new cases with strict Python resource warnings; full/installed sanitizer runs retain leak detection, abort/string/stack-use-after-return checks and distinct LSAN/UBSAN failure codes. Coverage includes ready/committed GCM/CBC read-only checks, each selector/lookup mismatch despite reapproved hashes, valid fresh ColumnFile ciphertext accepted by the weaker candidate check but refused with its old registered file MAC, filename/selector/storage duplicates, multipart/remote refusal, org/access-path mismatch, private DB paths/modes/sidecars/links, schema/metadata downgrade and schema/action/plan/witness isolation. Clean installed non-web component profiles pass 39 checks / 0 failures / 14 skips; only unchanged embedded-Perl sanitizer component flow uses the documented leak-check exception. Installed ResourcesDB/RolesDB/LogsDB integrity checks pass before runs; explicit local-load timeouts are 600s DEBUG / 900s sanitizer, without default-timeout or engine changes. Both references pass 23 tests, owner Clang analysis reports zero diagnostics, and distribution matches six changed source members plus normalized generated configure. Tested copies match; production owner objects contain no fault-injection hooks. Exact 2.21.0 -> 2.22.0 minor increment, OpenAPI (120 operations / 9 routes), 12 workflow pins, validator fixtures, syntax, 152 ordered unique TODO identities and diff checks pass. Optional provider builds and live HTTP(S) flows were not rerun for this offline check. No whole-export inventory, destination acceptance/publication, V2 authentication or power-loss guarantee is added.

  - Phase 21: add schema-4 read-only `context-copy-plan --check-export`, retaining complete selected ColumnFile/candidate, registration, plan and manager/witness checks. Authenticate all document fields/lookups and registered payload file MACs, require complete numeric part groups and unique matching local storage at the approved historical access path, and reject missing/extra/unsafe export entries. Account for ResourcesDB, RolesDB and LogsDB; only ResourcesDB and the selected ColumnFile receive their existing strict schema/crypto checks. Recheck bounded file metadata, enumerate twice and refuse directory changes. Preserve schema-1/2/3 actions and advance additive metadata to 2.23.0. #147 remains open for independently approved destination registration and guarded copy recovery/publication, context-aware V2 re-encryption, provider/migration/floor acceptance, rename/delete adapters and production custody/monotonic deployment. No publication, V2 writes or whole-export plaintext/crypto acceptance is added.

  - Phase 21 validation: default DEBUG, true RELEASE and strict Clang ASAN/UBSAN `make check` each pass all 8 suites, covering 403 distinct cases (401 pass, 2 optional NLA1-provider skips), including 94 distinct owner cases and 19 new export cases. Initial discovery repeated 19 registration cases through a class alias; remove the alias and rerun all 94 owner cases in DEBUG/RELEASE. Installed commands in all three profiles pass the final 19 export cases with strict Python resource warnings. Full/installed sanitizer checks retain leak detection, abort/string/stack-use-after-return checks and distinct LSAN/UBSAN failure codes; the initial sandbox run aborted on LeakSanitizer's ptrace restriction, and the unrestricted strict rerun passed. New coverage includes read-only ready/committed GCM/CBC, raw multipart files, missing/extra/unsafe artifacts, tampered payloads/fields/lookups despite approved ResourcesDB hashes, incomplete/duplicate/inconsistent/invalid part groups, orphan/remote/mismatched storage and schema/action/retained-approval isolation. Fresh DEBUG/sanitizer installed databases pass 3/3 integrity checks per profile; non-web component verifiers each pass 39 checks / 0 failures / 14 skips, using only the existing embedded-Perl leak-check exception for sanitizer components. Both reference contracts pass 23 tests; owner and offline-helper Clang analysis reports zero diagnostics. Distribution matches eight changed source members plus normalized generated configure; all three tested source copies match and production owner/offline objects contain no crash hooks. Exact 2.22.0 -> 2.23.0 minor increment, OpenAPI (120 operations / 9 routes), 12 workflow pins, validator fixtures, syntax, 152 ordered unique TODO identities and diff checks pass. Optional provider builds and live HTTP(S) flows were not rerun for this offline inventory action. No destination registration/publication, unselected-payload plaintext acceptance, V2 authentication or power-loss guarantee is added.

  - Phase 22: add schema-5 read-only `context-copy-plan --check-destination`, retaining all source-export, candidate, registration, plan and manager/witness checks. Require a separately pinned staged ResourcesDB with exactly one independently approved same-storage/same-column fresh-document registration; authenticate all new row fields/lookups and whole-candidate partMAC. Preserve every existing ResourcesDB cell, SQL type and schema object, and retain decoded source payload metadata in the new row. Reject reused document/row IDs, unapproved additions/edits/removals, wrong selectors/paths/MACs, unsafe files and weaker-action substitution. Hold four bounded read-only snapshots and recheck file/binding/witness approval. Preserve schema-1/2/3/4 contracts and advance additive release metadata to 2.24.0. #147 stays open for guarded durable copy publication/crash reconciliation and destination maps, V2/provider/migration/floor acceptance, rename/delete adapters and production custody/monotonic deployment. No installation, map publication, witness advance, durable acceptance receipt or V2 write is enabled.

  - Phase 22 validation: default DEBUG, true RELEASE and strict Clang ASAN/UBSAN `make check` each pass all 8 suites / 422 cases (420 pass, 2 optional NLA1-provider skips), including 113 owner cases with 19 new destination cases, 167 manager cases and all 46 registered-owner regressions. Installed commands in all three profiles pass all 19 destination cases with strict Python resource warnings; full/installed sanitizer checks retain leak detection, abort/string/stack-use-after-return checks and distinct LSAN/UBSAN failure codes. Coverage includes read-only ready/committed GCM/CBC, independently mismatched selectors/path, reapproved DB hashes with altered lookups, authenticated incorrect whole-file MACs, valid changed new-row metadata, multipart/wrong basename, globally reused document IDs, absent/extra/replaced rows, SQL NULL/type/schema/metadata changes, stale hashes, unsafe paths/modes/links/sidecars/FIFO, complete source-inventory enforcement and strict schema/action/retained-approval isolation. An initial downgrade test set schemaVersion to its existing value; correct the fixture to a real downgrade before passing reruns. Fresh DEBUG/sanitizer installed DBs pass 3/3 integrity checks per profile; non-web verifiers each pass 39 checks / 0 failures / 14 skips, with only the existing embedded-Perl sanitizer component leak-check exception. Both reference contracts pass 23 tests and owner Clang analysis reports zero diagnostics. Distribution matches six changed source members plus normalized generated configure; source/test copies match all three builds and production owner objects contain no crash hooks. Exact 2.23.0 -> 2.24.0 minor increment, OpenAPI (120 operations / 9 routes), 12 workflow pins, validator fixtures, syntax, 152 ordered unique TODO identities and diff checks pass. Optional provider builds and live HTTP(S) flows were not rerun for this offline preflight. No installation, destination-map publication, witness advance, durable acceptance receipt, V2 authentication or power-loss guarantee is added.

  - Phase 23: add a durable signed publication-intent handoff before irreversible copy publication. New manager primitives authenticate the exact committed allocation/original catalog, unused destination map name and independently approved canonical request digest without changing authority formats/state. Schema-6 installed prepare/status actions retain full phase-22 preflight, require an explicitly advanced witness and current retained token, exclusively create/fsync private bounded signed evidence and authenticate both independently retained digests on status. Bind all artifact/registration/pin/custody metadata while accepting equivalent JSON spelling; refuse stale, partial, substituted or unsafe evidence without overwrite/reset. Preserve schema-1/2/3/4/5 contracts and advance additive release metadata to 2.25.0. #147 remains open for guarded artifact/catalog publication with blocking/crash reconciliation, V2/provider/migration/floor acceptance, rename/delete adapters and production custody/monotonic deployment. The intent is not a binding block or acceptance token; no files are installed or maps/witnesses published.

  - Phase 23 validation: default DEBUG, true RELEASE and strict Clang ASAN/UBSAN `make check` each pass all 8 suites / 443 cases (441 pass, 2 optional NLA1-provider skips), including 134 owner cases with 21 new publication-intent cases, 167 manager cases and all 46 registered-owner regressions. Installed commands in all three profiles pass all 21 new cases with strict Python resource warnings; full/installed sanitizer checks retain leak detection, abort/string/stack-use-after-return checks and distinct LSAN/UBSAN failure codes. Coverage includes GCM/CBC, committed allocation/current advanced witness requirements, no overwrite, retained partial writes, real SIGKILL with acknowledgement withheld and reviewed-digest recovery, tampering despite a reapproved hash, request/custody substitution, canonical JSON spelling, physically changed/reapproved ResourcesDB accepted by weaker preflight but refused with the old intent, invalid/existing destination maps, stale registry/catalog, unsafe evidence and strict schema/action isolation. Initial stale-catalog setup used incorrectly ordered destination slots; correct it to a valid source-map publication before all passing reruns. Fresh DEBUG/sanitizer installed DBs pass 3/3 integrity checks per profile; non-web verifiers each pass 39 checks / 0 failures / 14 skips, with only the existing embedded-Perl sanitizer component leak-check exception. Both reference contracts pass 23 tests; owner and manager Clang analysis reports zero diagnostics. Distribution matches eight changed source members plus normalized generated configure; source/test copies match all three builds and production owner/manager objects contain no fault hooks. Exact 2.24.0 -> 2.25.0 minor increment, OpenAPI (120 operations / 9 routes), 12 workflow pins, validator fixtures, syntax, 152 ordered unique TODO identities and diff checks pass. Optional provider builds and live HTTP(S) flows were not rerun for this offline handoff. No artifact installation, binding block, catalog/witness publication, durable acceptance token, V2 authentication or power-loss guarantee is added.

  - Phase 24: add the trusted offline manager copy publisher core. Explicit catalog-v4 initialization precedes allocation/publication intents; typed job metadata binds retained digests, pins, paths, hashes and destination slots under a new catalog HMAC domain. Prepare reserves final catalog capacity, persists a job and blocks all stored maps/normal writers without touching artifacts. Recovery uses Linux atomic no-replace ColumnFile installation, then ResourcesDB replacement, then atomic destination-map/receipt publication; interruption retains the block and permits forward-only recovery after the first move. Abort requires original files and absent new target; exact finished-pair retries verify active artifacts without another revision. Preserve source map/ColumnFile and registry identities, retain receipts, and leave witness approval/organization-key preflight to the trusted caller. Advance additive release metadata to 2.26.0. #147 stays open for the installed witness-guarded owner adapter, V2/provider/migration/floor acceptance, rename/delete and production custody/monotonic deployment. No live-reader lease, V2 authentication or power-loss guarantee is added.

  - Phase 24 validation: final DEBUG/true RELEASE `make check` pass all 8 suites / 463 cases (461 pass, 2 optional NLA1-provider skips), including 154 owner cases with 20 new publisher cases, 167 manager cases and 46 registered-owner regressions. The strict Clang ASAN/UBSAN matrix plus restored-input `make recheck` covers the same suites/cases; final installed publisher tests additionally pass all 20 cases on the rebuilt v4 schema guard. Installed DEBUG/RELEASE commands also pass all 20 cases, with strict Python resource warnings in every profile. Full/installed sanitizer runs retain leak detection, abort/string/stack-use-after-return checks and distinct LSAN/UBSAN failure codes. Tests cover GCM/CBC engine readback, preserved source/registry, explicit witness advancement, global blocking, no-replace conflicts including a paused writer, original-only abort, partial installs/SQL commit interruption, exact lost-ack retry, stale/tampered/missing artifacts, output aliasing, typed journal/flag/trigger/view tampering and a retained actual v3 reader refusing v4. Initial fixture checks were corrected to retain upgraded catalog pins, use the engine reader for CBC and avoid fetching corrupted pins during negative tests. Two reused build trees lacked committed sample inputs; restore samples and rerun affected CLI tests before passing final runs/rechecks. The final schema guard was verified by final full DEBUG/RELEASE and installed sanitizer publisher cases. Fresh DEBUG/sanitizer installed DBs pass 3/3 integrity checks per profile; non-web verifiers each pass 39 checks / 0 failures / 14 skips, with only the existing embedded-Perl sanitizer component leak-check exception. Both reference contracts pass 23 tests; manager/offline Clang analysis reports zero diagnostics. Distribution matches eleven changed source members plus normalized generated configure; source/test copies match all builds and production manager/offline objects contain no fault hooks. Exact 2.25.0 -> 2.26.0 minor increment, OpenAPI (120 operations / 9 routes), 12 workflow pins, validator fixtures, syntax, 152 ordered unique TODO identities and diff checks pass. The retained v3-reader probe is optional when its binary is unavailable; optional provider builds and live HTTP(S) flows were not rerun. Installed CLI publication/witness guards, V2 and power-loss guarantees remain outside this core phase.

  - Phase 25: expose catalog-v4 initialization and the installed witness-guarded copy publisher through `context-copy-plan`. Schema-1 init precedes plans; schema-6 prepare repeats full organization-key payload/registration/export/destination preflight and retained intent checks before persisting the block. Status/complete/abort/explicit witness advancement require original retained evidence plus independently approved current pins, match the authenticated journal to the canonical original request, and recover after staging consumption. Pending mutations require an exact current retained witness token; finished retries and explicit witness lost-ack retries retain the core recovery rules. Preserve existing schemas/actions, suppress legacy crypto diagnostics and advance additive metadata to 2.27.0. #147 remains open for context-aware V2 re-encryption/substitution acceptance, provider/migration/floor acceptance, rename/delete and production custody/independent monotonic deployment.

  - Phase 25 validation: DEBUG/true RELEASE full matrices plus complete corrected owner rechecks cover 8 suites / 476 distinct cases per profile (473 pass, 3 optional skips), including 167 owner cases and 13 new installed-publisher cases. Strict Clang ASAN/UBSAN covers the same cases through the full matrix plus a corrected 13-case rerun: the matrix's only failures were the new setup assertion expecting stale status for a malformed all-zero witness token; the command correctly returned invalid status. After correcting that assertion, all 13 affected cases pass under strict sanitizers and all 167 owner cases pass in DEBUG/RELEASE. Installed DEBUG passes all 13 cases with strict Python resource warnings. Leak detection, abort/string/stack-use-after-return checks and distinct LSAN/UBSAN failure codes remain enabled for sanitizer suites. Coverage includes GCM/CBC engine readback, explicit witness boundaries, source preservation, original-only abort, retained/request/pin substitution, consumed staging, fixture crash checkpoints and lost acknowledgements, private evidence and schema/action isolation. Fresh DEBUG/sanitizer installed DBs pass 6/6 integrity checks; non-web component verifiers each pass 39 checks / 0 failures / 14 expected skips, with only the existing embedded-Perl leak-check exception for sanitizer components; both reference contracts pass 23 cases, owner Clang analysis reports zero diagnostics, and source/test/version copies match all three builds. Exact 2.26.0 -> 2.27.0 minor increment, OpenAPI (120 operations / 9 routes), 12 immutable workflow pins and validator fixtures, 152 ordered unique TODO IDs, syntax and diff checks pass. Restore missing committed inputs and remove generated Python caches from the reused sanitizer tree before validating the source distribution's eight changed members (normalized configure newline). Optional provider builds and live HTTP(S) flows were not rerun; V2 remains disabled.

  - Phase 26: add a check-only draft V2 codec/copy acceptance harness before runtime integration. The C fixture implements strict frame/AAD/context parsing and the frozen KDF, authenticates with the optional existing NLA1 provider, re-encrypts synthetic copies into fresh same-scope resource/record contexts, and checks persisted readback plus cross-context rejection. Four independent upstream-Python-port known answers and C-authenticated registry/floor composition replace serialization-only evidence for this test boundary. Cover field/role/ID/salt/key/header/nonce/tag/ciphertext substitutions, bounds, unavailable providers and source preservation; feed a real valid V2 vector into contextless-production rejection tests. Keep the harness out of installed binaries and use maintenance metadata 2.27.1. #147 stays open for reviewed context-aware runtime APIs, real ColumnFile cell/integrity/registration transformation, guarded V2 staging/publication and mixed-format/provider/floor/migration acceptance.

  - Phase 26 validation: full DEBUG `make -j2 check` passes all 9 suites, including the existing 476-case regression matrix and the new 9 portable codec cases (two optional provider-dependent classes skipped). The configured true RELEASE/current-provider frame suite, standalone pinned historical-header suite and strict Clang ASAN/UBSAN current-provider suite each pass all 20 cases; sanitizer checks retain leak detection, abort/string/stack-use-after-return checks and distinct LSAN/UBSAN failure codes. Both CI header SHA-256 pins match. Independently generated Python vectors regenerate byte-for-byte, and the generator rejects another source hash before import. RELEASE ownership checks exercise the full valid V2 frame with required fixture key-file setup; all six DEBUG/RELEASE production binaries exclude the test codec. Both reference contracts pass 23 cases; Clang fixture analysis reports zero diagnostics. Distribution matches 13 changed/new shipped members without generated objects/caches; source copies match both configured builds. Exact 2.27.0 -> 2.27.1 patch increment, OpenAPI (120 operations / 9 routes), 12 immutable workflow references and validator fixtures, 152 ordered unique TODO IDs, syntax and diff checks pass. No live HTTP(S), full optional-provider storage/migration matrix or non-web component flow was rerun for this test-only change. Installed V2 writing, real ColumnFile transformation and production context authentication remain disabled/pending.

  - Phase 27: add the explicitly opt-in runtime V2 memory codec with authenticated stored-map bindings. Resolve immutable context and floor solely from bindings; reject raw descriptors, check registry/catalog anchors before crypto and again before releasing outputs, and clear/wipe tentative results on failure. Generate salt/nonces with checked OpenSSL RNG calls, preserve the frozen draft wire/KDF, bound allocations at 16 MiB and expose counted binary buffers with cleansing cleanup. Keep contextless readers, owner commands, live routes, SQL/integrity transforms and physical publication unchanged. Test independent vectors, all roles, cross-context substitutions, binary passwords/plaintext, RNG/output contracts and real concurrent authority-change boundaries. Advance additive metadata to 2.28.0. #147 remains open for a reviewed intent-bound target-staging binding, V2 ColumnFile transformation/integrity/registration readback, guarded staging/publication, mixed-format/floor/provider/migration closeout and production custody.

  - Phase 27 validation: full default DEBUG and strict Clang ASAN/UBSAN/current-provider `make -j2 check` each pass all 10 suites. Default executes 490 method cases (487 pass, 3 optional method skips, plus 3 skipped provider-dependent classes); sanitizer executes 515 cases (514 pass, one optional retained-v3-reader skip), including all 19 runtime-codec and 20 draft-frame cases. The historical-provider true RELEASE focused suites pass 39/39 cases; current-provider DEBUG focused runtime checks pass 19/19. Sanitizer suites retain leak detection, abort/string/stack-use-after-return checks and distinct LSAN/UBSAN failure codes. Real process handshakes verify both precheck order and post-crypto withholding under revocation/catalog changes; RNG failures clear all results, raw bindings refuse, and physical row moves retain crypto identity. The pinned independent Python port decrypts two fresh runtime seals, including binary credentials/plaintext. Current-provider installed DEBUG and sanitizer non-web verifiers each pass 42 checks / 0 failures / 11 expected skips, with only the existing embedded-Perl component leak-check exception; fresh installed DBs pass 6/6 integrity checks. Production objects in all four builds contain no test hooks, all three installed DEBUG programs link the new APIs, and tested C/header/test copies match. Both reference contracts pass 23 cases; codec Clang analysis reports zero diagnostics. Distribution matches 14 changed/new shipped members without generated objects/caches. Exact 2.27.1 -> 2.28.0 minor increment, OpenAPI (120 operations / 9 routes), 12 immutable workflow references and validator fixtures, 152 sorted unique TODO identities, syntax and diff checks pass. Live HTTP(S), full historical-provider storage/migration acceptance and V2 file publication were not rerun/enabled; #147 stays open.

  - Phase 28: add authenticated unpublished copy-target capabilities derived from independently retained committed allocation plans, exact source/lookup approval and an explicitly advanced current witness. Separate binding kinds prevent raw/core target descriptors from bypassing stored-map crypto. Target-specific V2 memory APIs recheck registry/catalog and exact witness currency before/after crypto, with owned context data and borrowed witness lifetime; no map, file, job or witness publication occurs. Preserve floor-1-only version-1 allocation plans and ordinary stored-map API behavior; reject floor changes, nonpositive slots, stale/forked evidence and unacknowledged witness tokens. Advance additive metadata to 2.29.0. #147 remains open for full V2 ColumnFile staging/integrity/registration verification, reviewed transformation/acceptance/publication contracts, floor/migration/provider closeout and production custody.

  - Phase 28 validation: full default DEBUG and strict Clang ASAN/UBSAN/current-provider `make -j2 check` each pass all 11 suites. Default executes 502 method cases with 3 optional method skips plus 4 provider-dependent class skips; sanitizer executes 535 cases with one optional retained-v3-reader skip, including all 20 new target cases. Sanitizer suites retain leak detection, abort/string/stack-use-after-return checks and distinct LSAN/UBSAN failure codes. Current-provider DEBUG and historical-provider true RELEASE focused target/runtime/frame suites each pass 59/59 cases. Installed current-provider DEBUG and sanitizer non-web verifiers each pass 42 checks / 0 failures / 11 expected skips, with only the established embedded-Perl component leak-check exception; installed DB integrity passes 6/6. Target tests cover read-only construction, exact retained plan/request/witness approval, floor-1 allocation gates, source preservation, cross-context refusal, independent frame readback, output/RNG contracts and real process pauses around crypto under registry/catalog/witness changes. Manager/witness/codec Clang analysis reports zero diagnostics. All three installed DEBUG programs link the target APIs; four production codec objects exclude test hooks and tested C/header/test copies match. Distribution matches all 16 changed/new shipped members without generated objects/caches. Exact 2.28.0 -> 2.29.0 minor increment, OpenAPI (120 operations / 9 routes), 12 immutable workflow references and validator fixtures, 23 reference-contract cases, 152 sorted unique TODO IDs, shell syntax and diff checks pass. Live HTTP(S), full historical-provider migration acceptance and V2 file publication were not rerun/enabled; #147 stays open.

  - Phase 29: add bounded complete-source legacy ColumnFile preflight and private V2 cell staging. Derive the source map/binding exclusively from the retained target capability, hash/copy the independently approved SQLite snapshot, require exact four-field coverage of every data/meta row, strict schema/type/encoding/salt/metadata/order checks and all declared legacy HMAC integrity before target entropy. Stage every cell with fresh V2 entropy, rewrite protect/shuffle declarations, verify target-context plaintext readback and withhold the entire candidate on detected authority changes. Preserve source/authority bytes and global profiles. Support homogeneous AES-GCM/CBC sources at allocation floor 1; no serialized V2 SQL artifact, regenerated file/registration integrity or publication approval is implied. Advance additive metadata to 2.30.0; #147 remains open for these destination-format/acceptance/publication contracts and prior migration/provider/custody gates.

  - Phase 29 validation: full default DEBUG `make -j2 check` passes all 12 suites / 516 method cases (3 optional method skips plus 5 provider-dependent class skips). Strict Clang ASAN/UBSAN/current-provider affected regressions pass 9/9 suites / 354 cases (353 pass, one provider-absence-method skip): column, target, runtime codec, frame, manager, witness, registered-copy, legacy command/ownership and storage migration. All 25 new staging cases run in sanitizer, current-provider DEBUG and historical-provider true RELEASE profiles (24 pass / one provider-absence skip each); both provider focused column/target/runtime/frame profiles pass 4/4 suites / 84 cases. Separate final current/historical staging reruns pass after strengthening malformed-source checks. Tests verify all declared legacy tags, missing/extra rows and slots, schema/type/Base64/salt/metadata/order/OTP refusals, independently decoded target frames, empty/shuffled/CBC sources, entropy failures and real-process authority changes, including destruction after the first staged cell; complete preflight precedes any crypto checkpoint. Sanitizer regression suites retain leak detection, strict string/stack checks and distinct LSAN/UBSAN failure codes. Installed current-provider DEBUG and sanitizer non-web verifiers each pass 42 checks / 0 failures / 11 expected skips, retaining only the established embedded-Perl component leak-check exception; installed DB integrity passes 6/6. Column/witness Clang analysis reports zero diagnostics, all three installed DEBUG programs link the new APIs, four production codec objects exclude test hooks and tested C/header/test copies match. Distribution matches all 15 changed/new shipped members without object/cache artifacts. Exact 2.29.0 -> 2.30.0 minor increment, OpenAPI (120 operations / 9 routes), 12 immutable workflow references and validator fixtures, 23 reference-contract cases, 152 sorted unique TODO identities, shell syntax and diff checks pass. Sanitizer owner/sample/registry suites, live HTTP(S), full historical-provider migration acceptance and physical V2 publication were not rerun/enabled in this phase; #147 remains open.

  - Phase 30: define separate offline SQLite container schema v1 for staged V2 cells and add owned serialization/authenticated readback APIs. Fixed application/profile/integrity declarations and exact schema resolve consecutive ordinals exclusively through the capability's complete canonical map, never artifact identity labels. Require BLOB salts/frames, cell AEAD, full inventory, independently retained whole-image SHA-256 pin, strict metadata/order semantics and final authority checks. Serializer always authenticates its private image before release; no plaintext, legacy helper tags, map/registration/file publication or live dispatch is introduced. Advance additive metadata to 2.31.0. #147 remains open for retained transformation/acceptance and complete destination registration integrity, physical publication, published-map reads and prior migration/provider/custody gates.

  - Phase 30 validation: final default DEBUG results pass all 13 suites / 527 method cases (3 optional method skips plus 6 provider-dependent class skips). Strict Clang ASAN/UBSAN/current-provider affected regressions pass 10/10 suites / 377 cases (375 pass, two provider-absence-method skips): image, staging, target, runtime codec, frame, manager, witness, registered-copy, command/ownership and storage migration. Current-provider DEBUG and historical-provider true RELEASE focused image/staging/target/runtime/frame profiles each pass 5/5 suites / 107 cases (105 pass, two provider-absence skips). Final image-suite reruns pass in all four profiles after independent-fixture corrections; provider profiles each run all 23 cases (22 pass, one provider-absence skip), default runs 11 portable cases plus one skipped provider class. Aggregate summaries use `make check RECHECK_LOGS=` to retain completed results without broad reruns. Coverage includes independent SQLite construction/parsing, exact 80-byte empty-frame layout, schema/header/cardinality/type/bound checks before crypto, invalid header row IDs preserved without VACUUM normalization, external hash pins, per-cell salt/frame/context substitution, authenticated invalid metadata/order/NUL plaintext, binary passwords, empty/shuffled/CBC sources, entropy-free serialization/readback and real-process authority changes after partial reader/serializer progress. Sanitizer regression suites retain leak detection, strict string/stack checks and distinct LSAN/UBSAN failure codes. Installed current-provider DEBUG and sanitizer non-web verifiers each pass 42 checks / 0 failures / 11 expected skips with the established embedded-Perl component leak-check exception; installed DB integrity passes 6/6. Image/staging Clang analysis reports zero diagnostics; all three installed DEBUG programs link both APIs, four production codec objects exclude test hooks and tested source/header/test copies match. Distribution matches all 14 changed/new shipped members without object/cache artifacts. Exact 2.30.0 -> 2.31.0 minor increment, OpenAPI (120 operations / 9 routes), 12 immutable workflow references and validator fixtures, 23 reference-contract cases, 152 sorted unique TODO identities, syntax and diff checks pass. Sanitizer owner/sample/registry suites, live HTTP(S), full historical-provider migration acceptance and V2 registration/physical publication were not rerun/enabled; #147 remains open.

  - Phase 31: add independently retained, manager-authenticated transformation receipts binding the allocation digest, current registry/catalog/exact witness pins, source/candidate image hashes, homogeneous source profile, absent destination map and external registration-evidence approval hash. Both Prepare and Verify revalidate complete source/candidate integrity and exact plaintext equality with only the defined V2 metadata rewrites; a valid AEAD image or manager signature alone cannot approve changed content. Canonical bounded receipts, separate HMAC domain, hash pins, output cleansing and late authority checks are read-only and entropy-free. The registration hash remains opaque external approval, not ResourcesDB/partMAC/provenance verification or publication permission. Advance additive metadata to 2.32.0. #147 remains open for actual registration-integrity verification, complete retained acceptance and guarded publication/published-map integration plus prior migration/provider/lifecycle/custody gates.

  - Phase 31 validation: full default DEBUG `make -j2 check` passes all 14 suites / 534 method cases (3 optional method skips plus 7 provider-dependent class skips). Strict Clang ASAN/UBSAN/current-provider affected regressions pass 11/11 suites / 397 cases (394 pass, three provider-absence-method skips): transform, image, staging, target, runtime codec, frame, manager, witness, registered-copy, command/ownership and storage migration. Current-provider DEBUG and historical-provider true RELEASE focused transform/image/staging/target/runtime/frame profiles each pass 6/6 suites / 127 cases (124 pass, three provider-absence skips). Each provider profile runs all 20 new receipt cases (19 pass, one provider-absence skip); default runs 7 portable cases plus one skipped provider class. Independent Python body/HMAC encoding matches issued receipts; signed-but-altered valid AEAD candidates and changed valid sources refuse unless every plaintext matches. Tests cover hash/signature/framing/approval substitution, existing destinations, null/bounds/output/evidence contracts, binary credentials, CBC/shuffled/empty sources, no-entropy/read-only behavior and real-process changes after comparison/signing. Sanitizer suites retain leak detection, strict string/stack checks and distinct LSAN/UBSAN failure codes. Installed current-provider DEBUG and sanitizer non-web verifiers each pass 42 checks / 0 failures / 11 expected skips with the established embedded-Perl component leak-check exception; installed DB integrity passes 6/6. Transform/source-comparison/witness/manager Clang analysis reports zero diagnostics. All three installed DEBUG programs link all new APIs; four production profiles exclude codec/receipt test hooks and tested source/header/test copies match. Distribution matches all 18 changed/new shipped members without object/cache artifacts. Exact 2.31.0 -> 2.32.0 minor increment, OpenAPI (120 operations / 9 routes), 12 immutable workflow references and validator fixtures, 23 reference-contract cases, 152 sorted unique TODO identities, shell syntax and diff checks pass. Sanitizer owner/sample/registry suites, live HTTP(S), full historical-provider migration acceptance and actual registration-integrity/publication were not rerun/enabled; #147 remains open.

  - Phase 32: add read-only verified V2 copy-registration APIs over independently pinned ResourcesDB snapshots and typed approvals. Require complete logical/schema clone preservation plus exactly one approved new destination documents row, authenticated selected protected fields and deterministic lookups, unique source/destination/local-storage associations, exact accessPath and source/candidate whole-payload partMACs. Define the offline file.csv.cdse-v2 destination type without changing schema or live dispatch. Bind a canonical structured registration hash into the existing receipt and always invoke full transformation comparison/authority checks; generic TransformVerify remains insufficient for registration. Support same-key/profile AES metadata, single-part local copy only. Advance additive metadata to 2.33.0. #147 remains open for complete export/acceptance and physical custody, guarded publication/published-map/live integration and prior migration/provider/lifecycle/custody closeout.
  - Phase 32 validation: default DEBUG make check passes all 15 suites (543 method cases; 3 method/8 provider-class skips); current-provider DEBUG and historical-provider RELEASE focused matrices each pass 7 suites (146 cases, 4 expected skips); current-provider Clang ASAN/UBSAN affected matrix passes 12 suites (416 cases, 4 skips) with leak detection enabled. Installed current and sanitizer non-web component runs each pass 42 checks with 11 skips; embedded-Perl components retain the existing detect_leaks=0 exception. All 6 installed database integrity checks pass. Static analysis reports no diagnostics in registration/shared-decoder modules; 23 independent reference cases, version/OpenAPI/workflow validators and fixtures, shell syntax, TODO numbering and diff checks pass. Distribution contains all 15 changed shipped files without objects/bytecode; reviewed runtime/test sources match all four profiles. HTTP/HTTPS and broader sanitizer owner/sample/registry suites were not rerun for this offline phase.

  - Phase 33: add distinct retained complete supplied-export acceptance APIs consuming the phase-32 receipt and independently approved companion inventory. Require every source single-part local CSV payload plus RolesDB/LogsDB, unchanged source/candidate companion pins, authenticated sibling registrations/lookups/whole-payload MACs, complete unique associations and local storage coverage. Validate pinned current internal DB snapshots, bind canonical inventory approval and nested receipt with a separate manager HMAC domain, and repeat full artifact/authority checks in Prepare and Verify. Bound companion count/aggregate bytes; no physical enumeration/publication or one-time acceptance claim. Advance additive metadata to 2.34.0. #147 remains open for physical custody, guarded publication/recovery, published-map/live reads and wider migration/provider/lifecycle closeout.
  - Phase 33 validation: default DEBUG make check passes 16 suites (552 method cases; 3 method/9 provider-class skips); current-provider DEBUG and historical-provider RELEASE each pass 8 focused suites (165 cases, 5 expected skips). Current-provider Clang ASAN/UBSAN passes 13 affected suites (435 cases, 5 skips) with leak detection enabled. Current and sanitizer installed non-web component runs each pass 42 checks with 11 skips; embedded-Perl components retain the established detect_leaks=0 exception. All 6 installed DB integrity checks pass. Static analysis reports no diagnostics in acceptance/registration/manager modules; 23 independent references, version/OpenAPI/workflow validators and fixtures, shell syntax, TODO ordering and diff checks pass. Final distribution matches all 17 changed shipped files with no objects/bytecode; reviewed runtime/test sources match all four profiles. HTTP/HTTPS and broader sanitizer owner/sample/registry suites were not rerun for this offline phase.

  - Phase 34: add descriptor-anchored physical export custody over actual source/candidate files and retained phase-33 acceptance. Independently approve private parent directory objects/child names, reject aliased/nested roots, enumerate exact inventories, read only private single-link regular closed SQLite files, and bind pins to inode/device/owner/group/mode/link/size/mtime/ctime. Verify actual bytes through the complete acceptance pipeline, then rehash/recheck roots, files and authority. Return an opaque four-descriptor handle with repeat checks and permanent observed-failure poisoning; retain no credentials/payloads. No absolute ancestry claim, exclusive lease, writes, publication or recovery. Advance additive metadata to 2.35.0. #147 remains open for guarded publication/recovery, published-map/live V2 and wider migration/provider/floor-2/lifecycle/production-custody closeout.
  - Phase 34 validation: default DEBUG make check passes 17 suites (560 method cases; 3 method/10 provider-class skips); current-provider DEBUG and historical-provider RELEASE each pass 9 focused suites (186 cases, 6 expected skips). Current-provider Clang ASAN/UBSAN passes 14 affected suites (456 cases, 6 skips) with leak detection enabled. All 21 custody regressions include actual-byte verification, private-file/root policy, low descriptor limits, file/root replacement and post-hash mutation, authority changes and permanent observed-failure poisoning. Current and sanitizer installed non-web components each pass 42 checks with 11 skips; embedded-Perl components retain the established detect_leaks=0 exception. All 6 installed DB integrity checks pass. Custody static analysis has no diagnostics; 23 independent references, version/OpenAPI/workflow validators and fixtures, shell syntax, TODO ordering and diff checks pass. Distribution matches all 12 changed shipped files without objects/bytecode; reviewed runtime/test sources match all four profiles. HTTP/HTTPS and broader sanitizer owner/sample/registry suites were not rerun for this offline phase.

  - Phase 35: add guarded whole-export directory promotion and roll-forward recovery over fresh custody. Bind acceptance/authority, source/staging file identities/stat/hash inventories, approved control object/job name and absent sibling destination into a separate manager-signed durable intent. Fsync candidate files/root/parent, atomically persist intent before Linux no-replace directory rename, then sync/reverify and atomically persist completion. Serialize cooperating calls with a directory flock; consume custody on rename and fully reopen/reverify surviving artifacts on recovery with independent intent/acceptance pins. Retry only canonical owned temporary prefixes; refuse overwritten/unknown objects, stale authority and forged journals. Preserve source and existing destinations; no active-DB replacement, map/witness publication or live V2 activation. Advance additive metadata to 2.36.0. #147 remains open for published-map/coordinated authority recovery, live readers and wider migration/provider/floor-2/lifecycle/production-custody closeout.
  - Phase 35 validation: default DEBUG make check passes 18 suites (561 method cases; 3 method/11 provider-class skips). Current-provider DEBUG passes 10 focused suites (209 cases, 7 expected skips); historical-provider RELEASE passes 10 suites (208 cases, 7 skips) plus the added contention case separately. Current-provider Clang ASAN/UBSAN passes 15 affected suites (479 cases, 7 skips) with leak detection enabled; the dedicated contention rerun also passes under strict sanitizers. Independent canonical intent/HMAC encoding, no-overwrite promotion, process-crash recovery at intent/rename/sync/marker boundaries, namespace and metadata substitution, forged journals, late mutations/authority changes and idempotent completed recovery pass. Current and sanitizer installed non-web components each pass 42 checks with 11 skips; embedded-Perl components retain the established detect_leaks=0 exception. All 6 installed DB integrity checks pass. Publication/custody static analysis has no diagnostics; 23 independent references, version/OpenAPI/workflow validators and fixtures, shell syntax, TODO ordering and diff checks pass. Distribution matches all 16 changed shipped files without objects/bytecode; runtime/test sources match all four profiles. HTTP/HTTPS and broader sanitizer owner/sample/registry suites were not rerun locally for this offline phase.

  - Phase 36: add the trusted offline blocked-map admission foundation. Derive the exact descriptor from a committed signed allocation, preview the ticket/hash and next catalog in a rolled-back transaction, then atomically insert the destination map and domain-distinct prepared catalog-v4 job. Exact retained-ticket retries authenticate original/next pins and preserve the global mapped-read/writer block. Add a witness guard requiring the exact original pair or acknowledged successor; witness advancement remains explicit and separately retained. Require explicit v4 initialization before allocation; legacy copy recovery cannot release admission. Advance additive metadata to 2.37.0. #147 remains open: this core treats evidence as opaque and does not verify published physical files. Next add the durable physical-proof/custody adapter and coordinated recovery, followed by explicit guarded release/live V2 dispatch and wider migration/provider/floor-2/lifecycle/production-custody closeout.
  - Phase 36 validation: default DEBUG `make -j2 check` passes all 19 suites / 583 method cases (3 method skips and 11 optional-provider class skips). Pinned current-provider DEBUG, historical-provider RELEASE and current-provider strict Clang ASAN/UBSAN each pass 8 selected suites / 354 cases with 2 expected skips; sanitizer checks retain leak detection, abort/string/stack-use-after-return checks and distinct LSAN/UBSAN exit codes. All 22 admission regressions pass in every profile, covering independent ticket/catalog encoding, rollback-only preview, exact allocation and retained pins, competing commits, manager/witness process-crash boundaries, witness rollback/lost acknowledgements, authenticated global blocking and legacy-recovery refusal. Manager/witness Clang analysis has zero diagnostics; 23 independent references, exact version increment, OpenAPI (120 operations / 9 routes), workflow pins/validator fixtures, syntax, TODO ordering and diff checks pass. Distribution matches all 14 changed shipped files without objects/bytecode/Git/autotools caches; reviewed runtime/test/documentation sources match all four profiles and production authority objects contain no test hooks. HTTP/HTTPS flows and installed embedded-Perl components were not rerun for these internal offline APIs. No physical-proof adapter, release, live V2 activation or physical power-loss certification is added.

  - Phase 37: connect completed physical publication/fresh custody to blocked map admission and coordinated witness recovery. Return an owned canonical journal whose independently retained hash pins original authority, exact next catalog, manager-signed allocation ticket and physical source/published file identities/stat/inventories/hashes plus acceptance/publication/allocation pins. Require private durable owner retention before Run. Recover without the expired target or credentials, recheck actual files and exact authority around catalog commit and witness advance, and support interrupted/lost-ack retries without refreshing approvals. Preserve the global block after acknowledgement; no release, installed command or live V2 dispatch. Advance additive metadata to 2.38.0. #147 remains open for explicit witness-guarded admission release, installed handoff/orchestration, live V2 readers and wider migration/provider/floor-2/lifecycle/production-custody closeout.
  - Phase 37 validation: default DEBUG `PYTHONWARNINGS=error::ResourceWarning make -j2 check` passes all 20 suites / 584 method cases (3 method skips and 12 optional-provider class skips). Pinned current-provider DEBUG, historical-provider RELEASE and strict current-provider Clang ASAN/UBSAN each pass 9 selected suites / 371 cases with 3 expected skips; sanitizer checks retain leak detection, abort/string/stack-use-after-return checks and distinct LSAN/UBSAN exit codes. All 16 physical-proof integration cases pass in every provider profile; the provider-disabled preparation refusal passes in default DEBUG. Coverage includes independent journal/proof/ticket encoding, no-authority-write preparation, CBC metadata, expired-capability and credential/receipt/control-independent recovery, catalog/witness crash boundaries and lost acknowledgements, stale authority, altered proofs/files/roots/inventories, late changes, preserved global blocking and completed retries. Admission/custody/publication Clang analysis has zero diagnostics; 23 independent references, exact version increment, OpenAPI (120 operations / 9 routes), 12 workflow pins and validator fixtures, syntax, TODO ordering and diff checks pass. Distribution matches all 16 changed shipped files without objects/bytecode/Git/autotools caches; reviewed sources match all four profiles and production objects contain no test hooks. HTTP/HTTPS live verifiers and installed embedded-Perl components were not rerun for these offline C APIs. No release, live activation or physical power-loss certification is added.

  - Phase 38: add a scoped witness-aware read-only release for the admitted published V2 export. Require the original independently pinned journal and separately retained acknowledged witness token, own the journal/namespace approvals in an opaque capability, authenticate the committed map with a distinct read-only binding, load only the exact proof-pinned published image and reuse strict full-container/AEAD validation before selecting plaintext. Recheck physical/witness/manager state after decryption and permanently poison capabilities on observed proof/authority failure. Preserve generic codec gates, all counters, files and the global prepared-job block; no admission seal, global activation or live dispatch is enabled. Advance additive metadata to 2.39.0. #147 stays open for an opt-in catalog/reader transition that older readers reject, guarded global-release recovery, installed/live adapters and wider migration/provider/floor-2/lifecycle/production-custody closeout.
  - Phase 38 validation: default DEBUG `PYTHONWARNINGS=error::ResourceWarning make -j2 check` passes 21 suites / 585 method cases (3 method skips and 13 optional-provider class skips). Pinned current-provider DEBUG, historical-provider RELEASE and strict current-provider Clang ASAN/UBSAN each pass 11 selected suites / 409 cases with 4 expected skips. All 15 new core/read cases pass in every provider profile; the core binding case also passes without the optional provider. Sanitizer checks retain leak detection, abort/string/stack-use-after-return checks and distinct LSAN/UBSAN exit codes. Tests cover distinct binding gates, exact actual published cells, unchanged counters/global block, CBC metadata, independent acknowledgement and no implicit advancement, failed credentials/slots/proofs, replaced files/namespaces, interrupted release, withholding plaintext on post-decryption witness/file changes, permanent poisoning after witness restoration and independence from old receipts/keys. Admission/image/custody/manager and default crypto Clang analyses have zero diagnostics. Both independent references pass 23 cases; exact version increment, OpenAPI (120 operations / 9 routes), 12 workflow pins and validator fixtures, syntax, TODO ordering and diff checks pass. Distribution matches all 19 changed shipped files without objects/bytecode/Git/autotools caches; reviewed sources match all four profiles and production objects contain no test hooks. HTTP/HTTPS live verifiers and installed embedded-Perl components were not rerun for these offline APIs. No global release, live activation or physical power-loss certification is added.

  - Phase 39: add explicit global catalog release with privately retained release-envelope/hash approval and original physical-proof admission. Preview C2 without writes, atomically opt into authenticated catalog v5 and complete the prepared job, then separately recheck/advance W1 to W2 with exact interrupted/lost-ack recovery. Older readers reject v5; ordinary bindings refuse it, and distinct witnessed bindings check separately acknowledged authority around public V2 memory crypto. Preserve registry generation, physical files, original journals and legacy catalog behavior. Advance additive metadata to 2.40.0. #147 remains open for installed/live witnessed file adapters and active handoff, wider mixed-profile/floor-2/provider acceptance, lifecycle and production custody/monotonic closeout.
  - Phase 39 validation: default DEBUG `PYTHONWARNINGS=error::ResourceWarning make -j2 check` passes 22 suites / 590 method cases (3 method skips and 14 optional-provider class skips). Pinned current-provider DEBUG, historical-provider true RELEASE and strict current-provider Clang ASAN/UBSAN each pass 12 selected suites / 424 cases with 4 expected skips. All 15 new global-release cases pass in each provider profile; all 5 core cases also pass without the provider. Sanitizers retain leak detection, abort/string/stack-use-after-return checks and distinct LSAN/UBSAN exit codes. Coverage includes independent v5 policy/catalog HMAC encoding, an actual preceding reader refusing v5, rollback-only preview, atomic catalog crash points, exact interrupted/lost-ack recovery, stale witness rejection across the commit interval, physical-file substitution and post-crypto witness rollback withholding plaintext. Manager/witness/admission Clang analyses have zero diagnostics. Both independent references pass 23 cases; exact version increment, OpenAPI (120 operations / 9 routes), 12 workflow pins and validator fixtures, shell/Python syntax, README anchors, TODO ordering and diff checks pass. Distribution matches all 16 changed shipped files without objects/bytecode/Git/autotools caches; reviewed sources match all four profiles and production objects contain no fault hooks. HTTP/HTTPS live verifiers and installed embedded-Perl components were not rerun for these offline APIs. Installed/live witnessed file adapters, active handoff and physical power-loss certification remain outside this phase.

  - Phase 40: add the read-only post-global-release V2 physical-file adapter. Own the original retained release-envelope/hash and directory approvals, require the separately acknowledged W2 and exact authenticated completed v5 job/policy, load only the original proof-selected published image, validate every container cell/integrity/plaintext-metadata field and select plaintext through a witnessed binding. Recheck complete physical/authority proof after decryption, wipe withheld output and permanently poison observed proof/authority failures; bad credentials or absent cells alone do not poison. Preserve existing scoped reads, private admission gates, files/counters/envelopes and v1-v4 behavior. Advance additive metadata to 2.41.0. #147 stays open for installed/live witnessed adapters and active handoff, wider migration/provider/floor-2 acceptance, lifecycle and production custody/monotonic closeout.
  - Phase 40 validation: default DEBUG `PYTHONWARNINGS=error::ResourceWarning make -j2 check` passes 23 suites / 590 method cases (3 method skips and 15 optional-provider class skips). Pinned current-provider DEBUG, historical-provider true RELEASE and strict current-provider Clang ASAN/UBSAN each pass 13 selected suites / 441 cases with 4 expected skips; current DEBUG runs the 17 new cases first and the remaining 12 suites separately. All 17 released-file cases pass in each provider profile. Sanitizers retain leak detection, abort/string/stack-use-after-return checks and distinct LSAN/UBSAN exit codes. Coverage includes actual data/metadata/CBC readback, owned input/descriptor lifetime, unchanged files/counters, no implicit release/witness advancement, retained evidence and acknowledgement checks, replaced images/extra files/swapped roots, expired registry/catalog pins, interrupted open, late companion/witness changes withholding plaintext, permanent witness-failure poisoning after restoration, external-receipt independence and valid same-capability retry after bad credentials or absent cells. Final admission/image Clang analysis reports zero diagnostics. Both independent references pass 23 cases; exact version increment, OpenAPI (120 operations / 9 routes), 12 workflow pins and validator fixtures, syntax, README anchors, TODO ordering and diff checks pass. Distribution matches all 14 changed shipped files without objects/bytecode/Git/autotools caches; reviewed sources match all four profiles and production image/admission objects contain no test hooks. HTTP/HTTPS live verifiers and installed embedded-Perl components were not rerun for these offline APIs. No installed/live dispatch, active-file replacement or physical power-loss certification is added.

  - Phase 41: expose verified reads from completed v5 releases through the installed `caumedse-admin context-column-read` command. Require explicit custody paths, original retained envelope/digest and independently acknowledged W2. Load distinct authority keys and a counted password from private files. Return raw cell bytes after the phase-40 file, full-container and witness checks pass. Advance the minor version to 2.42.0. #147 remains open for installed release orchestration, live witnessed integration and active handoff, broader migration acceptance, lifecycle and production custody.
  - Phase 41 validation: installed current-provider DEBUG, historical-provider RELEASE and Clang ASAN/UBSAN each pass all 10 CLI cases. Default DEBUG passes both provider-independent CLI cases and five selected owner regressions. The provider-disabled installed binary returns status 3 for a valid release without emitting cell bytes. The current-provider file-read and global-release suites pass all 32 cases. The CLI tests cover verified cell output, retained approvals, pending releases, counted passwords, private inputs, replaced images and stdout errors. The binary password case uses a NUL followed by a nonzero byte to detect truncation. Static analysis, version and OpenAPI checks, workflow pins, independent contract tests and the source archive check pass.

  - Phase 42: add `caumedse-admin context-column-release prepare|complete` for a completed physical admission. Prepare checks the retained admission journal, digest and W1, then exclusively saves and syncs the envelope before printing its digest. Complete requires that independently retained release digest, supports exact recovery after either authority commit and returns the catalog and W2 tokens. The installed reader requires the operator to supply W2 explicitly. Advance the minor version to 2.43.0. #147 remains open for installed admission and publication orchestration, live witnessed integration and active handoff, broader migration acceptance, lifecycle and production custody.
  - Phase 42 validation: current-provider DEBUG and strict Clang ASAN/UBSAN each pass 19 installed release/read cases. Historical-provider RELEASE passes all nine release cases. Default DEBUG passes four provider-independent CLI cases and two installed copy recovery regressions. The tests check durable prepare without authority advancement, the original retained approvals, exact catalog and witness recovery after interruption or lost output, and verified read with the independently retained W2 token. Protocol references, exact version increment, OpenAPI and workflow pin validators, static analysis and source archive checks pass.

  - Phase 43: add installed `context-column-admission prepare|complete`. Prepare checks a separately pinned schema-1 approval, the committed allocation and witness, complete physical custody and publication evidence. It saves an exclusive private journal and prints the digest only after syncing. Complete uses the retained journal and digest to recover an interrupted catalog or witness commit without preparation credentials. It returns the blocked catalog and W1 for the separate release command. Advance to 2.44.0. #147 remains open for installed publication orchestration, live witnessed integration, broader migration acceptance, lifecycle and production custody.
  - Phase 43 validation: current-provider DEBUG and strict ASAN/UBSAN each pass 27 installed admission, release and read cases. Historical-provider RELEASE passes eight admission cases. Default DEBUG passes five provider-independent CLI cases. The tests cover private journal creation and retained hashes, approval schema and evidence errors, recovery after catalog commit without preparation inputs, lost output, preserved blocking, and an installed admission-to-release-to-read run. Protocol references, version, OpenAPI and workflow validators, static analysis and the source archive check pass.

  - Phase 44: add installed `context-column-publication prepare|publish|recover`. Recheck the pinned approval, retained witness and registered V2 export before preparing a signed intent or promoting the stage to the approved absent sibling. Recover only from the original intent and separately retained digest. Admission can reuse the approval unchanged with that digest on the command line. Advance to 2.45.0. #147 remains open for live witnessed readers, broader migration acceptance, lifecycle and production custody.
  - Phase 44 validation: current-provider DEBUG passes all eight publication cases and 27 admission, release and read cases. Historical-provider RELEASE passes eight publication cases. Strict ASAN/UBSAN passes 16 publication and admission cases with leak detection. Default DEBUG passes six provider-independent cases. The corrected handoff fixture initializes catalog v4 before allocation. Coverage includes exact signed intent and completion marker, no-replace promotion, retained approvals, recovery after rename or lost output, refusal of replaced artifacts, and admission with the original approval bytes. Protocol references, version, OpenAPI and workflow validators, static analysis and the source archive check pass.

  - Phase 45: add the opt-in HTTPS V2 content-row reader for one configured organization, storage, and document. Require client certificates and normal role checks, then verify the original released export and the separately retained witness before returning a cell. Advance to 2.46.0. #147 remains open for active-catalog dispatch, broader migration acceptance, lifecycle and production custody.
  - Phase 45 validation: both current-provider live tests pass in the regular DEBUG and strict ASAN/UBSAN builds with leak detection. The role checks exercised two leaks that were fixed in protected row lookup and role-table update cleanup. The dual-protocol live verifier passes 202 checks with 14 skips. The HTTPS fixture checks normal role enforcement, exact route scope, disabled mode, stale or wrong approval pins, and replaced published files. It also checks HTTP and DEBUG authorization bypass refusals and confirms the release artifacts remain unchanged. The OpenAPI contract now covers 121 operations. The version and workflow validators pass.

  - Phase 46 adds opt-in active catalog dispatch for witnessed HTTPS V2 reads. Resolve the authorized document through the active `ResourcesDB` and compare its protected registration with the original proof-selected registration before and after decryption. Keep the phase-45 direct pin available and advance to 2.47.0. #147 remains open for registration installation, broader migration acceptance, lifecycle and production custody.
  - Phase 46 validation passed all three live cases in both current-provider DEBUG and strict ASAN/UBSAN builds with leak detection. The catalog case covers exact registration matching, removal, changed values, duplicate rows, missing client certificates and a stale witness. Two installed offline read cases, four default DEBUG suites and all three fuzz smoke harnesses pass. Version, OpenAPI and workflow validators pass.

  - Phase 47 adds `caumedse-admin context-column-register` to install one approved protected record into an existing engine catalog. Verify the original release and current witness, authenticate the active organization and local storage, refuse conflicting rows, and verify the inserted row inside one SQLite transaction. An exact retry leaves the row intact. Advance to 2.48.0. #147 remains open for wider migration acceptance, lifecycle and production custody.
  - Phase 47 validation passed five current-provider cases in DEBUG and strict ASAN/UBSAN builds, including the install-to-HTTPS round trip with WAL, AES-CBC metadata, stale witness and mismatched approval refusal, conflicting rows, busy-commit rollback and lost-output retry. Two installed reader regressions, three default DEBUG command cases and all three fuzz smoke harnesses pass. Version, OpenAPI and workflow validators pass.

  - Phase 48 adds schema-2 export approvals with an explicit AES-GCM or AES-CBC profile for each legacy document. Bind each profile in the export digest, verify each unchanged companion with the approved profile and source key, and check the preserved legacy readback and the installed V2 HTTPS read. Advance to 2.49.0. #147 remains open for broader provider and floor-2 migration, lifecycle and production custody.
  - Phase 48 validation passed 11 current-provider DEBUG cases and four strict ASAN/UBSAN cases with leak detection. Coverage includes wrong or missing profile refusal, schema-2 publication and admission, schema-1 compatibility, and the mixed-export release and registration through V2 HTTPS and legacy CBC readback. All three default-build fuzz smoke harnesses and the version, OpenAPI and workflow validators pass.

  - Phase 49 adds `caumedse-admin context-column-unregister` for offline retirement of one witnessed V2 catalog registration. Verify the original release, current witness, and exact protected row, then delete only that row in a SQLite transaction. Accept an already absent row after verification. Preserve the release artifacts and advance to 2.50.0. #147 remains open for broader provider and floor-2 migration, lifecycle and production custody.
  - Phase 49 validation passed six current-provider DEBUG cases and four strict ASAN/UBSAN cases with leak detection. They cover catalog-mode HTTPS refusal after retirement, preserved offline reads and unrelated rows, stale and conflicting registration refusal, cascade and busy-commit rollback, and idempotent retry after losing the result. Installed reader regressions, default DEBUG command tests, all three fuzz smoke harnesses and the version, OpenAPI and workflow validators pass.

  - Phase 50 adds `caumedse-admin context-column-revoke` to prepare and complete witnessed revocation of one released V2 map. Pin the original release, current witness, and exact catalog successor. Tombstone the selected map, verify the committed successor on retry, and advance the witness. The revoked release is refused by the offline reader and both HTTPS modes. Advance to 2.51.0. #147 remains open for broader provider and floor-2 migration, lifecycle and production custody.
  - Phase 50 validation passed seven current-provider DEBUG integration cases and three strict ASAN/UBSAN cases with leak detection. They cover stale and mismatched approvals, refusal before witness recovery, retry after interrupted advancement or lost output, scope preservation, and refusal by both HTTPS modes with the old and successor witness tokens. Installed reader and release CLI checks, four map regressions, four default DEBUG command checks, all three fuzz smoke harnesses, and the version, OpenAPI and workflow validators pass.

  - Phase 51 adds `caumedse-admin context-copy-plan --preview-v2` for offline copy planning at floor 2. Authenticate the exact source image and all cells under the current witnessed v5 map. Save a distinct signed preview that pins the source image, witness, and proposed allocation. Advance to 2.52.0. #147 remains open for executing floor-2 copies, broader provider and migration acceptance, lifecycle and production custody.
  - Phase 51 validation passed nine current-provider DEBUG CLI cases, two strict ASAN/UBSAN cases with leak detection, and 29 default-build command, legacy owner, and manager cases. The floor-2 case verifies the signed preview and unchanged authority and source, and rejects stale tokens, wrong images and credentials, corrupt cells, duplicate lookups, overwrite attempts, and legacy status or commit of the preview. Version, OpenAPI, and workflow validators pass.

  - Phase 52 adds `--status-v2`, `--commit-v2`, and `--advance-v2-witness` for the reviewed floor-2 allocation preview. Authenticate the original approvals and recheck the source before the first commit, publish the exact planned registry snapshot, and separately approve and advance the witness. Exact retries recover after an interrupted advancement or lost result. Advance to 2.53.0. #147 remains open for floor-2 target binding and copy execution, broader provider and migration acceptance, lifecycle and production custody.
  - Phase 52 validation passed ten current-provider DEBUG cases, two strict ASAN/UBSAN cases with leak detection, and 31 default DEBUG command, legacy owner, and manager cases. The floor-2 case checks preview and source substitution refusal, exact commit after lost output, blocked witness advancement and retry, and recovery without the source image at the exact committed pair. Version, OpenAPI and workflow validators pass.

  - Phase 53 adds `--bind-v2` and in-memory V2 cell codecs for the exact acknowledged floor-2 allocation. Require the current successor witness token and the original approved preview pins. Bind only the unpublished destination slots and recheck authority around each cell operation. Advance to 2.54.0. #147 remains open for whole-image floor-2 copy execution and publication, broader provider and migration acceptance, lifecycle and production custody.
  - Phase 53 validation passed 23 current-provider DEBUG cases, three strict ASAN/UBSAN cases with leak detection, and 37 default DEBUG cases. The floor-2 integration checks refusal before acknowledgement, exact witness pins, separate binding types, destination cell readback, cross-context refusal, and withheld plaintext when the witness changes after crypto. Version, OpenAPI and workflow validators pass.

  - Phase 54 adds `--stage-v2` for a whole floor-2 V2 image. Resolve the source map and digest from the acknowledged allocation, authenticate every source cell, seal each cell under its allocated destination context, and validate the serialized copy against every source plaintext. Save the verified image with an atomic no-replace rename. Advance to 2.55.0. #147 remains open for guarded publication and registration, broader provider and migration acceptance, lifecycle and production custody.
  - Phase 54 validation passed 25 current-provider DEBUG cases with one provider-disabled skip, three strict ASAN/UBSAN cases with leak detection, and 37 default DEBUG cases. Coverage includes destination data and metadata readback, fresh salts and frames, source and authority preservation, stale witness and credential refusal, output sidecar and overwrite refusal, and retention after lost stdout. Version, OpenAPI and workflow validators pass.

  - Phase 55 adds `--approve-staged-v2` and `--verify-staged-v2`. Reauthenticate the complete approved source and staged image and compare every cell. Retain a signed receipt for the exact preview, image digests, committed registry, catalog and witness. Verify it with an independently retained receipt digest and support an exact approval retry after lost stdout. Advance to 2.56.0. #147 remains open for guarded publication, registration, broader provider and migration acceptance, lifecycle and production custody.
  - Phase 55 validation passed 26 current-provider DEBUG cases with one provider-disabled skip, three strict ASAN/UBSAN cases with leak detection, and 37 default DEBUG cases. Coverage includes exact receipt encoding, lost-output retry without replacement, wrong or substituted image and receipt refusal, and rejection of a valid destination frame with different plaintext. Version, OpenAPI and workflow validators pass.

  - Phase 56 adds `--prepare-promotion-v2` and `--promote-v2` for private offline custody. Use the retained image receipt to sign an intent pinning both paths and parent identities and the staged inode and bytes. Require the independently retained intent digest, an atomic Linux no-replace move, and exact recovery after lost output. Advance to 2.57.0. #147 remains open for registration, broader provider and migration acceptance, lifecycle and production custody.
  - Phase 56 validation passed 25 current-provider DEBUG cases with one provider-disabled skip, three strict ASAN/UBSAN cases with leak detection, and 37 default DEBUG cases. Coverage includes independent intent encoding, stale witness and forged evidence refusal, occupied destination and sidecar refusal, directory and inode substitution, and exact recovery after lost stdout. Version, OpenAPI and workflow validators pass.

  - Phase 57 adds `--preview-v2-catalog` for one promoted floor-2 image. Recheck the signed receipt, promotion intent, current witnessed allocation and exact custody. Project an add-only map from the approved slots in a rolled-back transaction and save a signed preview pinning the exact successor catalog anchor. Advance to 2.58.0. #147 remains open for catalog commit and witness advancement, runtime registration, broader migration acceptance and production custody.
  - Phase 57 validation passed three current-provider DEBUG cases, three strict ASAN/UBSAN cases with leak detection, and 39 default DEBUG cases. The integration test compares the projected anchor with an insertion on a private catalog copy and checks the exact signed encoding, unchanged original authority, lost-output retry, and refusal of occupied names, stale authority and replaced images. Version, OpenAPI and workflow validators pass.

  - Phase 58 adds `--status-v2-catalog` and `--commit-v2-catalog`. Require the signed preview, independently approved successor, original witnessed allocation and exact promoted image custody. Publish one add-only map by atomic catalog compare-and-swap and recover the exact result after lost output. Advance to 2.59.0. #147 remains open for witness advancement, runtime registration, broader migration acceptance and production custody.
  - Phase 58 validation passed three current-provider DEBUG cases, three strict ASAN/UBSAN cases with leak detection, and 39 default DEBUG cases. The integration test exercises the exact publication and retry, forged evidence and image substitution refusal, a conflicting catalog at the same revision, preservation of registry and witness pins, and the witnessed reader gate. Version, OpenAPI and workflow validators pass.

  - Phase 59 adds `--advance-v2-catalog-witness` as a separate approval step for the exact committed floor-2 catalog. Recheck the retained proofs and promoted image custody, advance the witness once, and recover the same token after lost output. Status and commit retries recognize the exact witnessed successor. Advance to 2.60.0. #147 remains open for runtime registration, broader migration acceptance and production custody.
  - Phase 59 validation passed three current-provider DEBUG cases, three ASAN/UBSAN cases with leak detection, and 42 default DEBUG cases. The floor-2 test covers refusal before catalog commit, conflicting catalog and proof rejection, lost output, exact token recovery and opening the promoted cell with the new token. Version, OpenAPI and workflow validators pass.

  - Phase 60 adds `--read-v2-copy` to verify and read a selected cell from the exact promoted floor-2 image. Require the catalog acknowledgement, retained promotion proofs and destination password, authenticate the complete mapped image, and recheck custody and the witness before emitting raw cell bytes. Advance to 2.61.0. #147 remains open for runtime registration, broader migration acceptance and production custody.
  - Phase 60 validation passed 15 current-provider DEBUG cases, three ASAN/UBSAN cases with leak detection, and 42 default DEBUG cases. Coverage includes data and metadata reads, refusal before acknowledgement, stale or forged pins, wrong credentials, invalid selectors, and same-byte image replacement. Version, OpenAPI and workflow validators pass.

  - Phase 61 adds `--preview-v2-registration`. Bind a proposed protected document row to the exact witnessed copy, authenticate its lookup fields and payload MAC, and check the active organization, local storage and conflicting rows on private snapshots. Report the proposed insert or exact existing row and a digest for review. Advance to 2.62.0. #147 remains open for registration apply and live reads, broader migration acceptance and production custody.
  - Phase 61 validation passed 11 current-provider DEBUG cases, four ASAN/UBSAN cases with leak detection, and 34 default DEBUG cases. The integration test verifies the digest independently and checks exact retry, conflict refusal, payload MAC validation, active storage scope and preservation of both databases. Version, OpenAPI and workflow validators pass.

  - Phase 62 adds `--apply-v2-registration`. Require the reviewed preview digest, recheck the exact active catalog and expected effect under a write lock, and verify custody and the witness before committing the approved row. Recover an uncertain result with a fresh preview. Advance to 2.63.0. #147 remains open for guarded live reads, broader migration acceptance and production custody.
  - Phase 62 validation passed 13 current-provider DEBUG cases, four ASAN/UBSAN cases with leak detection, and 34 default DEBUG cases. The floor-2 test covers stale approval refusal, lock contention and rollback, exact insertion, lost output and confirmation of the existing row. Version, OpenAPI and workflow validators pass.

  - Phase 63 adds `--prepare-v2-live-read` and opt-in HTTPS content-row reads for one floor-2 registration. Retain the digest for the exact witnessed map, promoted image and registration. The engine checks the live catalog before and after authenticating the mapped image. Advance to 2.64.0. #147 remains open for broader migration acceptance and production custody.
  - Phase 63 validation passed eight current-provider DEBUG cases, 25 default DEBUG cases, and the floor-2 HTTP and HTTPS workflow under ASAN/UBSAN with leak detection. Coverage includes both legacy reader modes, WAL catalog updates, stale witness and wrong password refusal, and same-byte image replacement. Version, OpenAPI and workflow validators pass.

  - Phase 64 adds `--retire-v2-registration`. Require a reviewed `present` preview, remove the exact floor-2 registration under a write lock, and recheck the copy and witness before commit. The catalog-backed HTTPS reader returns 404 after retirement, and the witnessed offline reader remains available. Advance to 2.65.0. #147 remains open for floor-2 map revocation, broader migration acceptance and production custody.
  - Phase 64 validation passed seven current-provider DEBUG cases, 25 default DEBUG cases, and the floor-2 retirement workflow under ASAN/UBSAN with leak detection. Coverage includes stale and conflicting approvals, rollback under lock contention, unchanged unrelated rows, confirmation after lost output, and offline readback after HTTPS retirement. Version, OpenAPI and workflow validators pass.

  - Phase 65 adds `--preview-v2-catalog-revocation` and `--revoke-v2-catalog`. Authenticate the original floor-2 copy proofs, preview the exact tombstone, and require the retained revocation token and successor catalog before committing. Recover an interrupted witness update at the exact tombstone. Advance to 2.66.0. #147 remains open for broader migration acceptance and production custody.
  - Phase 65 validation passed seven current-provider DEBUG cases, 25 default DEBUG cases, and the floor-2 revocation workflow under ASAN/UBSAN with leak detection. Coverage includes independent successor and token verification, wrong and stale approvals, refusal before witness advancement, exact recovery after lost output, and preserved copy files and other maps. Version, OpenAPI and workflow validators pass.

  - Phase 66 extends the floor-2 lifecycle acceptance tests to mixed AES exports. The offline and HTTPS suites select opposite source profiles and verify that both legacy documents remain readable, the prior release expires when the floor rises, and the accepted export files remain byte-identical through revocation. Advance to 2.66.1. #147 remains open for wider migration acceptance and production custody.
  - Phase 66 validation passed eight cases with the current pinned provider and seven with the historical migration provider. Both passed the offline AES-256-GCM migration with an AES-256-CBC companion and the reverse with HTTPS readback. Version, OpenAPI and workflow validators pass.

  - Phase 67 adds read-only `context-checkpoint-verify` for restored registry and witness databases. Require a separately retained witness token, authenticate both authorities, and reject an older matching backup pair or a pending witness update. Exercise these checks after floor-2 revocation. Advance to 2.67.0. #147 remains open for independent monotonic token custody, key rotation and wider migration acceptance.
  - Phase 67 validation passed 23 default DEBUG tests, seven current-provider DEBUG tests including the HTTPS revocation case, and four ASAN/UBSAN tests with leak detection. The version, OpenAPI and workflow validators passed.

  - Phase 68 lets the witnessed HTTPS reader load the separately retained token file used by the restore check. Require exactly one token source, refuse files inside either authority directory, and reread the token before returning cell bytes. Exercise the private-file option through HTTPS and the floor-2 lifecycle. Advance to 2.68.0. Independent monotonic token custody, key rotation and wider migration acceptance remain open.
  - Phase 68 validation passed nine live-reader tests and three checkpoint tests in the current-provider DEBUG build. Five focused ASAN/UBSAN tests passed with leak detection. The version, OpenAPI and workflow validators passed.

  - Phase 69 adds `context-checkpoint-retain` to save one reviewed witness advance to the private retained token file. Authenticate the exact predecessor and successor, check the registry/catalog, and replace the file atomically under a custody directory lock. Retry the same transition after a lost acknowledgement. Advance to 2.69.0. Independently protected production custody, key rotation and wider migration acceptance remain open.
  - Phase 69 validation passed 25 checkpoint and copy tests plus the HTTPS floor-2 lifecycle in the current-provider DEBUG build. Six ASAN/UBSAN tests passed with leak detection, including the offline floor-2 lifecycle. The version, OpenAPI and workflow validators passed.

  - Phase 70 adds read-only `context-witness-key-preview`. Verify the current registry, catalog and retained witness token, then bind the current and proposed witness key IDs to that exact checkpoint in an authenticated rotation digest. Exercise the preview after floor-2 revocation. Advance to 2.70.0. Applying rotation, independently protected production custody and wider migration acceptance remain open.
  - Phase 70 validation passed 27 checkpoint and copy tests plus the offline floor-2 lifecycle in the current-provider DEBUG build. Seven checkpoint tests passed with ASAN/UBSAN and leak detection in the provider-disabled build. The version, OpenAPI and workflow validators passed.

  - Phase 71 adds `context-witness-key-stage`. Require the approved preview digest and publish a separate verified witness directory under the proposed key. Preserve the exact retained token and witness history. Recover an exact retry after lost output and refuse occupied or stale destinations. Advance to 2.71.0. Active cutover, independent key-ID custody and broader migration acceptance remain open.
  - Phase 71 validation passed 29 checkpoint and copy tests plus the offline floor-2 lifecycle in the current-provider DEBUG build. Thirteen ASAN/UBSAN tests passed with leak detection in the provider-disabled build, including witness initialization and recovery. The version, OpenAPI and workflow validators passed.

  - Phase 72 adds a separately retained witness key-ID file to the checkpoint commands and HTTPS reader. Document the guarded cutover to the staged witness and require configured pins to match before returning data. Advance to 2.72.0. Automated independent custody and broader migration acceptance remain open.
  - Phase 72 validation passed 31 checkpoint and copy tests and all 10 live-reader tests in the current-provider DEBUG build. Twelve ASAN/UBSAN tests passed with leak detection, including live key cutover. The version, OpenAPI and workflow validators passed.

  - Phase 73 adds `context-witness-key-retain` to atomically replace an existing custody file with the approved staged key ID. Confirm the current checkpoint and staged witness before advancing the pin. Confirm exact retries after lost output. Advance to 2.73.0.
  - Phase 73 validation passed 32 checkpoint and copy tests and two HTTPS lifecycle tests in the current-provider DEBUG build. Twelve ASAN/UBSAN tests passed with leak detection in the provider-disabled build. The version, OpenAPI and workflow validators passed.

- [x] #148 Design and implement an opt-in remote storage provider.
  - Source: `filehandling.c`, `common.h`, `README.md` storage `type`, `accessPath`, `accessUser`, and `accessPassword` attributes.
  - Goal: resolve the explicitly unimplemented remote-storage feature rather than treating stored connection metadata as an active backend.
  - Phase 1 selects an opt-in, read-only HTTPS archive via libcurl for registered single-part RAW content. The server binds one organization and storage to one trusted HTTPS prefix. Use server-managed TLS credentials and verify the registered part MAC before decryption. Local storage retains its filesystem provider. Advance to 2.74.0.
  - Phase 1 validation passed the live archive scenario in enabled, default, and leak-enabled ASAN/UBSAN builds. It covered local reads, mutual TLS, corrupt and incomplete parts, oversized responses, redirects, and refusal when the configured scope or trust does not match. All 21 local migration and re-protection tests passed. Version, OpenAPI, and workflow validators passed.
  - **1. Support multiple archive scopes.** Give each organization and storage pair its own server-configured HTTPS origin, TLS trust, and credentials. Preserve the original single-scope settings. Verify that two scopes can read independently, a request cannot use another scope's endpoint or credentials, and invalid configuration fails closed.
    - Completed in 2.75.0. `CDSE_HTTPS_STORAGE_SCOPES_FILE` loads a private, bounded manifest at startup. Reads match the organization, storage, and registered HTTPS prefix before using that scope's TLS settings. Storage updates also release any unmatched register values left in the scratch row.
    - Validation passed all three live archive tests in the enabled, default, and leak-enabled ASAN/UBSAN builds. All 21 local migration and re-protection tests passed. Version, OpenAPI, and workflow validators passed.
  - **2. Support multipart RAW reads.** Validate the complete part inventory, authenticate every downloaded part, and reconstruct the document in order within total time, size, and temporary-storage limits. Verify byte-exact GET, integrity-checking HEAD without plaintext files, and whole-read refusal for a missing, duplicate, corrupt, or invalid part sequence.
    - Implemented in 2.75.0. Archive reads validate the inventory before fetching up to 256 parts under a shared ten-second deadline. GET publishes a private response file only after complete verification. HEAD verifies the same sequence in memory. Local RAW uploads preserve a full final part when the file size is an exact multiple of 4,000 bytes.
    - All four live archive tests passed in the enabled, default, and leak-enabled ASAN/UBSAN builds. They covered byte-exact multipart reads, the shared deadline, staging cleanup, and refusal for incomplete, invalid, duplicate, or corrupt parts. All 21 local migration and re-protection tests passed.
  - **3. Implement safe remote writes.** Define the origin's upload and confirmation contract. Encrypt locally, upload under operation-specific object names, verify the objects, and publish the ResourcesDB registration once all parts are confirmed. Keep any previous registration readable until its replacement is ready. Verify exact retries after interruptions or lost responses and cleanup for unpublished objects.
    - Completed in 2.76.0. Write-enabled scopes accept RAW create, replace, and cancellation with an idempotency key. ResourcesDB retains sealed parts and operation receipts. The origin contract requires create-only uploads, byte-exact confirmation, and conditional cleanup that reserves cancelled names. A transaction switches all catalog parts together after verification.
    - All six live archive tests passed in the enabled and leak-enabled ASAN/UBSAN builds. The default build passed five tests with one provider-only skip. Recovery tests verified lost acknowledgments, byte-identical restart retries, concurrent reads of the old document, and conditional cleanup. All 21 local migration and re-protection tests passed.
  - **4. Implement safe remote deletion.** Verify object ownership, record the deletion durably, and make remote cleanup retryable. Define catalog visibility while cleanup is pending. Verify recovery across outages and restarts, safe retries, and preservation of unrelated objects.
    - Implemented in 2.77.0. DELETE on a write-enabled RAW content route checks the protected inventory, exclusive catalog references, and every object MAC. One durable transaction records cleanup and hides the document. Conditional deletion resumes with the original idempotency key, and completed receipts cannot delete a later document with the same ID.
    - All seven archive integration tests passed in the enabled and leak-enabled ASAN/UBSAN builds. The default build passed six with one provider-only skip. The deletion scenario covered legacy RAW parts, a failed ownership check, a lost response, a partial outage, restart recovery, and a replay after recreation.
  - **5. Extend document-type support.** Inventory CSV/ColumnFile and other protected types. Define remote operations and local staging needed for each supported type. Verify end-to-end readback and integrity, and return a clear error for unsupported combinations.
    - Implemented in 2.78.0. Legacy CSV/ColumnFile and RAW-compatible documents support GET and HEAD after local registration and cutover. CSV validates the protected grid and reconstructs in memory. RAW writes and deletion use the existing `file.raw` operations. Parser-script and context-bound CSV archive reads return `415`.
    - The enabled and leak-enabled ASAN/UBSAN archive suites passed eight tests each. The default suite passed seven with one provider-only skip. The focused default test also passed after the CSV importer cleanup. Coverage includes a 501-row multipart CSV, local and remote row and column order, RAW-compatible text, and refusal of missing or corrupted ColumnFiles.
  - **6. Validate and document deployment.** Automate enabled and disabled builds, local compatibility, TLS refusals, interruption, and recovery checks. Document credentials, cutover, cleanup, and recovery. Confirm the supported workflows in DEBUG and sanitizer builds and exercise the operator procedure from a fresh setup.
    - Completed in 2.78.1. PR CI runs the disabled suite in the existing DEBUG build and the enabled suite in a focused leak-enabled ASAN/UBSAN build. The deployment test starts with a fresh catalog, stages a read-only scope, checks cutover, and restores local reads after losing an origin part and restarting the engine. The runbook covers origin credentials, read-only rollback, write and delete retries, and cleanup.

- [x] #149 Decide the future of the unimplemented HTTP Basic authentication field.
  - **Resolved in 2.102.2.** Deprecate `basicAuthPwdHash` as legacy user metadata and document the external-manager delegation pattern for client sign-in. Existing user records and `*basicAuthPwdHash=undefined` on user creation remain compatible. Redact the legacy match value in transaction logs. The HTTP and HTTPS verifiers cover the legacy filter and refusal of a Basic header in place of the organization key.

- [ ] #150 Evaluate Herradura-native domain-separated hash/MAC integration.
  - Source: `HERRADURAKEX_AT_REST_PLAN.md`, `crypto.c`, `db.c`, `filehandling.c`.
  - **Candidate review completed in 2.85.23.** Documented current HMAC dependencies, the v20.0.3 digest and keyed HMAC APIs, upstream version breaks, provider resource limits, and the independent security review needed for a storage MAC. The standalone comparison matched 28 C/Python outputs and seven domain-pair checks, also reproducing the outputs under ASan/UBSan. Retain HMAC-SHA-256 for current formats.
  - **Versioned metadata design drafted in 2.85.24.** Specify one detached sealed-export receipt for a prospective offline HerraduraKEx verifier. Define its binary layout, scoped key, verifier selection from independent trusted state, and publication and restore rules. Confirm an interoperability requirement and complete independent cryptographic review before considering implementation.
  - **Verification and migration plan documented in 2.85.25.** Add two Python-derived receipt vectors and a standalone C probe. Specify mixed-profile behavior, provider refusal, scope substitution, interrupted publication, rotation, and restore acceptance.
  - **Decide whether to implement.** Confirm a consumer interoperability requirement and obtain independent cryptographic review of the pinned keyed construction and receipt design before considering opt-in implementation.

- [ ] #151 Evaluate an offline key-wrapping/key-establishment design.
  - Source: `HERRADURAKEX_AT_REST_PLAN.md`, `AI_USAGE.md`, `README.md`, organization-key rotation workflows.
  - Goal: assess the deferred `hkex-rnl` use case without treating key exchange as direct storage encryption or changing TLS.
  - Plan: define trust boundaries, authentication and key lifecycle requirements, review cryptographic assumptions, and specify recovery/rotation tests before implementation. Keep research/demo-only storage algorithms excluded.

- [x] #152 Make initialization and live secret lifecycles LeakSanitizer-clean.
  - Source: `crypto.c` (`cmeHMACByteString`), `engine_interface.c` (`cmePostProtectDBRegister`, `cmeGetUnprotectDBRegisters`), `engine_admin.c` (`cmeSetupEngineAdminDBs`, permission checks), `webservice_interface.c` (audit logging), migration fixture cleanup.
  - Goal: remove retained crypto output buffers and SQLite allocations so leak checking can be enabled alongside existing ASAN/UBSAN checks.
  - Evidence: the #145 fresh Python-only HTTP lifecycle completes correctly but signal shutdown exits nonzero with LeakSanitizer reporting 121163 bytes in 977 allocations; symbolized stacks include initial admin creation, permission reads and request logging. Leak-enabled migration fixture tests also fail. Existing sanitizer CI explicitly uses `detect_leaks=0`; the manager now reports nonzero service shutdown rather than hiding it.
  - Plan: reproduce with symbolized private synthetic fixtures; audit allocation/output-buffer ownership and DB close paths, then add repeated lifecycle/startup/shutdown checks with leak detection enabled. Keep raw DEBUG output and credentials out of retained diagnostics; do not claim the existing leak-disabled suite is leak-clean.
  - Done: remove overwritten digest/HMAC output allocations, reject unknown digests, close/null failed SQLite opens, release multi-statement SQL column arrays and reused admin query results, free raw-file query tables/per-document metadata, and clean dispatcher credentials and request buffers on completion. Digest/HMAC vectors and storage/API formats remain unchanged.
  - Validation: `make check` passes all 3 suites (14 command/ownership, 7 whole-export migration and 20 manager checks) in default and Clang ASAN/UBSAN builds; sanitizer checks use `ASAN_OPTIONS=detect_leaks=1`. Two independent four-client HTTP/mTLS HTTPS manager runs pass with leak-enabled startup and shutdown, without engine leak suppressions. Sanitizer CI now enforces these scoped checks.
  - Boundary: the broader legacy embedded-Perl component verifier still uses `detect_leaks=0`; this does not claim that every legacy helper or optional provider profile is leak-clean.
  - Compatibility: ASAN/UBSAN non-web components pass 39 checks with 14 skips; redacted live HTTP/HTTPS verifiers pass 106/107 checks respectively with 13 skips each, and release `make distcheck` passes. Optional HerraduraKEx checks are skipped in these provider-disabled builds.

- [x] #153 Split long CI verification jobs.
  - The current-provider job on PR #191 reached its 30-minute limit after about 25 minutes of build and non-web verification and another 4½ minutes of live HTTP/HTTPS checks. The verifier reported 48 non-web and 208 live passes with zero failures before GitHub marked the job canceled. [Job log](https://github.com/Caume/CaumeDSE/actions/runs/46510310332/job/142171535596)
  - HerraduraKEx now runs legacy migration, current-provider non-web verification and current-provider HTTP/HTTPS verification as independent jobs. The non-web jobs have 30-minute limits and the live job has 15 minutes. Each uploads redacted logs.
  - Two recent scheduled live runs finished within 90 seconds of their 15-minute limit. The scheduled workflow now runs `make check` and the installed HTTP/HTTPS verifier on separate runners. Recent PR CI timings showed that its explicitly timed steps finished comfortably within their limits.
  - Local validation exercised both live job commands from fresh DEBUG builds. The pinned current-provider build passed 208 checks with 10 skips. The default build passed 202 checks with 14 skips. Workflow and version validators passed.

- [ ] #154 Review the latest Herradura cryptographic toolset and apply recommended API and algorithm updates.
  - Compare the current CI pin with upstream's latest reviewed C header, API reference, protocol classifications, and migration guidance. Record the exact revision and distinguish the suite version from the GitHub release tag.
  - Review each CaumeDSE API call and configured profile against upstream's signatures, parameters, and wire compatibility. Apply compatible updates with an immutable CI pin and retain existing vectors and migration coverage. Require an explicit format and migration decision for any algorithm change affecting persisted data.
  - Verify current and historical provider behavior, provider-disabled builds, and current-provider HTTP/HTTPS storage before marking the review complete.
  - Started with suite v20.0.3 at `e3a704256f62c38fa0b393d8dc8ab8c23080a10f`. Upstream v10 and v11 changed the NLA1 storage bytes while keeping the C signatures. Configure now checks the signatures and the complete existing vectors. CI pins the byte-identical v9.5.69 header for compatibility and checks that v20.0.3 is refused for profile 1. [Upstream migration guide](https://github.com/Caume/HerraduraKEx/blob/e3a704256f62c38fa0b393d8dc8ab8c23080a10f/MIGRATING.md)
  - The historical and compatible non-web verifiers each passed 42 checks with 11 skips. The compatible live HTTP/HTTPS verifier passed 208 checks with 10 skips. Provider-disabled frame checks, independent provider vectors, re-protection, floor-2 copy and catalog preview, workflow validation, and profile documentation checks also passed.
  - The standalone modern-provider probe reproduces 14 independent Python vectors across NLA1 and NLA3-AEAD, including empty values, block boundaries, and a 4,097-byte value. Both APIs reject tampering, truncation, and cross-algorithm opens without changing output buffers. Standalone GCC and Clang ASAN/UBSAN runs pass with leak detection on Clang. CI runs the same probe alongside the profile-1 rejection check. Advance to 2.58.1.
  - The 2.58.1 build passed 47 frame cases across the compatible, historical, and provider-disabled configurations. The modern CI steps, version and workflow validators, OpenAPI validation, and documentation tests passed locally. The source archive includes the updated compatibility vectors and modern probe.
  - Choose a distinct authenticated storage format and verify migration from both existing CDSE frame versions before enabling it.

- [ ] #155 Design and implement organization-scoped high-availability clusters.
  - **Define cluster membership.** Give each organization one opt-in cluster with a stable cluster ID. Allow each CaumeDSE instance to join multiple organizations' clusters and store a separate durable peer list for each. Record peer node IDs, endpoints, identities, roles, and membership revision. Keep standalone operation available.
  - **Secure node communication.** Use mutual TLS for replication, voting, snapshot transfer, and peer management. Bind each authenticated node identity to the requested organization and cluster, and verify its membership for every operation. Define trust bootstrap, certificate rotation and revocation, and how an authorized peer receives access to organization data keys.
  - **Establish the source of truth.** Start with an elected leader and quorum-committed log per organization. Route writes received at any member to that organization's leader and acknowledge them after durable quorum commit. Order state by committed log position and membership revision. Define failover, stale-leader fencing, and read consistency. A partition without quorum must refuse writes for the affected organization.
  - **Replicate and reconcile data.** Inventory organization-scoped metadata, authorization changes, deletes, key rotations, and protected file/database contents. Replicate coherent changes and their payloads in commit order with idempotent apply and verified integrity. Bind snapshots to the organization, cluster, and committed position. Let new and returning nodes catch up from the log or a verified snapshot before serving current data. Preserve divergent state for inspection and recover from the last verified committed history. Shared databases need organization-scoped replication that keeps other tenants' and node-local state out of the transfer.
  - **Add authenticated admin commands.** Extend `caumedse-admin` for bootstrap, invite and approve joins, list peers, inspect leader and replication status, drain and remove nodes, rotate peer credentials, and request resync. Require organization-scoped admin authorization and audit every membership or recovery action. Commit membership changes through the cluster with quorum-safe transitions.
  - **Verify and document operation.** Start with a three-node cluster and a second organization whose cluster shares a node with the first. Test writes through each node, leader loss, partitions, stale leaders, node replacement, interrupted replication, snapshot catch-up, and certificate revocation. Verify that acknowledged changes survive failures within the supported quorum model and converge across healthy members. Exercise wrong-organization peer and admin requests, and document bootstrap of existing data, backup and restore, and recovery when quorum is lost.

- [ ] #156 Add a sample web application for CaumeDSE administration.
  - **Admin CLI inventory completed in 2.102.3.** The [inventory](samples/web-admin/CLI_INVENTORY.md) covers 18 installed commands and 87 command/action entries, including inputs, approvals, authority pins, outputs, exit statuses, and recovery steps. Lightweight CI checks the inventory against the command dispatch and action selectors.
  - **ColumnFile dry-run sample added in 2.103.0.** The JavaScript UI and loopback backend authenticate a local operator, select configured host-side aliases, and invoke the installed CLI with fixed dry-run arguments. The sample shows verified row counts and tests parity, private files, and rejected requests against a synthetic export. Other workflows and write and recovery controls remain open.
  - **ColumnFile checkpoint staging added in 2.104.0.** A successful dry run records a short-lived review of the export and keys. Separate operator confirmation stages the exact inputs with the installed CLI. Host-allocated checkpoints can be checked by ID after reconnecting or restarting. Tests cover stale inputs, repeated approval, verified readback, and preservation of interrupted checkpoints.
  - **Whole-storage dry run added in 2.105.0.** The web sample verifies configured private flat exports with the installed `reprotect-storage --dry-run` and reports the internal database, payload, and source profile counts. Tests cover CLI parity, unsafe input refusal, and unchanged export bytes. Whole-storage staging and resume remain open.
  - **Whole-storage checkpoint staging added in 2.106.0.** Separate operator approval stages the reviewed export with `reprotect-storage --commit` in a private host directory. Status lookup checks the before and after trees and binding against a durable verification receipt. Tests cover stale exports, repeated approval, staged readback, and restart after interruption. Browser-based resume remains open.
  - **Whole-storage checkpoint resume added in 2.107.0.** Operators select the original export, keys, and profiles and explicitly authorize resuming by checkpoint ID. The worker verifies the before snapshot and delegates binding validation to `reprotect-storage --resume`. Tests cover wrong inputs, a conflicting checkpoint lock, missing evidence, and verified readback after recovery.
  - **Witness checkpoint verification added in 2.108.0.** The sample runs read-only `context-checkpoint-verify` using host-configured authority, key, scope, and scoped custody references. It reports CLI success or refusal without exposing retained tokens. Tests verify parity for current and stale restores and unchanged authority files.
  - **Witness key rotation preview added in 2.109.0.** The sample uses an optional host-side proposed key reference and the installed `context-witness-key-preview` command. It displays both key IDs and the rotation digest while keeping keys and witness tokens on the host. Tests cover CLI parity, stale restores, unsafe proposed key files, and unchanged authority and custody files.
  - **Witness key staging added in 2.110.0.** The sample requires the independently retained rotation digest and separate operator confirmation, then invokes `context-witness-key-stage` with a private host-configured destination. Tests cover approval refusal, occupied destinations, and exact retry after lost output. Browser-based cutover remains open.
  - **Witness key retention added in 2.111.0.** An opted-in alias can update the scoped custody record through `context-witness-key-retain` after separate cutover approval. Tests cover unchanged authority files, rejection of absent stages and incorrect digests, exact retries after lost output, and verification with the new witness key. Reader reconfiguration follows the existing host procedure.
  - **Checkpoint advance retention added in 2.112.0.** The sample shows the revisions and fingerprint of a private host-side approval, then calls `context-checkpoint-retain` after separate confirmation. Tests cover changed approval files, stale transitions, and exact retries after lost output.
  - **Released cell downloads added in 2.113.0.** The sample calls `context-column-read` for a host-configured release and returns verified bytes as a download. Tests compare CLI output byte for byte and refuse stale witness and release approvals.
  - **Released column registration added in 2.114.0.** The sample shows a configured catalog target for separate approval, then invokes `context-column-register` with the retained release evidence. Tests cover replaced catalogs, exact retries, and conflicting rows.
  - **Released column registration removal added in 2.115.0.** An opted-in target uses a separate review and confirmation for `context-column-unregister`. Tests cover approval separation, exact retries, and preservation of unrelated rows and release artifacts.
  - **Released column revocation preparation added in 2.116.0.** Review a configured release and its private output destination, prepare the envelope using retained evidence, and retain the reported digest independently.
  - **Released column revocation completion added in 2.117.0.** Separately approve the release and host-side revocation envelope against an independently retained digest. Complete or recover the witnessed revocation and display its successor pins for independent retention.
  - **Column release preparation added in 2.118.0.** Review a configured admission and its output filename, prepare the release envelope with the retained W1 approval, and retain the verified digest independently.
  - **Column release completion added in 2.119.0.** Review the prepared export and independently retained digest, approve offline completion, and retain the catalog and W2 pins. Exact retry recovers an interrupted witness update. Verified CLI parity, cell readback and browser lock cleanup.
  - **Column admission completion added in 2.120.0.** Review the published export, journal and independently retained digest. Approve offline completion and retain the blocked catalog pin and W1 for release preparation. Recovery after the catalog commit and exact retry return the same pins as the CLI.
  - **Column admission preparation added in 2.121.0.** Review the published export, approval digest, retained W0 file and unused journal destination. Support publication digests in the approval or a separate retained file. Verify the saved journal against the CLI receipt and retain its digest for completion.
  - **Column publication preparation added in 2.122.0.** Review the approved stage, absent destination, intent path, approval digest and W0 file. Verify the private intent against the CLI receipt and retain the digest for publication or recovery.
  - **Column publication and recovery added in 2.123.0.** Review the current export location, destination and retained intent digest before publishing or recovering. Recheck the original evidence and require the CLI completion receipt. Verify interrupted renames and repeat recovery with the same pins.
  - **Read-only copy plan status added in 2.124.0.** Verify the original schema 1 approval, retained plan digest and witness evidence. Report allocation and witness states separately and show the planned registry and catalog tokens.
  - **Copy plan preparation added in 2.125.0.** Review the original schema 1 approval, witness file and unused custody destination. Verify the signed plan against the CLI receipt and retain its digest for status checks.
  - **Copy plan commit added in 2.126.0.** Review the retained plan and planned registry token, recheck status and commit the exact allocation. Report witness state and require a fresh review for retries after a state change.
  - **Copy plan witness advancement added in 2.127.0.** Confirm the committed allocation and independently approved registry token, advance the witness and retain its token. A fresh review supports exact retry after a lost response.
  - **Legacy candidate verification added in 2.128.0.** Check the schema 2 approval, retained plan and witness with the configured organization key. Report complete cell verification, disabled publication and absent context authentication.
  - **Source registration verification added in 2.129.0.** Check the schema 3 approval and retained plan, verify the source ColumnFile association and match the ResourcesDB digest to the CLI receipt.
  - **Source export verification added in 2.130.0.** Check the schema 4 approval, retained plan and ResourcesDB digest. Verify the complete registered payload inventory and file MACs without changing the export.
  - **Destination registration verification added in 2.131.0.** Check the schema 5 approval and retained plan, verify the add-only registration and compare both ResourcesDB digests to the CLI receipt.
  - **Copy publication preparation added in 2.132.0.** Review the schema 6 approval, current witness file, destination map and unused custody path. Verify the signed plan against the CLI receipt and retain the publication digest for status checks.
  - **Copy publication status added in 2.133.0.** Check the signed schema 6 plan against the retained allocation and publication digests and current witness. Report the request digest and disabled publication state before installation.
  - **Copy installation initialization added in 2.134.0.** Review the schema 1 approval and v3 catalog pin before upgrading to v4. Verify the successor revision and retain its pin for a separate witness advance before allocation.
  - **Copy installation preparation added in 2.135.0.** Verify the schema 6 publication before review, require explicit approval of the catalog block and retain the successor pin for a separate witness advance.
  - **Copy installation status added in 2.136.0.** Check the journal and witness state against the original evidence and independently approved current registry and catalog pins, including after completion.
  - **Installation witness advance added in 2.137.0.** Review the current journal, retained evidence and approved registry and catalog pins. Advance the witness explicitly and retain the returned token, including after a lost response.
  - **Copy installation completion added in 2.138.0.** Require a prepared journal, current witness and explicit file-change approval. Verify the completed receipt and retain the successor catalog pin for a separate witness advance.
  - **Copy installation abort added in 2.139.0.** Review the prepared journal and current witness, require explicit approval and preserve the staged files. Retain the successor catalog pin for a separate witness advance.
  - **V2 copy preview added in 2.140.0.** Review the schema 7 source and current pins, save the signed preview and verify its digest. Check status for the proposed registry and current catalog pins.
  - **V2 copy status added in 2.141.0.** Check the retained preview and original witness token for ready and committed allocations, including after witness advancement and source relocation.
  - **V2 copy commit added in 2.142.0.** Review the ready allocation, confirm the proposed registry pin and verify the committed receipt. Retain the registry pin for a separate witness advance.
  - **V2 witness advance added in 2.143.0.** Check the committed preview against the independently approved registry pin, advance the witness and retain the returned token. Support a fresh review after a lost response.
  - **V2 target binding added in 2.144.0.** Verify the committed preview using separate original and current witness tokens. Report the verified registry and catalog pins before staging.
  - **V2 image staging added in 2.145.0.** Review the binding, source and private password files, stage at an unused custody path and verify the saved image digest for independent approval.
  - **V2 image approval added in 2.146.0.** Review the retained image digest and binding, approve the staged image and verify the saved receipt digest. Recheck an exact receipt after a lost response.
  - **V2 image verification added in 2.147.0.** Check the independently retained receipt and image digests, verify the signed receipt and staged image through the CLI and report both digests before promotion.
  - **V2 promotion preparation added in 2.148.0.** Review the retained evidence and destination, save the signed intent and check its digest. Recover the same intent after a lost response while the image remains staged.
  - **Build the sample.** Start with a JavaScript browser UI and a small same-origin backend. Provide forms for each command, review before writes, and status and recovery views for multi-step operations. Include setup instructions, test fixtures, and end-to-end examples under `samples/`.
  - **Preserve local operator controls.** Run offline commands through a dedicated local worker with typed requests mapped to fixed CLI invocations. Authenticate the operator, authorize each action, restrict paths to approved workspaces, and keep key files and custody artifacts on the host. Require the same offline confirmation, approvals, and retained pins as the CLI. Protect browser sessions against cross-site requests and keep sensitive inputs out of URLs, browser storage, and logs.
  - **Verify parity.** Exercise every command mapping with fixtures. Run migration and witnessed-storage workflows through the browser and CLI, comparing emitted artifacts and durable outcomes. Cover denied actions, invalid approvals and paths, interrupted jobs, and recovery with the original evidence.

- [ ] #157 Expose every CaumeDSE REST operation in the CLI and web admin app.
  - **Map the API surface.** Use `openapi.yaml` and live route verification to inventory each method and path. Map each operation to a CLI invocation and to a screen or API explorer action in the #156 app, including diagnostic and read-only operations. Track coverage and test for omissions when the OpenAPI contract changes.
  - **Reuse the API contract.** Add remote commands to `caumedse-admin` and use a shared operation mapping for the CLI and web backend. Support documented credentials, TLS verification, organization and resource selection, filters, request content types, uploads, downloads, response headers, and error codes. Keep the installed offline command syntax working for existing callers.
  - **Honor engine permissions.** Submit requests as the authenticated operator and enforce the same organization and resource scope in both clients. Provide clear confirmation for destructive changes and show the exact target and result. Surface optional-server capability requirements and authorization denials from the API.
  - **Verify full coverage.** Check both mappings against every OpenAPI operation and exercise them against a test instance for permitted and denied roles. Include cross-organization denial, binary transfer, optional-feature handling, and coverage for the same response status, headers, and body through all three interfaces.

- [ ] #158 Run custom OpenSSL and HerraduraKEx cryptographic operations via REST, CLI, and web admin.
  - **Define a shared operation catalog.** Let authorized organization admins configure named operations using an OpenSSL or HerraduraKEx primitive, typed parameters, and key references. Resolve each approved operation through a reviewed library adapter. Publish supported operations and parameter bounds through REST, and expose the same operations in the CLI and web app. Gate operations by provider availability and reviewed algorithm policy.
  - **Support supplied data.** Accept bytes through REST upload, CLI input or stdin, and a web form or file upload. Apply the selected operation and return the resulting bytes for download or stdout, with a documented encoding for text responses. Preserve binary and empty inputs, apply size and execution limits, and keep input, output, and key material out of audit logs.
  - **Support protected table data.** Let the operator select an organization, table, and explicit rows and columns. Require authorization to read and update all affected cells. Preview the target scope and confirm against the current source revision. Verify and unprotect each selected value, apply the approved operation, validate the result against the destination schema, and re-protect it using the existing storage profile and context. Refresh affected integrity metadata and commit the batch atomically. Recover interrupted jobs without applying the transformation twice.
  - **Constrain execution and audit it.** Accept operation IDs and validated parameters with fixed adapter bindings. Use organization-scoped key access, workload limits, and isolated execution where needed. Return table update status and counts, and record the actor, scope, approved operation, and outcome without including plaintext or secrets.
  - **Verify both modes.** Use independent vectors for both providers and compare REST, CLI, and web results. Cover provider-disabled builds, invalid parameters, denied cross-organization requests, stale plans, schema mismatches, tampered storage, and mid-batch failure. Check that committed table results can be read through the normal protected-data path and that interrupted or rejected jobs preserve consistent data and integrity metadata.

- [ ] #159 Deploy rollback-resistant witness custody.
  - **Scoped custody record added in 2.101.0.** A single private record binds the independently retained witness token and key ID to a deployment and organization. The offline checkpoint verifier and HTTPS reader accept that record and recheck it before reporting success. Restore and cutover regressions cover stale pairs, wrong scope, missing custody and retired keys. Backend selection, authenticated publication with conditional updates, and deployment qualification remain open.
  - **Conditional file publication added in 2.102.0.** The offline checkpoint and key-retention commands authenticate the approved advance or staged rotation and atomically update the scoped record under a private directory lock. An exact retry confirms the published successor. Stale transitions, conflicting pins, and concurrent publishers are refused. Selecting and qualifying an independent production backend remains open.
  - **Recovery rehearsal added in 2.102.1.** Documented a separately administered Linux custody host and a restore procedure with explicit go-live checks. Local DEBUG tests use scoped custody across revocation and key cutover to demonstrate that older authority copies cannot restore HTTPS access and that a current rotated restore can serve an authenticated read. Provisioning and qualifying an independent host and its recovery evidence remain open.
  - **Define the recovery boundary.** Keep the authoritative witness token and current witness key ID in a recovery domain independent of registry and witness backups. Choose a custody backend that authenticates operators and preserves the latest approved state across restore. Scope records to the deployment and organization.
  - **Integrate approved advances and cutover.** Use the existing checkpoint, key staging, and retention commands to verify the exact transition. Publish the current pins to the offline verifier and HTTPS reader. Handle interrupted updates and repeated publication while preserving the latest approved state.
  - **Verify recovery.** Exercise restores with current and older authority backups, unavailable or stale custody records, and interrupted key cutover. Confirm that readers fail closed whenever they cannot verify the current pins. Document provisioning, backup, and recovery for the chosen backend.
  - **Starting point.** Use the restore, retention, and cutover procedures from #147 phases 67–73 in `HERRADURAKEX_AT_REST_PLAN.md`.

- [x] #160 Broaden witnessed floor-2 migration and lifecycle acceptance.
  - **Expanded preserved companions in 2.86.0.** Validate complete profiled multipart CSV inventories and single-part RAW siblings. The witnessed CLI lifecycle verifies migrated data and metadata, legacy readback, and preservation of the two CSV parts and RAW bytes. Keep selected multipart conversion, multipart RAW, and other sibling types outside the supported export scope.
  - **Broadened provider coverage in 2.86.1.** Exercise interrupted release recovery, idempotent witness acknowledgment, floor advancement, and persisted legacy readback with both pinned compatible providers. The provider-disabled regression verifies publication and admission refusal, unchanged authority and files, and readable legacy CSV and RAW companions.
  - **Guarded rename design and refusal tests added in 2.86.2.** Specify review, authenticated catalog transition, active row update, witness acknowledgment, and recovery while preserving mapped identities. Verify that current CLI and HTTPS approvals withhold access under an alternate registration name.
  - **Authenticated rename catalog step added in 2.87.0.** Preview the exact successor against the witnessed floor-2 catalog, then commit it by comparing the approved successor and original pins. Retain an authenticated digest of the reviewed intent and exact row pair. Verify interrupted commits, lost acknowledgments, unchanged mappings, witness gating and altered history rejection.
  - **Rename owner preflight added in 2.88.0.** Authenticate the exact active predecessor and its payload, verify destination vacancy across indexed and legacy rows, and retain signed preflight evidence for the requested selector.
  - **Protected replacement selector added in 2.89.0.** Prepare the encrypted document ID and its lookup from a separately retained preflight digest. Use a fresh key salt and nonce, authenticate the immutable row fields, and retain a signed, retryable selector file.
  - **Exact row approval and rename intent added in 2.90.0.** Verify the independently retained selector digest, bind the old and replacement rows to the active local ID, and save the signed intent before reporting the previewed catalog successor.
  - **Guarded rename apply, recovery and witness advancement added in 2.91.0.** Authenticate the retained intent and approved successor. Hold the ResourcesDB write lock while committing the catalog and changing the two selector fields. Replay the exact original approval across catalog, row and witness commit boundaries. Advance the witness only after verifying the exact replacement row.
  - **Renamed readback added in 2.92.0.** Require the exact applied rename and current retained witness for offline CLI reads and to prepare an approved HTTPS registration snapshot. Verify the new selector, refusal of stale witness and old selector, and refusal of a replacement registration with a different local row ID.
  - **Guarded delete design and revocation boundary coverage added in 2.92.1.** Define signed intent, registration retirement, witnessed tombstone, same-parent quarantine, removal authorization and retained completion. Verify that existing revocation retry requires the exact promoted inode.
  - **Signed guarded delete preview added in 2.93.0.** Verify the original witnessed local copy and exact active registration, preview the map tombstone, and retain a signed intent for a vacant same-parent quarantine path.
  - **Guarded delete retirement and revocation added in 2.94.0.** Apply the retained signed intent to retire the exact row, commit the approved tombstone and advance the witness. Verify exact retries across all three commits and refuse restored or reused rows. Keep the promoted image in place for proof verification.
  - **Guarded delete quarantine added in 2.95.0.** Verify directory exclusivity, the witnessed tombstone, and absence of the retired row. Move the approved inode to the same-parent quarantine name and verify exact retry after the move.
  - **Guarded final removal added in 2.96.0.** Persist signed authorization before unlinking, sync the approved directory, and retain signed completion evidence. Verify replay across authorization, unlink, and completion.
  - **Renamed guarded delete preview added in 2.97.0.** Verify the signed rename, exact replacement row and acknowledged catalog successor. Issue a distinct signed delete intent for the renamed selector and preview its tombstone.
  - **Renamed guarded delete apply added in 2.98.0.** Retire the exact replacement row, commit the tombstone and advance the witness. Recover across each durable boundary with the promoted image in place.
  - **Renamed guarded delete quarantine added in 2.99.0.** Verify the witnessed tombstone, row absence and directory exclusivity. Quarantine the approved image and recover interrupted moves using its retained identity and digest.
  - **Renamed guarded delete final removal added in 2.100.0.** Persist signed authorization before unlinking the approved quarantine leaf, sync the directory, and record signed completion. Verify replay after authorization, unlink, and completion against the retained rename and delete approvals.
  - **Starting point.** Use the acceptance limits and mixed-profile lifecycle tests from #147, including phase 66 in `HERRADURAKEX_AT_REST_PLAN.md`.

- [ ] #161 Integrate native cloud object storage as remote storage providers.
  - Read-only storage is available for Amazon S3, Azure Blob Storage, and Google Cloud Storage. The DEBUG profiles cover their native write and recovery paths. Test account research, provisioning, and live acceptance are tracked in #162.
  - Phase 1 adds read-only Amazon S3 in 2.79.0. Bind the registered organization, storage, and `s3://` prefix to a configured region and expected bucket owner. Sign each request with a private, reloadable STS credential file and verify the stored part MAC through the existing archive read path. The loopback TLS fixture verifies the signature, owner and prefix refusal, and credential rotation.
  - Phase 3 adds read-only Azure Blob in 2.80.0. Bind the registered organization, storage, and `azblob://` prefix to one public Azure storage account and container. Use a private, reloadable Microsoft Entra token file and reuse the protected archive verification. The loopback fixture covers token rotation, account, container and prefix refusal, TLS, redirect refusal, and corrupt parts.
  - Phase 4 adds read-only Google Cloud Storage in 2.81.0. Bind the registered organization, storage, and `gs://` prefix to one bucket on the fixed Cloud Storage endpoint. Use a private, reloadable OAuth token file and reuse protected archive verification. Loopback tests cover token rotation, bucket and prefix refusal, TLS, redirect refusal, and corrupt parts. All three read-only providers are implemented.
  - Phase 5 defines the S3 write and recovery contract in 2.81.1. The README specifies create-only uploads, version-pinned catalog publication, permanent authenticated reservations, exact-version cleanup, and loopback and sandbox acceptance cases.
  - Phase 6 adds verified, scope-bound S3 version receipts and pinned reads in 2.82.0. Recover a lost staging receipt by comparing current and version-specific GETs with the sealed local part. Persist the receipt set in a private file and use `s3-pinned` to require exact-version reads after restart.
  - Phase 7 adds catalog-backed S3 provisioning receipts in 2.83.0. An immutable ResourcesDB batch binds the operation to the scope, part names, sealed digests and verified version IDs. `s3-catalog` reads use the selected batch after restart, exact retries reuse the committed batch, and failed confirmation leaves no partial batch.
  - Phase 8 adds engine-managed S3 staging receipts in 2.83.1. The archive ledger commits part names, sealed bytes, digests, and ownership tags before transfer. The DEBUG loopback path exercises signed create-only PUTs, exact version confirmation, partial progress across restart, and refusal of foreign ownership and changed retries.
  - Phase 9 adds atomic publication from verified S3 ledger receipts in 2.83.2. The DEBUG loopback profile rechecks the old catalog revision, part MACs, and exact versions, then commits the registration, version pins, and success receipt together. GET and HEAD verify pinned bytes, failed replacements preserve the old document, and exact retries reuse the recorded result.
  - Phase 10 adds durable key reservations for cancelled staging operations in 2.83.3. The DEBUG loopback path commits cancellation intent, records verified data versions and ETags before conditional marker writes, and persists each confirmed current marker. It recovers after lost responses and racing uploads while preserving foreign objects.
  - Phase 11 adds exact-version cleanup of cancelled staging operations in 2.83.4. The DEBUG loopback path verifies the reservation set and owned data, deletes only recorded data versions, and confirms explicit absence before recording completion. It recovers lost DELETE responses, retains retired names and marker receipts, and releases the document slot.
  - Phase 12 adds signed S3 version-list reconciliation in 2.83.5. The DEBUG loopback path checks the exact key and version across bounded, authenticated pages when a version-specific read leaves absence uncertain. Present versions, malformed or denied responses, and incomplete pagination leave cleanup pending.
  - Phase 13 adds published S3 archive delete intent in 2.83.6. The DEBUG loopback path verifies exclusive catalog references, published versions, upload ownership, and part MACs before atomically recording the cleanup inventory and hiding the document. Exact retries replay acceptance after restart.
  - Phase 14 adds published S3 key reservations in 2.83.7. The DEBUG loopback path conditionally installs authenticated markers using the persisted published-delete inventory and durably confirms each exact marker version. Lost responses can be reconciled after restart, and missing or foreign current objects leave deletion pending.
  - Phase 15 adds physical cleanup for published S3 deletions in 2.83.8. The DEBUG loopback path excludes in-flight managed readers, checks for live references, preflights every reservation, then deletes only recorded versions and confirms their absence. Retries reconcile lost responses, receipts and reservations are retained, and completion releases the document slot.
  - Phase 16 adds the S3 bucket versioning preflight in 2.83.9. DEBUG mutations require a fresh, signed, expected-owner check that returns `Enabled`. Suspended, unversioned, inaccessible, and malformed responses keep operations pending. GET, HEAD, and local receipt replay do not require the check.
  - Phase 19 documents the Azure Blob and Google Cloud Storage write contracts in 2.83.11. It defines provider-specific conditional staging, pinned reads, durable reservations, exact-version cleanup, retention handling, and acceptance cases.
  - Phase 20 adds opt-in Azure Blob version-pinned reads in 2.84.0. Scope-bound private receipts record exact version IDs and sealed digests. GET and HEAD require the pinned version and verify its digest and part MAC.
  - Phase 21 adds opt-in Google Cloud Storage generation-pinned reads in 2.85.0. Scope-bound private receipts record exact XML API generations and sealed digests. GET and HEAD verify the returned generation, digest, and part MAC.
  - Phase 22 adds DEBUG loopback Azure Blob conditional staging in 2.85.1. The ledger commits sealed parts before upload, then records verified version IDs and ETags per part. Exact retries recover after a lost PUT response.
  - Phase 23 adds DEBUG loopback Azure Blob publication in 2.85.2. The create-only publisher rechecks the catalog revision, each part MAC, and the exact Azure version, ETag, ownership tag, and bytes before committing the registration and pins together. GET and HEAD use the committed pins. Exact completion retries return the recorded result.
  - Phase 24 adds DEBUG loopback Azure Blob replacement in 2.85.3. The replacement stages fresh parts and verifies the original catalog revision before atomically switching the registration to fully verified new pins. Failed or stale replacements preserve the original archive. Exact completion retries return `200`, and the old pins remain available to in-flight readers.
  - Phase 25 adds DEBUG loopback Azure cancellation reservations in 2.85.4. Record cancellation intent and the exact owned data version and ETag before conditional marker writes. Verify the exact marker version and reconcile lost replies or a late staged PUT. Foreign blobs keep the operation cancelling. The published archive stays readable while the staged replacement is cancelled.
  - Phase 26 adds DEBUG loopback cleanup of cancelled Azure uploads in 2.85.5. Verify the full reservation set and catalog references, delete only recorded staged versions with their ETags, and require an exact absence check before releasing the slot. Retain markers, unrelated versions, and published data across interrupted cleanup and replay.
  - Phase 27 adds DEBUG loopback delete intent for published Azure archives in 2.85.6. Verify exclusive catalog references, active pins and upload receipts, and each exact blob version, ETag, ownership tag, digest, and part MAC. Commit the retirement inventory and remove the registration in one transaction. Preserve in-flight readers and replay an accepted operation after restart.
  - Phase 28 adds DEBUG loopback reservations for published Azure deletions in 2.85.7. Recheck catalog references and cross-check the delete inventory with the retained pins and upload receipts. Install authenticated markers using the exact owned version and its ETag, recover lost responses by verifying the marker version, and refuse missing or foreign current blobs. Retain published versions and the retirement receipts.
  - Phase 29 adds DEBUG loopback exact-version cleanup for published Azure deletions in 2.85.8. Exclude managed readers, recheck catalog references and all reservations, and delete only retired versions with their recorded ETags. Confirm explicit absence, preserve unrelated versions and marker receipts, and release the slot only on completion.
  - Phase 31 adds DEBUG loopback GCS upload staging in 2.85.10. Commit sealed parts, digests, and GCS ownership tags before a create-only XML API PUT, then verify and persist the exact generation and metageneration. Recover lost responses from matching current and generation-specific reads.
  - Phase 32 adds DEBUG loopback publication for new GCS archives in 2.85.11. Verify the original catalog revision, part MACs, and exact generation, metageneration, tag, and sealed bytes before committing the registration, pins, and completion receipt together. Managed readback verifies the committed pins. Exact publication retries replay the receipt.
  - Phase 33 adds DEBUG loopback replacement for GCS archives in 2.85.12. Stage fresh objects, verify the original catalog revision and every replacement pin, and atomically switch the registration. Failed or stale replacements preserve the original, in-flight readers retain access through old pins, and completed retries return `200`.
  - Phase 34 adds DEBUG loopback cancellation reservations for staged GCS uploads in 2.85.13. Record cancellation intent and the verified owned generation and metageneration before conditional marker writes. Persist authenticated marker generations, recover interrupted responses and late uploads, and keep the published archive readable.
  - Phase 35 adds DEBUG loopback exact-generation cleanup for cancelled GCS uploads in 2.85.14. Recheck live references and the complete reservation set, conditionally delete recorded staged generations, and require explicit absence before releasing the slot. Preserve markers, receipts, unrelated generations, and the published archive across interruption and replay.
  - Phase 36 adds DEBUG loopback delete intent for published GCS archives in 2.85.15. Verify exclusive catalog references, matching upload receipts, and each exact generation, metageneration, ownership tag, sealed digest, and part MAC. Record the retirement inventory and remove the registration atomically. Preserve in-flight reads and replay accepted operations.
  - Phase 37 adds DEBUG loopback reservations for published GCS deletions in 2.85.16. Recheck live references and match the retirement inventory to the source pins and receipts. Use generation and metageneration preconditions to install authenticated markers, verify exact marker generations, and recover lost replies. Preserve published generations for pinned readers.
  - Phase 38 adds DEBUG loopback exact-generation cleanup for published GCS deletions in 2.85.17. Exclude in-flight managed readers, recheck catalog references and all reservations, and delete only the recorded generations with their metageneration preconditions. Confirm exact absence, preserve markers and unrelated versions, and release the slot after completion.
  - Phase 43 enforces exclusive configured prefixes for all native cloud mutations in 2.85.22. Conflicting scopes return `409` before the write ledger or the provider is contacted. Loopback checks cover identical prefixes across organizations, nested and parent prefixes, and publication of already staged parts.
  - **Admit production writers.** Define explicit per-scope write opt-in and short-lived credential refresh and revocation behavior. Require provider-specific evidence of versioning, compatible retention and lifecycle policies, and exclusive write access. Reject mutations when the evidence is missing or stale.
  - **Complete production lifecycle dispatch.** Route authenticated RAW archive operations through the native adapters with the existing organization and storage authorization and immutable receipts. Verify create, replace, cancel, delete, cleanup, and pinned readback without DEBUG authentication bypasses.
  - **Verify recovery and operate safely.** Define how to suspend a scope after ledger restoration, reconcile recorded immutable versions and reservations, and resume only after inventory checks. Add local fault coverage for stale catalogs, concurrent changes, interrupted mutations, and credential loss during recovery. Document the operator workflow.

- [ ] #162 Research, provision, and run live cloud storage acceptance.
  - **Research subscriptions and test accounts.** Compare signup and organization ownership requirements for an AWS account, an Azure subscription and Microsoft Entra tenant, and a Google Cloud billing account and project. Record applicable trials or credits, service and API enablement, regional availability, quotas, expected request and retained-version costs, payment requirements, and account closure steps. Identify an owner and approval path for each account and any billable resources.
  - **Enable isolated cloud resources.** Provision a private, versioned S3 bucket, a private Azure Blob container in a version-enabled storage account, and a private, versioned Cloud Storage bucket. Use canary prefixes and review retention, soft delete, expiration, and teardown for each provider. Set budgets or alerts and document how to stop further charges.
  - **Configure test access and workflows.** Bind the designated GitHub environments to short-lived, least-privilege identities using AWS STS, Microsoft Entra federation, and Google Cloud Workload Identity Federation. Scope access to the test resources and audit workflow dispatch, credential issuance, and teardown.
  - **Run and record live acceptance.** Run read and native write acceptance for all three providers, including allowed and denied identities, wrong resource and prefix refusal, credential renewal, multipart staging and pinned readback, reservation and exact-version or exact-generation cleanup. Compare the engine results with independent provider inventories, confirm cleanup, and retain redacted evidence for each provider.
  - **Existing tooling.** The S3 read canary was added in 2.79.1. Native-write acceptance and manual workflows were added for S3 in 2.83.10–2.83.11, Azure in 2.85.9 and 2.85.20, and GCS in 2.85.18–2.85.19. The AWS CloudFormation template added in 2.85.21 provisions the bucket, GitHub OIDC provider, and roles. See the provider sandbox instructions in [README.md](README.md#https-archive-storage).
