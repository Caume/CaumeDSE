# Caume Data Security Engine (CaumeDSE) version 2.123.0

This is the canonical GitHub-compatible Markdown README. The legacy `README` file is kept as a compatibility pointer for tooling and distribution paths that still expect that filename.

For an applied explanation of the cryptographic and data-security concepts used
by CaumeDSE, see [TUTORIAL.md](TUTORIAL.md).

For tested `curl` examples based on the live verifier fixtures, see
[API_EXAMPLES.md](API_EXAMPLES.md).

For a machine-readable route reference for the stable live-verifier-covered
API surface, see [openapi.yaml](openapi.yaml).

For safe AI-agent and automation patterns, cookbook recipes, and an
operational checklist around the API, see
[AI_USAGE.md](AI_USAGE.md).

For a guarded Python AI-agent workflow sample, see
[samples/ai-agent/](samples/ai-agent/).

For a delegated scoped-token broker sample that keeps CaumeDSE organization
keys out of agent prompts, see
[samples/delegated-token-broker/](samples/delegated-token-broker/).

For an allowlisted, redacting retrieval connector that prepares bounded CSV
snippets for AI context, see
[samples/agent-rag-connector/](samples/agent-rag-connector/).

For a human-in-the-loop document and generated-parser review workspace, see
[samples/review-workspace/](samples/review-workspace/).

For a redacted structured-audit and live-verifier report generator, see
[samples/audit-dashboard/](samples/audit-dashboard/).

For the supported read-only MCP stdio tool surface over safe REST reads, see
[samples/mcp-server/](samples/mcp-server/).

AI agents and MCP clients can discover safe automation capabilities with
`GET /agentCapabilities`, which returns public JSON metadata without requiring
or exposing CaumeDSE credentials.

API responses include an `X-Request-Id` header. When `outputType=json` is
requested and a non-HEAD request fails with common authentication,
authorization, not-found, method, conflict, not-implemented, or server errors,
CaumeDSE returns a JSON envelope:

```json
{
  "error": {
    "code": "authentication_required",
    "message": "Authentication is required.",
    "httpStatus": 401,
    "requestId": "cdse-...",
    "safeForAgent": true
  }
}
```

Use `requestId` to correlate client-side failures with LogsDB response-header
entries and retained verifier artifacts.


## Contents

- [Purpose and Philosophy](#purpose-and-philosophy)
- [Status](#status)
- [Cryptography and Data Security Tutorial](TUTORIAL.md)
- [API Examples](API_EXAMPLES.md)
- [OpenAPI Route Reference](openapi.yaml)
- [AI-Safe API Usage, Cookbook, And Checklist](AI_USAGE.md)
- [AI Agent Capability Manifest](#ai-agent-capability-manifest)
- [AI Agent Sample](samples/ai-agent/)
- [Delegated Token Broker Sample](samples/delegated-token-broker/)
- [Agent RAG Connector Sample](samples/agent-rag-connector/)
- [Secure Document Review Workspace](samples/review-workspace/)
- [Compliance Audit Dashboard](samples/audit-dashboard/)
- [MCP Read-Only Server](samples/mcp-server/)
- [License](#license)
- [Architecture and Functionality](#architecture-and-functionality)
- [REST Resource API Reference](#rest-resource-api-reference)
- [Collaborating](#collaborating)
- [Security Considerations](#security-considerations)


## Purpose and Philosophy



### 1. Purpose


The idea behind CaumeDSE is to provide a free software solution that
allowed the creation of reasonably secure and isolated workspaces to process
and store sensitive data, within uncontrolled environments.

With concepts such as the cloud and bring your own device as well as an
increasing demand for mobile devices, it has become clear that the way in
which companies operate is changing dramatically, and with it, the way in
which we secure information and the infrastructure that supports business
processes.

CaumeDSE has been designed as a service platform that provides security to
data by using free, well known and robust cryptographic software, as well as
open an simple data structures and interfaces to make portability and
extensibility easy.

CaumeDSE is not an end-user solution. It is a service platform for
supporting front end applications.


### 2. Philosophy


CaumeDSE is designed with solid security principles, that take into account
new models of doing business and emerging information technologies.  It also
takes into consideration the increasing number of data privacy regulations.

Trust is essential for security. In fact, it is one of the main reasons why
we put security in place on computer systems: to be able to trust them.  We
aim to provide trust by following these principles:

* Transparency. With free, open source software, you can check for yourself
  what this software does, and know that others can and will do it as well
  to help improving it.

* Portability. With open standards and data structures, you avoid vendor
  lock-ins with closed programs/technologies.  Moreover, by being free and
  open source, this platform can be ported to many environments and modified
  to suit your own needs.  You don't depend on a company being there to
  continue its development.

* Simplicity. We favor simplicity for doing all tasks as much as possible.
  With the adoption of REST, we expect that interaction and development with
  this platform will be easy and straightforward.

* Secure by design. We developed this tool with security as a primary goal.
  That is not to say it is perfect, but its development process has been
  structured to ensure continued improvement in this area, independently of
  other important requirements such as performance and interoperability

* Need to know and use. We restrict as much as possible the access to
  information.  One way that we do it is by not storing encryption keys
  within the software.  This means that each organization (in the scope of
  this software) is responsible of managing keys securely, but it also
  allows them to have full control of who access what.

* Traceability. Logging securely all relevant actions provides good control
  on who did what, when, as well as evidence in case of an incident.

* Thoroughness. We aim to do extensive debugging and security assessments
  before any major release.  This won't eliminate all problems, but should
  limit their number and provide a more stable platform.  We favor stability
  and simplicity over new functionality, since the later can be developed
  easily on top of this platform by other software.

There are some important aspects regarding trust. Achieving trust is
difficult, particularly since we human beings posses a natural bias towards
risk assessment (e.g.  we tend to think that the closer to us things are,
the more secure they are).

No matter how sensitive a particular piece of data is or how much money you
are willing to invest to protect it, in the end, for it to be useful, you
will need to trust someone and/or something.

There are many arguments in favor of hardware based protections, and it is
true that such devices are usually more resistant to certain types of
attacks than software, but you still end trusting the manufacturer of such
products as much as you need to trust the developer of security software.
Also, specialized hardware may offer better performance than software for
some tasks, such as higher resistance against reverse engineering and
internal processing monitoring.

Like there are disadvantages to a software based approach, there are also
some advantages to it.  Transparency is one of them.

Even if your won't be checking the source code yourself, you know that it is
available for many others to take a look at it (so the chances of finding
problems and fixing them may be higher than that of closed hardware
solutions).

Another advantage is portability. Think about some possible scenarios you
may face with new operation models such as the cloud.  An infrastructure
provider in the cloud may not be offering hardware based security solutions,
or you may not be able to install in their premises your preferred hardware
based solution.  But still, if you have some control at some layer of the
environment where data will be stored, transferred or processed, you can
setup your "rules of engagement" there and create a virtual perimeter that
may offer a reasonable level of protection for your data.

In terms of compliance, remember that when you contract external services
and personnel you may share with them some responsibility for protecting
sensitive data and operations, but you cannot share accountability; that
will remain on your side.


## Status


Right now, the software is in a stable release:

- Basic functionality is complete and tested but some features are
      still pending.

- Sample applications added (v1.0.9): a new samples/hsm-db-crypto/
      directory provides four independent client implementations that
      demonstrate the CDSE API as a hybrid HSM / encrypted database /
      general cryptographic command interface:
  - Web (HTML5 + JavaScript SPA with a local CORS proxy)
  - Python 3 CLI (requires: requests)
  - Go CLI (standard library only, no external dependencies)
  - Perl CLI (requires: LWP::UserAgent, HTTP::Request::Common)
      All CLI variants support interactive sessions (credentials entered
      once) and one-shot parameter mode (credentials per call, or via
      environment variables CDSE_SERVER/CDSE_USER_ID/CDSE_ORG_ID/
      CDSE_ORG_KEY/CDSE_STORAGE).  Operations covered: encrypted secret
      storage, encrypted CSV databases (insert/query/update/delete),
      user/org info, and transaction audit log.

- Constant-time comparisons (v1.0.8): all post-decryption string
      and MAC comparisons that could leak information via timing
      (strcmp/strncmp on decrypted values and HMAC results) replaced
      with new cmeStrSafeEq() and cmeMemSafeEq() functions.  Closes
      GitHub issue #5.

- Concurrent multi-user support added (v1.0.7): libmicrohttpd now
      runs a configurable worker-thread pool (default: 4 threads,
      adjustable at build time with --with-max-threads=N).  Shared
      mutable state is protected:
  - SQL result tables (cmeResultMemTable) use thread-local
          storage (__thread) so each worker thread has its own copy.
  - The embedded Perl interpreter used by legacy/debug helper paths is
          serialised with a POSIX mutex (cmePerlMutex); parserScripts
          requests run Perl parser code in child processes.
  - The engine power-status flag is serialised with a second
          mutex (cmePowerMutex).
  - Per-connection start-time and upload-size counters moved
          from static locals to the per-connection info struct.
      A new testThreadSafety() test verifies correct parallel
      SQLite operation across cmeDefaultMaxThreads threads.

- `gen_test_certs.sh` updated to support 7 algorithm presets: rsa2048,
      rsa4096, ecp256, ecp384, ecp521, ed25519, ed448.  Each preset
      automatically pairs the correct hash algorithm and sets the right
      X.509 keyUsage extensions (keyEncipherment for RSA;
      digitalSignature only for EC/EdDSA).  Default preset: ecp384.

- TLS digital certificates regenerated with ECDSA P-384 / SHA-384
      (replacing RSA 4096-bit / SHA-256 from v1.0.5), negotiating
      TLS 1.3 with TLS_AES_256_GCM_SHA384.  Handshake is ~2.4x faster
      than RSA 4096 on the same hardware (30ms vs 71ms).  Server cert
      includes a Subject Alternative Name (SAN) for localhost.

- Column-level HMAC protection is now implemented for "MAC" (HMAC
      of plaintext before encryption) and "MACProtected" (HMAC of
      ciphertext after encryption) column attributes.  These allow
      data-integrity verification independent of the encryption layer.

- `AES-256-GCM` is the default symmetric encryption algorithm as of
      version 1.0.3.  All internal databases (ResourcesDB, RolesDB,
      LogsDB) and encrypted data are created with authenticated
      encryption.  The full test suite passes with 0 decrypt errors
      and 0 runtime errors against fresh GCM databases.

- Default HTTP and HTTPS ports are 8080 and 8443 respectively,
      allowing the engine to run without root privileges on standard
      Linux systems.

- Basic documentation is available.

If you would like to collaborate Please take a look at section VI
(Collaborating).


## License


Caume Data Security Engine (also called CaumeDSE) is released under the GNU
General Public License version 3 by the Copyright holder, with the
additional exemption that compiling, linking, and/or using OpenSSL is
allowed.

The software is Copyright 2010-2026 by Omar Alejandro Herrera Reyna.

Check licensing and copyright details for CaumeDSE and other included
software in the file called COPYING and in the headers of the source code
available for distribution.


## Architecture and Functionality


### 1. Layers


The architecture of CaumeDSE is composed of several layers:

1. API - Web based, RESTful API that handles requests to resources
       using standard HTTP methods (GET, POST, PUT, DELETE, HEAD and
       OPTIONS).  The requests can be received by HTTP (TCP port 8080;
       only in DEBUG mode) or by HTTPS (TCP port 8443).  Libmicrohttpd is
       used as an internal, standalone web server to handle the
       requests, while TLS security is handled by GnuTLS.  Standard
       query parameters and multipart/form-data encoded parameters (for
       POST method) are supported in resource requests.

2. Authentication - Authentication of users and applications is
       handled at the web server level.  Right now, client
       authentication with digital certificates with TLS is supported.
       OAuth authentication is not performed inside CaumeDSE.  OAuth
       deployments must place an external engine manager in front of the
       engine; that manager validates OAuth credentials, creates and
       later removes delegated CaumeDSE organization/user/role/resource
       scopes, and forwards requests to the engine with the delegated
       `userId`, `orgId`, and `orgKey`.

3. Authorization - Authorization is handled internally by CaumeDSE
       with role tables for each user.  Each role table maps each
       available resource type with available HTTP methods (GET, POST,
       PUT,...).  All roles are encrypted with the organization's key
       (see resource hierarchy below).

4. Resource access - CaumeDSE maintains internal index databases
       that map data resources to their location.  All resources and
       index database registers are encrypted with the organization's
       key.  Supported data resources include CSV files, raw-compatible
       file document types and Perl scripts.  File resources in addition
       are split in several parts (CSV files are split in columns and
       each column in different parts of a specific size).

5. Resource protection - The resulting encrypted files are named
       with pseudo random generated hexadecimal strings, and stored in
       their corresponding storage directory (the relation between the
       original files and each encrypted part is maintained in the
       internal index database).  No encryption key is ever stored in an
       internal database, and values in internal databases are salted
       before being encrypted with one salt per register, and a second
       salt per value (salts per register are not encrypted).  Since
       encryption keys are rather handled as passwords, internally these
       keys are processed using PBKDF2 (PKCS5v2.0 with HMAC-SHA256 + a
       counter greater than 1) to generate a temporary key and its
       corresponding initialization vector (iv) that are the ones
       actually being used by the encryption/decryption algorithms.
       This KEY/IV generation mechanism is not compatible anymore with
       the OpenSSL's command line tool (You will need to generate
       manually the keys and iv with this method before you can decrypt
       manually each file and database register with this tool).
       Resource indexes are shuffled when new elements are added (for
       CSV files, columns are reconstructed maintaining the order of
       their registers, but the order in which columns appear changes.
       Scripts should therefore access columns by name and not by their
       position).

       ResourcesDB document indexes also keep deterministic protected
       lookup values for documentId, storageId and orgResourceId.  These
       lookup values are keyed HMACs with field-specific domain
       separation, and are used only to narrow exact-match searches on
       these high-cardinality identifiers.  They do not replace the
       encrypted and MAC-protected register values: matching registers
       are still decrypted and verified before being returned or
       deleted.  Lookup values are intentionally not generated for
       low-cardinality or arbitrary document attributes, preserving the
       protection provided by encrypted values and column shuffling.
       Older databases are migrated with nullable lookup columns, and
       registers without lookup values remain readable through the
       normal protected-value verification path.

6. Resource processing - All data processing including encryption
       and decryption takes place in memory (with a few exceptions, such
       as file uploads that are stored in a specific directory before
       being encrypted, overwritten and deleted).  Internal secure
       databases (data tables organized in rows and columns like CSV
       files) can be processed by Perl scripts in memory, using and
       embedded Perl interpreter.

7. Sessions and multi-threading - CaumeDSE uses stateless REST
       connections.  As of v1.0.7 a configurable number of simultaneous
       users is supported through a libmicrohttpd worker-thread pool
       (default: 4 threads; set at build time with --with-max-threads=N).
       Each thread handles one connection at a time; concurrent
       connections are distributed across the pool.  Shared state
       (Perl interpreter, engine power flag) is protected by POSIX
       mutexes; SQL result tables use thread-local storage so parallel
       requests do not interfere with each other's results.  The
       maximum number of queued connections is 4x the thread-pool size.


### 2. Resource hierarchy


Resources are organized hierarchically using a REST approach. Reading the
uniform resource identifier (URI) within an HTTP request from left to right
will show resources and resource types that USE or CONTAIN the resource or
resource type to the right of it within the hierarchy, until you find the
requested resource at the end (before any parameters).

The resource hierarchy is listed below:

```text
https://{engine}
|-- /organizations
|   `-- /{organization}
|       |-- /users
|       |   `-- /{user}
|       |       |-- /roleTables
|       |       |   `-- /{roleTable}
|       |       |-- /filterWhitelist
|       |       |   `-- /{filterUser}
|       |       `-- /filterBlacklist
|       |           `-- /{filterUser}
|       `-- /storage
|           `-- /{storage}
|               |-- /documentTypes
|               |   `-- /{documentType}
|               |       `-- /documents
|               |           `-- /{document}
|               |               |-- /parserScripts
|               |               |   `-- /{parserScript}
|               |               |-- /content
|               |               |-- /contentRows
|               |               |   `-- /{contentRow}
|               |               `-- /contentColumns
|               |                   `-- /{contentColumn}
|               `-- /dbNames
|                   `-- /{dbName}
|                       `-- /dbTables
|                           `-- /{dbTable}
|                               |-- /tableRows
|                               |   `-- /{tableRow}
|                               `-- /tableColumns
|                                   `-- /{tableColumn}
|-- /engineCommands
|-- /transactions
`-- /favicon.ico
```

Resources (listed within keys, { and }), must be called by their unique
name.  Resource types are not listed within keys and they must be named
exactly as they are listed.

For example, to get the resource representation of user EngineAdmin that is
registered in organization EngineOrg at the CaumeDSE instance in ip address
192.168.1.1, you would do an HTTPS GET request with an URI similar to this:

https://192.168.1.1/organizations/EngineOrg/users/EngineAdmin?userId=EngineAdmin&
orgId=EngineOrg&orgKey=0CDBB9AF76AF43BDB72E095989E612CC

Check section V for access methods, parameters and examples for each
resource/ resourceType requests and their expected results.


### 3. Request parameters


Common parameters to a resource request are passed either via a query string
or as a multipart/form-data encoded body (in the case of POST requests).

There are 3 types of parameters

- Authorizations & Encryption parameters
- Resource attribute parameters (to match or update)
- Optional parameters

#### 3.1 Authorizations & Encryption parameters


These parameters are required in every request to decrypt resource indexes
roles and resources, and allows the system to verify if the request is
authorized (note that authentication takes place before any authorization
and decryption).

userId

    Specifies the {user} to verify authorization (note that this same
    user is authenticated previously).  The user referred to by userId
    must be a resource of the organization defined within orgId.
orgId

    Specifies the {organization} to verify authorization and perform
    resource operations.  This parameter does no need to match the
    organization defined in the URI.  For example, a user with the right
    privileges can create a new organization (defined in the URI) with a
    POST request, but still authenticate and be authorized using the
    userId and orgId parameters.
orgKey

    Specifies the organization key that is used to decrypt resources and
    internal database values.  Every resource registered within the same
    organization are encrypted with the same key (although with
    different salt and initialization vector).  This includes users, and
    is the reason why authentication is a separate process.

#### 3.2 Resource attribute parameters (to match or update)


These parameters, allow you to specify matching registers (exact matches
only), if prepended with an underscore (_) and combined with methods such as
GET, HEAD, PUT or DELETE, or to update resource values in POST and PUT
methods if prepended with an asterisk (*).

For example, a request using a PUT method to update all user resources
(resource type users) whose resourceInfo value is 'new', by setting their
certificate value to 'undefined' you would use a PUT request that would look
similar to this one:

https://192.168.1.1/organizations/EngineOrg/users?userId=EngineAdmin&
orgId=EngineOrg&orgKey=0CDBB9AF76AF43BDB72E095989E612CC&_resourceInfo=new&
*certificate=undefined

Attribute parameters could be considered resources contained by the
corresponding resource or resource type where they are being used.  As such,
they may be included in the resource hierarchy in the future to provide a
consistent and alternative form to be accessed.  Unfortunately, managing
every attribute as a resource also means more requests to perform a simple
function (e.g.  Suppose you have a resource with 5 attributes, you can
create the resource and update all 5 attributes in a single request if you
use attribute parameters, but if you manage attributes as resources
contained by the main resource, it would take 6 requests to create the
resource and each of its attributes)

To check which attribute parameters are supported by each resource and
resource type refer to section V (REST (Resource) API reference).

#### `userId`

    Resources/ResourceTypes: ANY

    Prefixes: match (_) only.For POST/PUT updates the value is always
    taken from the URI

    When used with _ matches against the userId attribute of a resource.
    This attribute contains the last user to modify (e.g.  with PUT) the
    resource, or the user who created the resource (with POST) if it has
    not been modified.

    For other uses check: 3.1 Authorizations & Encryption parameters

#### `orgId`

    Resources/ResourceTypes: ANY

    Prefixes: match (_) only.For POST/PUT updates the value is always
    taken from the URI

    When used with _ matches against the orgId attribute of a resource.
    This attribute contains the orgId corresponding to the last user to
    modify (e.g.  with PUT) the resource or to the user who created the
    resource (with POST) if it has not been modified.

    For other uses check: 3.1 Authorizations & Encryption parameters

#### `resourceInfo`

    Resources/ResourceTypes: organizations, {organization}, users,
    {user}, storage {storage}, documents, {document}

    Prefixes: match (_) and update (*).

    Contains general information regarding the resource.

#### `certificate`

    Resources/ResourceTypes: organizations, {organization}, users,
    {user}

    Prefixes: match (_) and update (*).

    Stores digital certificate information related to the resource. Note
    that CaumeDSE does not use this information in any way for
    authentication.  Organizations can store any string here (PEM
    certificates, certificate issuer, certificate hash,...).

#### `publicKey`

    Resources/ResourceTypes: organizations, {organization}, users, {user}

    Prefixes: match (_) and update (*).

    Stores public key information related to the resource. Note that
    CaumeDSE does not use this information in any way for
    authentication.  Organizations can store any string here (PEM public
    keys, public key file names, public key hash,...).

#### `userResourceId`

    Resources/ResourceTypes: users

    Prefixes: match (_) only. For POST ({user}), this attribute is taken
    from the URI.

    Stores the identifier of a {user} resource.

#### `orgResourceId`

    Resources/ResourceTypes: organizations, transactions

    Prefixes: match (_) only. For POST ({organization}) this attribute
    is taken from the URI.

    Stores the identifier of an {organization} resource. For
    transactions, if the user was correctly authenticated, then this
    value will be protected (indicated by the 'authenticated'
    parameter).  For ResourcesDB document registers, exact-match
    queries may use the protected orgResourceIdLookup index as a
    candidate filter before normal protected-value verification.

#### `basicAuthPwdHash`

    Resources/ResourceTypes: users, {user}

    Prefixes: match (_) and update (*).

    Deprecated legacy user metadata. CaumeDSE has no HTTP Basic
    authentication handler. Use the literal undefined for
    *basicAuthPwdHash when creating a user, as the current POST contract
    requires the field. Avoid new uses of the update and match parameters.
    Treat existing values as sensitive and keep passwords and password
    hashes out of this field.

For password-based sign-in, handle authentication in an external engine
manager and use the [delegated scope model](#oauth-deployments). The manager
keeps its credentials outside CaumeDSE and forwards authenticated requests
over HTTPS with the delegated CaumeDSE client certificate and the regular
`userId`, `orgId`, and `orgKey` parameters.

#### `oauthConsumerKey`

    Resources/ResourceTypes: users, {user}

    Prefixes: match (_) and update (*).

    OAuth is delegated to an external engine manager.  This attribute is
    available for manager-owned metadata but is not used by CaumeDSE for
    internal OAuth token validation.

#### `oauthConsumerSecret`

    Resources/ResourceTypes: users, {user}

    Prefixes: match (_) and update (*).

    OAuth is delegated to an external engine manager.  This attribute is
    available for manager-owned metadata but is not used by CaumeDSE for
    internal OAuth token validation.

#### `columnFile`

    Resources/ResourceTypes: documents, {document}

    Prefixes: match (_) only. For POST/PUT this attribute is calculated
    by CaumeDSE.

    Stores the name (hexadecimal string generated randomly) that
    contains the encrypted content for the corresponding partId and
    columnId.

#### `documentId`

    Resources/ResourceTypes: documents

    Prefixes: match (_) only. For POST ({document}) this attribute is
    taken from the URI.

    Stores the identifier of a {document} resource.
    For ResourcesDB document registers, exact-match queries may use the
    protected documentIdLookup index as a candidate filter before normal
    protected-value verification.

#### `storageId`

    Resources/ResourceTypes: storage

    Prefixes: match (_) only. For POST ({storage}) this attribute is
    taken from the URI.

    Stores the identifier of a {storage} resource.
    For ResourcesDB document registers, exact-match queries may use the
    protected storageIdLookup index as a candidate filter before normal
    protected-value verification.

#### `partHash`

    Resources/ResourceTypes: documents, {document}

    Prefixes: match (_) only. For POST/PUT this attribute is calculated
    by CaumeDSE.

    Stores the hash of the encrypted content in the corresponding
    columnFile.

#### `totalParts`

    Resources/ResourceTypes: documents, {document}

    Prefixes: match (_) only. For POST/PUT this attribute is calculated
    by CaumeDSE.

    Stores the number of encrypted parts in which the original file was
    divided.  For CSV files, this refers to the number of parts in which
    every column was divided if you want to know the number of files
    that contain pieces of a CSV files, just do (number of
    columns)*totalParts.  The highest number in columnId is the number
    of columns that a CSV resource has.

partId
    Resources/ResourceTypes: documents, {document}

    Prefixes: match (_) only. For POST/PUT this attribute is calculated
    by CaumeDSE.

    Stores the sequential id for the part for the corresponding columnId.

#### `lastModified`

    Resources/ResourceTypes: documents, {document}

    Prefixes: match (_) only. For POST/PUT this attribute is calculated
    by CaumeDSE.

    Stores the Unix time (epoch) corresponding to the last time that the
    resource was updated (PUT), or to the time it was created (POST) if
    it has not been updated yet.

#### `columnId`

    Resources/ResourceTypes: documents, {document}

    Prefixes: match (_) only. For POST/PUT this attribute is calculated
    by CaumeDSE.

    Stores the column id corresponding to the column File. for document
    types different from CSV files (e.g.  raw files), this value is
    always 1 (i.e.  they consist of a single column).

#### `location`

    Resources/ResourceTypes: storage, {storage}

    Prefixes: match (_) and update (*).

    Stores information related to the location of the {storage}
    resource.  You can store any text string here, it is not used by
    CaumeDSE.

#### `type`

    Resources/ResourceTypes: storage, {storage}

    Prefixes: match (_) and update (*).

    Use `local` for regular filesystem storage. The opt-in
    `https-archive` type enables [HTTPS archive storage](#https-archive-storage).

#### `accessPath`

    Resources/ResourceTypes: storage, {storage}

    Prefixes: match (_) and update (*).

    For local storage this is a filesystem directory. For `https-archive`
    it must match the exact HTTPS, S3, Azure Blob, or Google Cloud Storage
    prefix in the server configuration.

#### `accessUser`

    Resources/ResourceTypes: storage, {storage}

    Prefixes: match (_) and update (*).

    This field stores metadata. Archive origins use server-managed TLS or
    cloud credentials.

#### `accessPassword`

    Resources/ResourceTypes: storage, {storage}

    Prefixes: match (_) and update (*).

    This field stores metadata. Keep upstream credentials in the
    server's TLS configuration.

#### HTTPS archive storage

Build with `./configure --enable-HTTPS-STORAGE` and libcurl 7.85 or newer
with TLS and asynchronous DNS support. The default build uses the existing
local provider. The archive profile serves `GET` and `HEAD` for
`/organizations/{organization}/storage/{storage}/documentTypes/file.raw/documents/{document}/content`.
It requires the normal client certificate, organization key, and content
permissions. Supply `userId`, `orgId`, and `orgKey` as for local reads.

For an HTTPS origin, register a dedicated local storage and upload the RAW
documents while it is local. Copy each encrypted part to the origin under its
existing hexadecimal filename. Retain the protected document registrations
in the local ResourcesDB. After verifying the copy, change the storage type
to `https-archive` and set `accessPath` to the exact HTTPS prefix, including
its final `/`. Archive scopes are read-only by default.

Native cloud mutation commands require an exclusive object prefix. An
identical, parent, or child prefix in another native cloud scope causes a
`409` before the command writes to the archive ledger or contacts the
provider. Test account setup and live provider acceptance are tracked in
[TODO #162](TODO.md).

For a single HTTPS origin scope, set the following environment variables.

| Server setting | Purpose |
|---|---|
| `CDSE_HTTPS_STORAGE_ORG` | Exact permitted organization resource ID |
| `CDSE_HTTPS_STORAGE_ID` | Exact permitted storage ID within that organization |
| `CDSE_HTTPS_STORAGE_BASE_URL` | Trusted HTTPS prefix for the encrypted parts |
| `CDSE_HTTPS_STORAGE_CA_FILE` | Optional PEM CA bundle for the origin. The system trust store is used by default. |
| `CDSE_HTTPS_STORAGE_CLIENT_CERT`, `CDSE_HTTPS_STORAGE_CLIENT_KEY` | Optional paired PEM paths for origin mutual TLS. Keep the key private. |
| `CDSE_HTTPS_STORAGE_WRITE` | Set to `1` to allow RAW writes and deletion for this scope on a compatible origin. |

For multiple HTTPS scopes or any cloud scope, set
`CDSE_HTTPS_STORAGE_SCOPES_FILE` to the absolute,
canonical path of a service-owned `0600` regular file in a service-owned
`0700` directory. The file must have a link count of one. Leave the single-scope
variables above unset. Each tab-separated HTTPS row contains the organization ID,
storage ID, HTTPS prefix ending in `/`, CA bundle path, client certificate
path, and client key path. Leave the CA field empty for system trust. Leave
both client credential fields empty when the origin does not require mutual
TLS. Use absolute paths for TLS files. Add the literal seventh field `write`
to enable RAW writes and deletion for that row.

```bash
printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
    'ExampleOrg' 'ColdArchive' 'https://cold.example.net/parts/' \
    '/etc/cdse/archive-cold-ca.pem' '/etc/cdse/archive-cold-client.pem' '/etc/cdse/archive-cold-client.key' \
    'ExampleOrg' 'AuditArchive' 'https://audit.example.net/parts/' '' '' ''
```

Limit the file to 64 unique organization and storage pairs and 128 KiB.
Use LF line endings and omit headers and blank lines. Restart the engine
after editing the file. An invalid manifest or mixed configuration disables
archive reads. Each read uses only the scope matching the organization ID,
storage ID, and the exact registered `accessPath`.

The client verifies both the certificate chain and hostname and disables
proxies and redirects. A document can contain up to 256 parts. Each part is
limited to 16 KiB of ciphertext and five seconds, with a shared ten-second
deadline for reconstruction. The engine validates the complete protected
part inventory in the requested scope and verifies each part's MAC before
decrypting it in order. GET stages at most 1,024,000 bytes in the private
response directory and sends the file only after every part passes. HEAD
checks every part without creating a plaintext file. Missing, duplicate,
invalid, unavailable, or oversized parts cause `503` without document content.
[libcurl TLS verification](https://curl.se/libcurl/c/CURLOPT_SSL_VERIFYHOST.html)

##### Additional archive document types

The `content` route supports GET and HEAD for legacy `file.csv` ColumnFile
documents and the engine's RAW-compatible file types, including text, JSON,
PDF, images, and binary files. Register and verify these documents in local
storage before copying their sealed parts and switching the registration to
the HTTPS archive. Keep the part filenames and the protected catalog rows.

Archived CSV returns `text/csv` with columns in registration order. Supply
`outputType=csv` or omit it. The engine validates the complete column and
part inventory, checks each image against its registered MAC, and
reconstructs the table in memory. HEAD verifies the same content without
creating a plaintext file. CSV reads require SQLite deserialization support
and allow up to 256 ColumnFiles, 2 MiB per file, 16 MiB total, and 30 seconds
for downloading and authenticating the images.
RAW-compatible reads use the RAW limits above.

Writes and published deletion apply to `file.raw`. Other supported content
types return `405` for mutations. Parser scripts and context-bound
`file.csv.cdse-v2` content return `415` on this archive route.

##### Read-only Amazon S3 archives

Build with `--enable-HTTPS-STORAGE` and use libcurl 8.5 or newer for its S3
Signature Version 4 support. Use a general-purpose bucket on the regional
`amazonaws.com` endpoint and a dedicated object prefix. An S3 scope uses a
tab-separated row in `CDSE_HTTPS_STORAGE_SCOPES_FILE` with seven fields in
this order.

```bash
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    'ExampleOrg' 'ColdArchive' 's3://example-cold-archive/caumedse/cold/' \
    'us-west-2' '123456789012' '/run/cdse-s3/cold.tsv' 's3'
```

The fields identify the organization, storage, S3 prefix, region, expected
bucket owner's 12-digit AWS account ID, credential file, and provider `s3`.
HTTPS and S3 rows can share a manifest, with one row per organization and
storage pair. Bucket names must be lowercase DNS labels without dots. The
prefix must end in `/` and use nonempty segments of letters, digits,
underscores, or hyphens. Keep the registered `accessPath` equal to this
exact `s3://` prefix and use the `https-archive` storage type.

Use a dedicated IAM role or session with `s3:GetObject` on the configured
bucket and prefix. Have the deployment's workload identity or credential
process obtain short-lived STS credentials and publish a single tab-separated
line containing the access key ID, secret access key, and session token.
Use an absolute canonical path to a service-owned `0600` file in a
service-owned `0700` directory. Limit the file to 16 KiB. Refresh credentials
before expiry by writing a private replacement file and atomically renaming
it over the configured path. CaumeDSE reads the file for each object request and does
not need a restart for rotation. Keep credentials out of storage metadata.

Copy the locally registered sealed parts to the prefix with a provisioning
identity and preserve their names. Cut over using the storage update and
GET/HEAD checks below. CaumeDSE signs the exact regional request and includes
the expected bucket owner. It verifies TLS and the registered MAC for each
part. Missing, expired, or refused credentials and mismatched registrations
cause the read to fail. Document uploads and deletion return `405` for S3.
[AWS GetObject ownership and permissions](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)

###### Pin staged S3 object versions

Use a versioned bucket and retain a local copy of every sealed part in the
scope. After staging the parts, use the receipt helper with AWS CLI v2 and
an identity authorized for `s3:GetObject` and `s3:GetObjectVersion` under
that prefix. The helper checks the expected account and retrieves the
current object, compares its exact bytes with the local sealed part, then
rechecks the returned version by ID. This also recovers a version receipt
after losing the staging upload response. The helper only reads S3. It
publishes a new receipt file after confirming every part.
[S3 version-specific GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)

```bash
python3 samples/s3-archive/confirm_s3_receipts.py \
    --organization ExampleOrg --storage ColdArchive \
    --prefix s3://example-cold-archive/caumedse/cold/ --region us-west-2 \
    --owner 123456789012 --sealed-dir /srv/cdse/staged-cold \
    --output /var/lib/cdse-s3/cold-versions.tsv
```

Keep the output at an absolute canonical path with mode `0600` in a
service-owned `0700` directory. To survive host restarts, choose a durable
directory and back up the receipts alongside the archive configuration and
catalog. Keep the ordinary first six fields of the S3 manifest row, then
set field seven to `s3-pinned` and field eight to the receipt path. Restart
the engine after changing the manifest or its receipt file.

The file records the exact scope on its first line and up to 4,096 sorted
part-name and version pairs, within 256 KiB. It contains no credentials.
Pinned GET and HEAD require a receipt for every part, check the returned
version ID, and verify the registered part MAC. Missing receipts or versions
fail the read. Changing the current version does not change which bytes the
engine requests. Keep pinned versions out of expiry or deletion policies.
Ordinary `s3` scopes keep their current-version behavior. Archive writes
and cleanup for S3 remain disabled.

###### Record S3 receipts in ResourcesDB

Use `--catalog` instead of `--output` to keep a verified receipt batch in
the live archive catalog's `ResourcesDB`. Supply a 32-character lowercase
hexadecimal operation key and run the provisioner as the engine service
user. The catalog must already exist in its private directory.

```bash
python3 samples/s3-archive/confirm_s3_receipts.py \
    --organization ExampleOrg --storage ColdArchive \
    --prefix s3://example-cold-archive/caumedse/cold/ --region us-west-2 \
    --owner 123456789012 --sealed-dir /srv/cdse/staged-cold \
    --catalog /var/lib/cdse/ResourcesDB --operation "$ARCHIVE_OPERATION"
```

The provisioner commits one complete batch after confirming all the parts.
Each receipt records the object name within the scope, its verified version
ID, and the SHA-256 digest of the sealed bytes. An exact retry under the
same operation key checks the local inventory and returns the committed
batch even if the current object version changed. A changed inventory or
changed bytes require a new operation key. An interrupted verification
leaves the catalog without that batch.

To select the batch, set field seven of the S3 manifest row to `s3-catalog`
and field eight to the operation key, then restart the engine. Include
every part registered in the scope in the batch. GET and HEAD confirm the
pinned version, verify the recorded SHA-256 digest, and apply the existing
part MAC check. The receipt batch does not create document registrations.
Keep ResourcesDB and the pinned versions in the same recovery plan.

###### Run the S3 sandbox acceptance test

Use an archive-enabled DEBUG build with `CaumeDSE-debug-tests` and
`reprotect-fixture` built, a recent AWS CLI v2, and a dedicated versioned
general-purpose sandbox bucket in the commercial AWS partition. Configure
the CLI with a sandbox provisioning identity. It needs
`s3:GetBucketVersioning` on the bucket, `s3:PutObject` and
`s3:DeleteObjectVersion` under `caumedse-acceptance/*`, and `sts:AssumeRole`
on the sandbox read role. The read role must trust that identity and allow
`s3:GetObject` under `caumedse-acceptance/*`. The test narrows each temporary
session to its randomly assigned run prefix. Allow SSE-S3 for the canary
objects so the read session can use S3 permissions alone.
[AWS STS session policies](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html)

Run from the DEBUG build directory. Substitute your sandbox profile and
resources in this example.

```bash
AWS_PROFILE=cdse-sandbox \
CDSE_TEST_S3_SANDBOX=1 \
CDSE_TEST_S3_BUCKET=example-cdse-sandbox \
CDSE_TEST_S3_REGION=us-west-2 \
CDSE_TEST_S3_OWNER=123456789012 \
CDSE_TEST_S3_READ_ROLE_ARN=arn:aws:iam::123456789012:role/cdse-sandbox-reader \
python3 /path/to/source/TEST/test_https_archive.py -v HTTPSArchiveTests.test_s3_aws_sandbox
```

The test launches an isolated DEBUG engine, creates a multipart fixture,
and uploads its sealed parts with create-only requests. It verifies GET
and HEAD, refusal with an explicitly denied STS session, recovery after
atomically rotating to fresh credentials, and refusal for a wrong owner or
prefix. Cleanup deletes only the exact object versions returned by the
uploads. If a transfer loses its upload receipt or the run is interrupted,
inspect the test run prefix for leftover object versions. A lifecycle rule
for that dedicated sandbox prefix can expire abandoned test objects and
versions. The ordinary archive test suite skips this case until explicitly
enabled.
[AWS conditional uploads](https://docs.aws.amazon.com/cli/latest/reference/s3api/put-object.html)

For native write lifecycle acceptance, use the same sandbox bucket and
profile with `CDSE_TEST_S3_WRITE_SANDBOX=1` and
`CDSE_TEST_S3_WRITE_ROLE_ARN=arn:aws:iam::123456789012:role/cdse-sandbox-writer`.
Run `HTTPSArchiveTests.test_s3_aws_write_sandbox` instead of the read test
in the command above. The provisioning profile needs bucket versioning,
version listing under `caumedse-acceptance/*`, exact-version delete for
test teardown, and permission to assume the write role. The write role
needs `s3:GetBucketVersioning`, prefix-scoped `s3:ListBucketVersions`,
and `s3:GetObject`, `s3:GetObjectVersion`, `s3:PutObject`, and
`s3:DeleteObjectVersion` under the acceptance prefix. The temporary
session policy restricts that role to the individual run prefix.

The test opts the isolated DEBUG executable into one randomly generated
`caumedse-acceptance/<run-id>/` scope. It runs native conditional staging,
version-pinned publication and readback, delete intent and reservation,
and exact-version cleanup after restart. It compares catalog receipts
with AWS version listings and checks that reservation markers survive
engine cleanup. Test teardown removes the remaining exact versions from
the run prefix, including reservation markers.
[S3 version listing permissions](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectVersions.html)

To run the same write test through GitHub Actions, configure the
`aws-s3-sandbox` environment with deployment access limited to `master`
and protection rules appropriate for the sandbox. Set environment
variables `CDSE_TEST_S3_BUCKET`, `CDSE_TEST_S3_REGION`,
`CDSE_TEST_S3_OWNER`, `CDSE_TEST_S3_WRITE_ROLE_ARN`, and
`CDSE_TEST_S3_PROVISION_ROLE_ARN`. The provisioning role must belong to
the sandbox account and trust GitHub OIDC with audience `sts.amazonaws.com`
and the exact repository and environment subject. For CaumeDSE's legacy
subject format, use `repo:Caume/CaumeDSE:environment:aws-s3-sandbox`.
For immutable subject claims, use the corresponding owner and repository
IDs. Give the provisioning role the sandbox permissions listed above and
configure the write role to trust it.

To provision a fresh AWS write sandbox, use
`TEST/aws-s3-sandbox.yml` in the designated sandbox account. The account
must already have an IAM OIDC provider for
`https://token.actions.githubusercontent.com` with `sts.amazonaws.com` in
its audience list. Use a provisioning profile with permission to create the
stack's S3 and IAM resources. The deploy command creates a versioned private
bucket and both workflow roles.

```bash
aws --profile cdse-sandbox-admin --region us-west-2 cloudformation deploy \
  --template-file TEST/aws-s3-sandbox.yml --stack-name caumedse-s3-sandbox \
  --capabilities CAPABILITY_IAM
aws --profile cdse-sandbox-admin --region us-west-2 cloudformation describe-stacks \
  --stack-name caumedse-s3-sandbox --query 'Stacks[0].Outputs'
```

If the repository uses immutable OIDC subject claims, pass
`--parameter-overrides GitHubOidcSubject=repo:Caume@OWNER_ID/CaumeDSE@REPO_ID:environment:aws-s3-sandbox`
with the actual IDs. Map the stack outputs into the GitHub environment:

| Stack output | GitHub environment variable |
|---|---|
| `SandboxBucketName` | `CDSE_TEST_S3_BUCKET` |
| `SandboxRegion` | `CDSE_TEST_S3_REGION` |
| `SandboxAccountId` | `CDSE_TEST_S3_OWNER` |
| `SandboxWriteRoleArn` | `CDSE_TEST_S3_WRITE_ROLE_ARN` |
| `SandboxProvisionRoleArn` | `CDSE_TEST_S3_PROVISION_ROLE_ARN` |

Keep GitHub environment deployments limited to `master`, because the
environment OIDC subject identifies the environment rather than a branch.
[AWS CloudFormation deploy](https://docs.aws.amazon.com/cli/latest/reference/cloudformation/deploy.html)

Dispatch **S3 Sandbox Write Acceptance** on `master`. The workflow builds
the DEBUG engine, obtains short-lived provisioning credentials through
OIDC, then runs the opt-in native S3 write test. The test logs the random
run prefix for inspection if workflow interruption prevents teardown.
[GitHub Actions OIDC in AWS](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws)

###### S3 write and recovery contract for #161

The DEBUG loopback fixture exercises engine-managed upload receipts. The
engine commits the archive operation, sealed parts, digests, and scope-bound
ownership tags before sending its first conditional PUT. It commits each
verified version independently. A restart can resume the remaining parts
and recover a lost PUT response by comparing the current and exact versions
with the staged bytes and ownership tag.

The DEBUG-only `s3-managed` scope supports a loopback TLS origin or an
explicit AWS acceptance scope. The latter requires
`CDSE_DEBUG_TEST_S3_AWS_SCOPE` to match the full configured `s3://` address
under `caumedse-acceptance/<run-id>/`. `--publish-s3-upload` rechecks the expected catalog revision,
part MACs, and exact S3 versions against the staged receipts. It commits the
document registration, all version pins, and the success receipt in one
transaction. GET and HEAD use those pins and verify the sealed digests.
Replacements keep the previous registration visible until commit and retain
its pins for readers already using it. Exact retries reuse the committed
result. Public S3 archive write routes remain disabled.

The same DEBUG scope supports `--cancel-s3-upload` for an unpublished
operation. It commits cancellation intent before contacting the origin and
records each verified data version and ETag before conditionally installing
an authenticated reservation marker. After a restart it can verify and
adopt a current marker whose response was lost. The command returns
`202` once every part has a confirmed current marker.

`--cleanup-s3-upload` completes that cancellation in the DEBUG
scope. It verifies the recorded current markers, then checks the exact
version, ETag, ownership tag, and sealed bytes of each recorded data object
before sending a version-specific DELETE. Cleanup confirms absence through
an authenticated exact-version GET with a `NoSuchVersion` response or,
after an ambiguous read, a signed `ListObjectVersions` traversal for the
exact key and version. The listing uses the configured bucket owner and
requires `s3:ListBucketVersions` permission. A matching version or delete
marker, a denied or malformed listing, or a listing that exceeds eight
pages of at most 32 entries leaves the operation pending. This lets a retry
recover a lost DELETE response while preserving other versions.
Successful cleanup records `204`, clears the local staged ciphertext, and
retains the reservations and retired names. A new upload can then use
the document ID with fresh part names.

`--stage-s3-delete PRIVATE_DIRECTORY ORG STORAGE S3_PREFIX DOCUMENT OPERATION`
records a published RAW archive deletion in the DEBUG scope.
It checks exclusive catalog references, verifies the published versions
against the sealed digests, upload ownership metadata, and protected part
MACs, and records the exact versions and ETags. The delete intent and cleanup
inventory commit in the same transaction that hides the document. A failed
check leaves the registration readable. The command returns `202` on
acceptance and on an exact retry after restart. Pending deletion keeps the
document slot reserved. Published version pins and S3 objects are retained
for readers that started before the commit.

`--reserve-s3-delete` takes the same arguments and uses the committed
delete intent. It verifies the current object against the recorded version,
ETag, upload tag, and sealed bytes before installing a marker with
`If-Match`. It binds each marker to the delete operation and recorded data
version and ETag. After a lost response, it can authenticate the current
marker and save its version without another PUT. Missing or foreign
current objects leave the operation pending. The command returns `202`
when all marker receipts are confirmed. The published versions remain
available to existing readers until cleanup.
[S3 conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html)

`--cleanup-s3-delete` takes the same arguments. It acquires an exclusive
lock on the DEBUG instance's data directory before deleting any S3
versions. Managed S3 GET and HEAD hold a shared lock from catalog lookup
through materialization or verification, so cleanup returns `503` while
those requests use S3. It checks for live catalog references and verifies
every reservation before deleting the exact recorded data versions.
Cleanup confirms absence and returns `204` after recording completion.
An exact retry can reconcile a lost DELETE response or replay completion.
The command retains reservation markers and historical receipts, clears
the staged ciphertext, and releases the document slot for reuse with
fresh part names.

The DEBUG S3 mutation commands require a fresh, SigV4-signed
`GetBucketVersioning` response with the configured expected bucket owner
and a status of `Enabled` before starting or resuming work. The identity
needs `s3:GetBucketVersioning` on the bucket. A suspended, unversioned,
inaccessible, or malformed response returns `503` before changing the
catalog or issuing object operations. GET, HEAD, and replay of committed
local receipts continue to work without this permission.
[S3 GetBucketVersioning](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketVersioning.html)

The following contract defines the S3 write lifecycle. S3 archive
routes currently serve only GET and HEAD. The planned write option applies
to RAW archives in dedicated general-purpose buckets with versioning
enabled. Reuse the `archiveAction` and `Idempotency-Key` semantics from the
HTTPS archive. Keep existing S3 registrations readable and require a
verified version import before they participate in native S3 cleanup.

**Scope and durable state**

- Bind one writer to an organization, storage ID, expected AWS account,
  bucket, region, and dedicated prefix. Use the expected-owner header on
  every S3 operation. Require the live bucket configuration to report
  versioning `Enabled` when admitting writes. Suspend the scope on a
  versioning or ownership change. Use short-lived credentials with scoped
  `GetObject`, `GetObjectVersion`, `PutObject`, and `DeleteObjectVersion`
  access as needed, along with `GetBucketVersioning` for the preflight.
- Require conditional writes under the dedicated prefix. Exclude other
  writers, bare-key deletion, version expiry under the managed prefix, and
  changes to bucket versioning while the scope is active. The engine must
  never remove or expire a name reservation. Keep the catalog and operation
  ledger in the same recovery domain. After restoring an older snapshot,
  freeze mutations until the catalog and object versions are reconciled
  against the latest trusted operation receipts. Keep the scope frozen
  when that state cannot be established.
- Before contacting S3, commit the operation identity, prior catalog
  revision, fresh part names, sealed bytes and their digests to the
  operation ledger. Use the same bytes and names on every replay. Store
  data and reservation version IDs durably with their bucket, key and
  ownership evidence. Treat version IDs as opaque, bounded strings and
  encode them as query values when signing version-specific requests.
[S3 versioning](https://docs.aws.amazon.com/AmazonS3/latest/userguide/versioning-workflows.html)
[Enforcing conditional S3 writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes-enforce.html)

**Create and replace**

1. Send one create-only `PutObject` per sealed part with `If-None-Match: *`.
   Sign the request with the payload digest and a provider metadata value
   authenticated by the engine and bound to the operation, key, and sealed
   digest. Require HTTP `200` and a non-null version ID for an acknowledged
   upload. Reuse the existing per-document and transfer limits.
2. A lost response or `412` requires a bounded read of the current version.
   Adopt a version only after checking its ownership metadata and comparing
   its bytes against the staged ciphertext. When no object is confirmed,
   retry the same conditional upload with the same operation. A `409` or
   transient origin failure leaves the operation pending. If the key
   contains a foreign version or a cancellation reservation, block
   publication and preserve the object. An authorization failure never
   establishes absence.
3. Confirm every exact version with `GetObject?versionId=…` and compare its
   bytes and ownership metadata before publishing. An ETag is an opaque
   S3 concurrency validator. The sealed digest and part MAC provide
   integrity. In one catalog transaction, compare the expected old revision,
   publish all version-pinned parts and record the success receipt. Readers
   of a replacement keep the old registration until that transaction
   commits. Keep superseded versions available to in-flight readers and
   retain them until a reconciled cleanup procedure can prove they have no
   readers, catalog references, or backup retention requirements.
[S3 conditional write responses](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html)
[S3 GetObject version and owner checks](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)

**Cancel and delete**

1. Serialize cancellation with publication and persist the cleanup intent.
   For a published delete, verify exclusive catalog references, each pinned
   version, and each protected part MAC before atomically hiding the
   document and recording the cleanup inventory. Failed prechecks leave
   the published document visible.
2. Reserve each used key permanently with a small, authenticated marker
   object that identifies the retired operation and key. Attempt a
   create-only marker for an unconfirmed upload. If a matching data object
   won the race, read and verify it, persist its exact version and ETag,
   then install the marker with `PutObject` and `If-Match` using that ETag.
   A lost marker response or a precondition conflict requires inspecting
   the current object again. Adopt only the exact authenticated marker,
   or retry against the verified owned data. Preserve foreign objects and
   keep the operation pending on unresolved conflicts.
3. Confirm and persist the current marker version before deleting any data
   version. Delete only the exact recorded data versions using `versionId`.
   After a lost response, confirm absence of that exact version through an
   authenticated check. If the version-specific response is ambiguous, use
   a recovery identity with prefix-scoped `ListBucketVersions` and compare
   exact keys and version IDs across the complete bounded listing. An
   incomplete listing, permission failure, or unexpected version keeps
   cleanup pending. Preserve the current marker across retries, restores,
   and retention jobs. S3 accepts create-only uploads after a delete
   marker, so a bare-key DELETE cannot supply the durable reservation.
4. Record completion only after every retired data version is gone and each
   reservation remains current. Return `204` for completed cancellation or
   deletion and replay the receipt on exact retries. The same document ID
   may be recreated with fresh part names. Retired names remain reserved.
   Keep inspected conflicts and incomplete operations recoverable under the
   same key. Never remove unrelated versions during reconciliation.
[S3 conditional write and delete-marker behavior](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html)
[S3 version-specific deletion](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObject.html)
[S3 version listing and permissions](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectVersions.html)

**Acceptance before enabling writes**

| Scenario | Required result |
|---|---|
| Multipart create and replace | GET returns exact bytes. HEAD verifies every part. A reader started before replacement can finish using the previous versions. |
| Crash or lost PUT receipt | Restart uses the same key and ciphertext, adopts only the verified version, and publishes one complete registration. A changed action or payload under the same key returns `409`. |
| Cancel with a delayed PUT | Exercise both orders of the reservation and the upload. The marker remains current and cleanup removes only the previously owned data version. |
| Crash after reservation or a lost DELETE receipt | Restart confirms the owned marker and removes or confirms absence of each recorded version. Repeating cleanup returns its recorded result. |
| Wrong account, prefix, version, or credentials | No successful mutation or publication. Existing visible content remains intact on failed prechecks. Conflicts preserve unrelated versions. |
| Scope changes or competing writes | Reject shared or overlapping write prefixes. Preserve the current registration during competing replacements and verify refetch after credential rotation. Freeze writes on an older ledger restore until reconciliation succeeds. |

Run the fault cases against a loopback TLS fixture and a dedicated AWS
sandbox. Include restart boundaries after each durable receipt and test
AWS conditional requests, version encoding and IAM policy in the sandbox.

##### Read-only Azure Blob archives

Build with `--enable-HTTPS-STORAGE`. The engine reads blobs from the Azure
public cloud endpoint `account.blob.core.windows.net`. Add a tab-separated
scope row with the organization, storage, `azblob://account/container/prefix/`,
two empty fields, an absolute token-file path, and the marker `azure`.

```bash
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    'ExampleOrg' 'ColdArchive' 'azblob://examplearchive/cold-blobs/caumedse/cold/' \
    '' '' '/run/cdse-azure/cold.token' 'azure'
```

Use the `https-archive` storage type with the exact `azblob://` prefix as
`accessPath`. Account names use lowercase letters and digits. Container
names use lowercase letters, digits, and single internal hyphens. The
prefix must end in `/` and use nonempty segments of letters, digits,
underscores, or hyphens. Azure, GCS, S3, and HTTPS rows share the same manifest.

Give the deployment's managed identity or service principal the Azure
Storage Blob Data Reader role at the container scope. Have its credential
process obtain a short-lived Microsoft Entra access token for
`https://storage.azure.com/` and publish the token alone on one line. Use a
service-owned `0600` file of at most 16 KiB in a service-owned `0700`
directory. Rotate it before expiry by atomically replacing the file. The
engine loads the token per object request and leaves token issuance to the
deployment. Use a dedicated container or apply an Azure role condition
when the identity also needs to be restricted to the configured blob prefix.
[Microsoft Entra authorization for Blob Storage](https://learn.microsoft.com/en-us/azure/storage/blobs/authorize-access-azure-active-directory)
[Azure Blob prefix conditions](https://learn.microsoft.com/en-us/azure/storage/blobs/storage-auth-abac-examples)

Stage the sealed parts with a provisioning identity, keeping their
filenames. Confirm readback through the archive content route after cutover.
GET and HEAD verify every registered part. A mismatched registration,
unavailable token, or rejected origin request fails closed. Archive uploads
and deletion return `405` for Azure scopes.
[Azure Get Blob request and permissions](https://learn.microsoft.com/en-us/rest/api/storageservices/get-blob)

###### Pin Azure reads to verified blob versions

For a versioning-enabled Azure scope, set field seven to `azure-pinned`
and field eight to the absolute path of a private receipt file. The receipt
is tab-separated. Its first line contains `AZURE-RECEIPTS-1`, the
organization, the storage ID, and the exact registered `azblob://` prefix.
Each following line contains a sealed part filename, its exact Azure version
ID, and the lowercase SHA-256 digest of the sealed bytes. Sort entries by
filename using byte order and include one entry per registered part.

Record the version IDs when provisioning the blobs. Verify each recorded
version against the local sealed bytes before installing the receipt file.
Use a service-owned `0600` file of at most 256 KiB in a service-owned
`0700` directory. Install the complete receipt file atomically and restart
the engine. Keep the receipt file and the corresponding blob versions with
the archive's recovery records.

GET and HEAD request the recorded `versionid` and require the response
version header, sealed digest, and existing part MAC to match. A missing pin
or unavailable version returns `503`, even when a current blob exists.
[Azure Get Blob version selection](https://learn.microsoft.com/en-us/rest/api/storageservices/get-blob)

The DEBUG loopback fixture supports conditional staging through
`--stage-azure-upload PRIVATE_DIRECTORY ORG STORAGE AZURE_PREFIX DOCUMENT OPERATION FILE`.
Use an `azure` scope, the DEBUG Azure loopback TLS settings, and
`CDSE_DEBUG_TEST_AZURE_ORG_KEY`. The command commits the sealed parts and
their ownership tags before sending create-only block blob PUTs. It confirms
the exact version, ETag, tag, and sealed bytes before recording each receipt.
An exact retry can recover a lost acknowledgement after restart. A mismatched
version, ETag, ownership tag, or ciphertext leaves the part pending. The
command returns `202` when every part has a verified receipt.

To publish a staged create in the DEBUG fixture, set field seven to
`azure-managed` and run
`--publish-azure-upload PRIVATE_DIRECTORY ORG STORAGE AZURE_PREFIX DOCUMENT OPERATION FILE`
with the original operation ID and file. Both commands support this scope.
Publication checks the expected catalog revision, then verifies each part MAC
and fetches each exact blob version to check its ETag, ownership tag, and
sealed bytes. A single SQLite transaction commits the document registration,
part pins, and completion receipt. The command returns `201` on success.
A failed verification leaves the stage pending, and an exact completed retry
returns `201` without contacting Azure.

To replace a document in the DEBUG `azure-managed` scope, use a new operation
ID and append `replace` after the file argument on both the stage and publish
commands. Staging uploads new parts under fresh names. Publication switches
the catalog only after checking the original revision and verifying every
new part. A failed or stale replacement leaves the original registration and
pins readable. Successful publication and exact retries return `200`. The old
pins and blob versions are retained for readers already using them.

To cancel a staged create or replacement in the DEBUG `azure-managed` scope,
run `--cancel-azure-upload PRIVATE_DIRECTORY ORG STORAGE AZURE_PREFIX DOCUMENT OPERATION`.
The command records cancellation intent before contacting the origin and
blocks further staging or publication for that operation. It reserves each
absent name with `If-None-Match: *`. When an owned staged blob exists, it
records its version and ETag, verifies that exact version, and writes the
marker with `If-Match` using the recorded ETag. A retry can recover a lost
marker acknowledgement by checking the current marker and its exact version.
The command returns `202` when all names are reserved. The existing published
archive remains readable during cancellation of a staged replacement.

In the same DEBUG profile, run
`--cleanup-azure-upload PRIVATE_DIRECTORY ORG STORAGE AZURE_PREFIX DOCUMENT OPERATION`
after reservation. Cleanup checks that the prefix has no overlapping configured
scope and that no staged part is referenced by the catalog. It verifies every
reservation marker before issuing DELETE for the recorded data versions with
their recorded ETags. It confirms absence through an authenticated GET for
each exact version, then clears the staged ciphertext and releases the document
slot. Reservation markers and their receipts are retained. An exact completed
retry returns `204` from the local receipt. The fixture demonstrates absence
from versioned reads. Live account retention and soft-delete behavior require
separate validation.
[Azure Delete Blob](https://learn.microsoft.com/en-us/rest/api/storageservices/delete-blob)

To record deletion of a published DEBUG archive, run
`--stage-azure-delete PRIVATE_DIRECTORY ORG STORAGE AZURE_PREFIX DOCUMENT OPERATION`
with a new operation ID. The command requires a prefix without overlapping
configured scopes and checks that no other catalog registration in the storage
scope uses the parts. It verifies the active pins against their upload receipts,
fetches the exact versions, and checks each ETag, ownership tag, sealed digest,
and part MAC. One transaction records the verified inventory and removes the
document registration. A failed check leaves the registration readable. The
command returns `202` on acceptance and on an exact retry after restart.
Existing readers can finish using the retained pins and blob versions. The
document slot remains reserved pending a future cleanup step.

After recording deletion, run
`--reserve-azure-delete PRIVATE_DIRECTORY ORG STORAGE AZURE_PREFIX DOCUMENT OPERATION`
with the same deletion operation ID. The command checks for live catalog
references and matches the retirement inventory to the retained pins and upload
receipts. It verifies the recorded version and ETag through the current and
version-specific reads before writing an authenticated marker with `If-Match`.
Missing or foreign current blobs leave the operation pending. A retry can
recover a lost response by authenticating the current marker and confirming its
exact version. The command returns `202` when every marker is confirmed. It
retains the published versions for readers and later exact-version cleanup.

After every reservation is confirmed, run
`--cleanup-azure-delete PRIVATE_DIRECTORY ORG STORAGE AZURE_PREFIX DOCUMENT OPERATION`
with the same deletion operation ID. If a managed archive reader holds the
shared lock, cleanup returns `503` and can be retried. With the exclusive
lock, it checks for live catalog references and verifies all reservation
markers before deleting any data. Each DELETE targets the recorded version
and uses its recorded ETag. Cleanup requires a version-specific
`BlobNotFound` response before marking that version absent. It retains
markers, pins, and receipts, clears the staged ciphertext, and releases the
document slot. Completion and exact retries return `204`. Live account
retention and soft-delete behavior still require sandbox validation.

Keep the `azure-managed` scope active for DEBUG readback. GET and HEAD use
its catalog pins and require a matching version, ETag, digest, and part MAC.
They return `503` if a pin is missing or verification fails. These DEBUG
commands require a private test data directory and either the loopback TLS
origin or the exact sandbox scope below. Public Azure archive routes remain
read-only.
[Azure Put Blob](https://learn.microsoft.com/en-us/rest/api/storageservices/put-blob)

###### Run the Azure write sandbox acceptance test

Use a dedicated private container in a versioning-enabled Azure Storage
account on the public Azure cloud. Sign in to the Azure CLI with an Entra
identity that can read the account's Blob service properties and list, read,
write, and delete blobs and previous versions in the sandbox container.
`Storage Blob Data Owner` scoped to the container includes the version-delete
permission. Use a container without legal holds or immutability policies
that would prevent retiring the canary versions.
[Azure versioning and RBAC](https://learn.microsoft.com/en-us/azure/storage/blobs/versioning-overview)

From the HTTPS-enabled DEBUG build directory, substitute your sandbox values
and run:

```bash
CDSE_TEST_AZURE_WRITE_SANDBOX=1 \
CDSE_TEST_AZURE_SUBSCRIPTION=00000000-0000-0000-0000-000000000000 \
CDSE_TEST_AZURE_RESOURCE_GROUP=example-sandbox \
CDSE_TEST_AZURE_ACCOUNT=examplecdsesandbox \
CDSE_TEST_AZURE_CONTAINER=cdse-write-test \
python3 /path/to/source/TEST/test_https_archive.py -v HTTPSArchiveTests.test_azure_write_sandbox
```

The harness puts a short-lived bearer token in a private fixture file
and selects a fresh `caumedse-acceptance/<uuid>/` prefix. It checks versioning
and reads the soft-delete setting before staging the canary. The DEBUG
executable accepts `CDSE_DEBUG_TEST_AZURE_SANDBOX_SCOPE` only for the identical
registered `azure-managed` scope and refuses to combine it with a loopback
origin. After publication, the test compares pins and ETags to an independent
Azure listing. It verifies reservation and retirement across restart, including
soft-deleted inventory when the account enables retention. Teardown targets
the printed run prefix and removes its active canary objects conditionally.
Soft-deleted versions expire under the account policy. An interrupted run
may leave canary versions under the printed prefix.
[Azure List Blobs](https://learn.microsoft.com/en-us/rest/api/storageservices/list-blobs)

###### Run Azure write acceptance from GitHub Actions

Create the `azure-blob-sandbox` GitHub environment and restrict deployments
to `master`. Configure these environment variables:

| Variable | Value |
|---|---|
| `CDSE_TEST_AZURE_ACCOUNT` | Versioned sandbox storage account name |
| `CDSE_TEST_AZURE_CONTAINER` | Dedicated private container name |
| `CDSE_TEST_AZURE_RESOURCE_GROUP` | Resource group for the storage account |
| `CDSE_TEST_AZURE_SUBSCRIPTION` | Subscription ID for the storage account |
| `CDSE_AZURE_CLIENT_ID` | Client ID of the sandbox Entra application or user-assigned managed identity |
| `CDSE_AZURE_TENANT_ID` | Microsoft Entra tenant ID |

On the sandbox identity, configure a federated credential with GitHub's
issuer `https://token.actions.githubusercontent.com`, the environment
subject `repo:Caume/CaumeDSE:environment:azure-blob-sandbox`, and audience
`api://AzureADTokenExchange`. Give the identity permission to read the Blob
service properties at the sandbox account and data-plane access to the
dedicated container, including permission to delete previous versions.
[Microsoft Entra federation for GitHub Actions](https://learn.microsoft.com/azure/developer/github/connect-from-azure-openid-connect)

Dispatch **Azure Blob Sandbox Write Acceptance** on `master`. The workflow
builds the HTTPS-enabled DEBUG verifier before signing in to Azure with
GitHub OIDC. The test gets its storage token from that Azure CLI session and
uses it in its isolated fixture.
[Azure Blob Sandbox Write Acceptance workflow](.github/workflows/azure-sandbox-acceptance.yml)

##### Read-only Google Cloud Storage archives

Build with `--enable-HTTPS-STORAGE`. The engine reads objects from the Cloud
Storage XML API at `bucket.storage.googleapis.com`. Add a tab-separated scope row
with the organization, storage, `gs://bucket/prefix/`, two empty fields,
an absolute token-file path, and the marker `gcs`.

```bash
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    'ExampleOrg' 'ColdArchive' 'gs://example-cold-bucket/caumedse/cold/' \
    '' '' '/run/cdse-gcs/cold.token' 'gcs'
```

Use `https-archive` as the storage type and the exact `gs://` prefix as
`accessPath`. Use a bucket name of 3 to 63 characters with lowercase
letters, digits, and internal hyphens. The prefix must end in `/` and use
nonempty segments of letters, digits, underscores, or hyphens. The engine
builds the request from that prefix and the registered sealed part name.
[Google Cloud Storage request endpoints](https://docs.cloud.google.com/storage/docs/request-endpoints)

Use a private bucket with uniform bucket-level access and public access
prevention. Grant the deployment identity `storage.objects.get` for the
dedicated bucket or constrain the grant to the archive prefix with an IAM
condition. Have the deployment issue a short-lived OAuth access token with
the `https://www.googleapis.com/auth/devstorage.read_only` scope and write
only the token to an absolute canonical, service-owned `0600` file of at
most 16 KiB in a service-owned `0700` directory. Renew the token by atomically
replacing the file. The engine loads it per object request.
[Cloud Storage IAM](https://docs.cloud.google.com/storage/docs/access-control/iam)
[Cloud Storage OAuth scopes](https://docs.cloud.google.com/storage/docs/oauth-scopes)

Stage the sealed parts with a provisioning identity and preserve their
filenames. After cutover, GET and HEAD verify all registered parts over
TLS. A mismatched registration, rejected token or corrupt part causes
the request to fail. Public archive uploads and deletion return `405` for GCS scopes.

###### Stage a GCS upload in the DEBUG fixture

With a `gcs` scope and a loopback TLS origin configured through
`CDSE_DEBUG_TEST_GCS_PORT` and `CDSE_DEBUG_TEST_GCS_CA`, run
`--stage-gcs-upload PRIVATE_DIRECTORY ORG STORAGE GCS_PREFIX DOCUMENT OPERATION FILE`
and supply the test key through `CDSE_DEBUG_TEST_GCS_ORG_KEY`. Use a new
32-character lowercase hexadecimal operation ID and an owned mode-`0600`
upload file. The command commits sealed parts, digests, and ownership tags
before sending GCS XML API PUTs with `x-goog-if-generation-match: 0`.
It confirms each exact generation, metageneration, tag, and sealed body
before recording a receipt. A retry after a lost response can adopt a
current object after both the current and generation-specific reads agree
with the staged data. The command returns `202` once all receipts are
durable. The DEBUG `gcs-managed` scope also supports staging.
[Cloud Storage XML API request preconditions](https://docs.cloud.google.com/storage/docs/request-preconditions)

###### Publish a staged GCS archive in the DEBUG fixture

Set field seven to `gcs-managed` and run
`--publish-gcs-upload PRIVATE_DIRECTORY ORG STORAGE GCS_PREFIX DOCUMENT OPERATION FILE`
with the original staging operation ID and upload file. The command checks
the catalog revision and verifies each part MAC, exact generation,
metageneration, ownership tag, and sealed body. One transaction commits
the catalog registration, generation pins, and completion receipt. Failed
verification leaves the upload staged. Successful publication and exact
completed retries return `201`.

Keep the `gcs-managed` scope active to read the archive. DEBUG GET and HEAD
verify the pinned generation, metageneration, digest, and part MAC. A missing
or mismatched pin returns `503`. The managed scope requires the DEBUG loopback
TLS origin or the exact sandbox scope below for publication and readback.

To replace a published archive in the DEBUG `gcs-managed` scope, use a new
operation ID and append `replace` after the file argument on both the stage
and publish commands. Staging writes fresh object names. Publication checks
the original catalog revision and all new generation pins before switching
the registration in one transaction. Failed or stale replacements leave the
original archive readable. Publication and exact completed retries return
`200`. Readers already using the original pins can finish.

To cancel an unpublished create or replacement, run
`--cancel-gcs-upload PRIVATE_DIRECTORY ORG STORAGE GCS_PREFIX DOCUMENT OPERATION`
in a DEBUG `gcs-managed` scope. The command records cancellation
intent and blocks further staging and publication for the operation. It
reserves absent names with generation match `0` after a `NoSuchKey` response.
For owned objects, it verifies and records the exact generation and
metageneration before writing a marker with both match conditions. A retry
can recover a lost reply by authenticating the current marker and checking
its exact generation and metageneration. Foreign or changed objects leave
the operation pending. The command returns `202` after confirming all
markers. The existing published archive remains readable, and the slot
stays reserved pending cleanup.
[Cloud Storage request preconditions](https://docs.cloud.google.com/storage/docs/request-preconditions)

After reservation, run
`--cleanup-gcs-upload PRIVATE_DIRECTORY ORG STORAGE GCS_PREFIX DOCUMENT OPERATION`
with the same cancellation ID. The command rechecks catalog references and
every reservation marker before deleting any data. It targets only recorded
staged generations and requires both generation and metageneration match
conditions. It confirms `NoSuchKey` on each exact-generation read before
releasing the slot. Markers, receipts, unrelated generations, and published
data are retained. Completion and exact retries return `204`. Live GCS
retention and soft-delete validation remain pending.
[Cloud Storage XML API DELETE Object](https://docs.cloud.google.com/storage/docs/xml-api/delete-object)

To record deletion of a published GCS archive, run
`--stage-gcs-delete PRIVATE_DIRECTORY ORG STORAGE GCS_PREFIX DOCUMENT OPERATION`
with a new operation ID in a DEBUG `gcs-managed` scope. The command
checks that the prefix is exclusive and no other catalog registration uses
the parts. It verifies the active pins, upload receipts, and part MACs, then
records the retirement inventory and removes the document registration in
one transaction. Failed verification leaves the archive readable. Acceptance
and exact retries return `202`. In-flight readers can complete using the
retained pins and generations.

After recording deletion, run
`--reserve-gcs-delete PRIVATE_DIRECTORY ORG STORAGE GCS_PREFIX DOCUMENT OPERATION`
with the same operation ID. The command rechecks catalog references and
matches the retirement inventory to the published pins and upload receipts.
For each owned current object, it verifies the exact generation and
metageneration before writing an authenticated marker with both preconditions.
Missing or changed objects leave the operation pending. Retries can confirm a
marker whose write response was lost. The command returns `202` after every
marker is confirmed. Published generations remain available to pinned readers.

After confirming all published-delete reservations, run
`--cleanup-gcs-delete PRIVATE_DIRECTORY ORG STORAGE GCS_PREFIX DOCUMENT OPERATION`
with the same operation ID. Cleanup returns `503` while a managed archive
reader holds a shared lock. With the exclusive lock, it verifies the
complete reservation set and checks for catalog references. It deletes
only the recorded generations with their generation and metageneration
preconditions, and confirms `NoSuchKey` on each exact-generation read.
Markers, receipts, and unrelated generations are retained. Completion
clears the retired ciphertext and releases the document slot. Exact
completed retries return `204`.

###### Run the GCS write sandbox acceptance test

Use a dedicated bucket with Object Versioning and enforced public access
prevention. Use a bucket with no retention policy blocking canary deletion.
Sign in to the Google Cloud CLI with a sandbox identity that can read bucket
metadata and list, get, create, and delete its objects and generations.

From the HTTPS-enabled DEBUG build directory, substitute your sandbox bucket
and run:

```bash
CDSE_TEST_GCS_WRITE_SANDBOX=1 CDSE_TEST_GCS_BUCKET=example-cdse-sandbox \
python3 /path/to/source/TEST/test_https_archive.py -v HTTPSArchiveTests.test_gcs_write_sandbox
```

The harness checks bucket settings before uploading and uses a private
token file with a fresh `caumedse-acceptance/<uuid>/` prefix. The DEBUG
executable permits live writes only with the identical registered
`gcs-managed` scope in `CDSE_DEBUG_TEST_GCS_SANDBOX_SCOPE`, with loopback
overrides disabled. The test compares pinned readback, reservations, and
exact-generation cleanup against independent JSON API listings. It checks
soft-deleted generations when the bucket enables soft delete. Teardown
conditionally deletes active canary generations in the printed prefix.
An interrupted run can leave objects under that prefix, and soft-deleted
generations expire according to the bucket policy.
[Cloud Storage object listings](https://docs.cloud.google.com/storage/docs/json_api/v1/objects/list)

###### Run GCS write acceptance from GitHub Actions

Create the `gcs-sandbox` GitHub environment and restrict deployments to
`master`. Set these environment variables:

| Variable | Value |
|---|---|
| `CDSE_TEST_GCS_BUCKET` | Dedicated versioned sandbox bucket name |
| `CDSE_GCS_WORKLOAD_IDENTITY_PROVIDER` | Full provider resource name, including the numeric project number, pool, and provider |
| `CDSE_GCS_SERVICE_ACCOUNT` | Sandbox service account email |

Configure Google Cloud Workload Identity Federation for GitHub Actions.
Restrict the provider to the repository ID for `Caume/CaumeDSE`,
`refs/heads/master`, and the `gcs-sandbox` environment subject
`repo:Caume/CaumeDSE:environment:gcs-sandbox`. Grant the matching federated
principal `roles/iam.workloadIdentityUser` on the sandbox service account.
Grant that account `storage.buckets.get` and
`storage.objects.list`, `storage.objects.get`, `storage.objects.create`,
and `storage.objects.delete` on the designated bucket.
[Google Cloud Workload Identity Federation for deployment pipelines](https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-deployment-pipelines)

Dispatch **GCS Sandbox Write Acceptance** on `master`. The workflow builds
the DEBUG verifier, obtains a short-lived token with the Cloud Storage
read/write scope, and passes it to the acceptance test step through
`CDSE_TEST_GCS_ACCESS_TOKEN`. The test uses its private token file for the
isolated engine. Local runs can continue to obtain a token from `gcloud`.
[GCS Sandbox Write Acceptance workflow](.github/workflows/gcs-sandbox-acceptance.yml)

###### Pin GCS reads to verified object generations

For a versioning-enabled GCS scope, set field seven to `gcs-pinned` and
field eight to the absolute path of a private receipt file. Use the same
tab-separated structure, byte-order sorting, permissions, size limit, and
installation procedure as for Azure version receipts. The first line starts
with `GCS-RECEIPTS-1`, followed by the organization, storage ID, and
registered `gs://` prefix. Each following line contains the sealed part
filename, its generation as a positive signed 64-bit decimal integer without
leading zeros, and the lowercase SHA-256 digest of the sealed bytes.

Verify the recorded generations against the local sealed parts before
installing the receipts. GET and HEAD select the recorded `generation` on
the XML API and require the matching `x-goog-generation` response header,
sealed digest, and part MAC. A missing pin or unavailable generation returns
`503` even when the live object is available.
[Cloud Storage XML API generation parameter and header](https://docs.cloud.google.com/storage/docs/xml-api/reference-headers)

##### Planned Azure Blob and Google Cloud Storage write contracts for #161

The first write profiles will cover RAW archives in dedicated containers or
buckets with exclusive writer access to the configured prefix. Keep the
existing organization, storage, endpoint, and prefix binding. Limit short-lived
writer and recovery identities to the provider permissions and resources used
by their operations. Allow writes only after confirming versioning, compatible
retention settings, and exclusive access. Keep the scope closed to mutations
if those settings change or the ledger is restored from an older backup until
reconciliation confirms the current state.

| Operation | Azure Blob Storage | Google Cloud Storage |
|---|---|---|
| Supported bucket or account | Use a versioning-enabled account and block blobs. Exclude hierarchical namespace accounts from this profile. | Use a dedicated bucket with Object Versioning. Check its soft-delete and retention configuration as part of admission. |
| Create a sealed part | Send `Put Blob` with `x-ms-blob-type: BlockBlob` and `If-None-Match: *`. Persist the returned `x-ms-version-id` and ETag. | Send an XML API PUT with `x-goog-if-generation-match: 0`. Persist the verified generation and metageneration as decimal strings. |
| Verify and read a part | Use `versionid` on GET. Verify the returned identity, ownership metadata, sealed digest, and part MAC. | Use `generation` on the pinned XML GET. For write-side confirmation, require the matching generation, metageneration, ownership tag, and sealed bytes. Verify the part MAC at publication and readback. |
| Reserve a retired key | Write an authenticated marker with `If-None-Match: *` if the current blob is absent. For verified owned data, require `If-Match` with the recorded current ETag. Persist the marker's version ID and confirm it is current. | Write an authenticated marker with `ifGenerationMatch=0` if no live object exists. For verified owned data, use both `ifGenerationMatch` and `ifMetagenerationMatch`. Persist the marker's generation and confirm it is current. |
| Remove retired data | Specify the exact `versionid` in DELETE. Preserve the current marker, other versions, and snapshots. | Specify the exact `generation` and matching `ifGenerationMatch` in DELETE. Preserve the current marker and all other generations. |

[Azure Put Blob](https://learn.microsoft.com/en-us/rest/api/storageservices/put-blob)
[Azure blob versioning](https://learn.microsoft.com/en-us/azure/storage/blobs/versioning-overview)
[Azure Delete Blob](https://learn.microsoft.com/en-us/rest/api/storageservices/delete-blob)
[Cloud Storage request preconditions](https://docs.cloud.google.com/storage/docs/request-preconditions)
[Cloud Storage object upload](https://docs.cloud.google.com/storage/docs/xml-api/put-object-upload)
[Cloud Storage object deletion](https://docs.cloud.google.com/storage/docs/json_api/v1/objects/delete)

Commit the operation, expected catalog revision, part names, sealed bytes,
digests, and ownership tags before the first upload. After a timeout or
precondition conflict, inspect the current object and then verify the exact
version or generation before adopting it. Keep the operation pending if the
provider reports a foreign object or the evidence is ambiguous. Publish the
complete verified receipt set with the catalog registration in one transaction.
Keep superseded versions available for readers that already hold pins. Legacy
registrations need verified pins before participating in write cleanup.

For deletion of a published document, first verify exclusive catalog references
and commit the cleanup inventory in the transaction that hides the document.
Confirm all reservation markers and wait for in-flight readers before removing
any recorded data. Reconcile a lost DELETE response through an authenticated
exact-version read or a complete, bounded listing for the exact key. Denied,
ambiguous, and incomplete checks leave cleanup pending. The first cleanup
profiles require sandbox policies that let the engine verify removal of the
recorded data. Soft-deleted or policy-retained data is a separate state and
cannot satisfy a claim of physical removal. Keep the reservation and historical
receipts after completion.
[Cloud Storage soft delete](https://docs.cloud.google.com/storage/docs/soft-delete)

Before enabling either provider, verify lost upload and DELETE responses,
restart between durable receipts, wrong-account or wrong-prefix refusal,
stale conditional requests, and partial progress. Confirm pinned reads and
replacement during an in-flight read, marker survival after cleanup, and
preservation of unrelated versions. Run these cases against a loopback TLS
fixture and each provider's isolated sandbox.

##### RAW archive writes

A write-enabled HTTPS archive uses `POST` on the same `file.raw` content
route. Supply `userId`, `orgId`, `orgKey`, and `archiveAction` in the query,
and a fresh `Idempotency-Key` header with 32 random lowercase hexadecimal
characters. Use one multipart field named `file` for create and replace.
The file must contain between 1 and 1,024,000 bytes.

| Action | Result |
|---|---|
| `create` | Publishes a new RAW document and returns `201`. An existing document returns `409`. |
| `replace` | Requires both POST and PUT permission. Returns `200` after the complete replacement is verified and published. A missing document returns `404`. |
| `cancel` | Uses the original key and no body. Cleans an unpublished attempt and returns `204`. A published attempt returns `409`. |

Use an origin that implements all of the following operations under the
configured prefix. CaumeDSE generates the hexadecimal object names and sends
only ciphertext over the verified TLS connection.

- `PUT` with `If-None-Match: *` creates an immutable object atomically and
  durably. Return `201` or `204` on creation and `412` if the name already
  exists or was reserved by cancellation. Never overwrite an object through
  this route.
- `GET` returns the exact stored bytes with `200` after a successful PUT.
  CaumeDSE compares every returned object with the staged ciphertext before
  publishing any part of the registration.
- `DELETE` with `If-Match` uses a strong ETag consisting of the lowercase
  SHA-256 digest of the ciphertext in double quotes. Remove a matching object
  and durably reserve its name against future PUTs in one atomic operation.
  For a missing name, reserve it with the supplied digest. Repeat the same
  operation for a reserved name as a no-op. Return `204` in those cases and
  `412` if the existing object or reservation has a different digest. The
  reservation prevents a delayed PUT from recreating an object after cleanup.

ResourcesDB keeps the sealed parts and their names until it commits the new
registration or confirms cancellation. Keep ResourcesDB in the engine's
durable backup and recovery scope. Each attempt at the origin has a shared
20-second deadline. The engine accepts up to 32 unfinished archive operations
across the deployment and one per document. If an upload returns `503` or the
response is lost, retry with the same authenticated user, action, key, and file.
A recorded success returns the original success status. Changing the file or
action under the same key returns `409`. A cancellation can also return `503`
while cleanup remains pending. Retry it with the same key and user.

Readers continue to see the previous registration while a replacement is
pending. Publication switches all parts in one catalog transaction. The
origin retains the superseded objects for in-flight readers.

##### Delete a published RAW archive document

On a write-enabled scope, send `DELETE` to the same `file.raw` content route
with the normal credentials, DELETE permission, and a fresh 32-character
lowercase hexadecimal `Idempotency-Key`. Use a dedicated origin prefix for
each scope and assign each object to one document. Avoid origin aliases and
shared physical objects across scopes.

The engine checks for catalog references within the scope and verifies every
part against its registered MAC before recording the deletion. If verification
fails, the registration stays visible and the engine sends no origin DELETE.
After verification, one ResourcesDB transaction saves the sealed parts for
recovery and removes the registration. GET and HEAD then return `404`, and
the engine blocks new writes to that document while cleanup is pending.

The engine uses the same conditional DELETE contract described above. A
completed operation returns `204`. If cleanup is interrupted or returns
`503`, retry with the same user and operation key after restoring the origin.
Each verification and cleanup phase has its own 20-second deadline. A
different object at an expected name is preserved. Completed retries replay
the `204` receipt even if a new document now uses the same document ID.

##### Deploy and verify an archive scope

1. **Prepare a read-only canary.** Start with a dedicated local storage and
   one known document of a supported type. Confirm its content with an
   authenticated GET and record its checksum. Pause changes to the scope
   during cutover. Back up ResourcesDB and the sealed parts together, and
   record the original storage type and `accessPath`.
2. **Provision origin access.** Give the engine read access to a dedicated
   HTTPS, S3, Azure Blob, or GCS prefix. Configure the scope and its credentials in
   the engine service. If an HTTPS origin requires mutual TLS, use a separate
   origin client certificate and service-readable private key. The certificate on
   an incoming API request still authenticates the API user. Keep the
   origin key in a private directory and out of registration fields and
   logs. Restart the engine and leave archive writes disabled.
3. **Stage and cut over.** Copy the sealed parts without renaming them and
   compare the origin bytes with the local copies using the configured
   origin identity. Update the storage resource with `PUT`, setting
   `*type=https-archive` and `*accessPath` to the exact configured origin
   prefix. Use the normal storage update credentials and preserve the other
   registration fields. Run HEAD for availability and GET to verify the
   checksum through the content route. Keep both sets of sealed parts
   until the verification and rollback drill pass. Repeat for each scope.
4. **Rehearse read-only rollback.** On the canary, make one part unavailable
   at the origin and check that GET fails without serving document bytes.
   Restore the part and verify again, or restore `*type=local` and the
   previous `*accessPath` while the original sealed parts are intact. Check
   GET and HEAD again, including after restarting the engine. Before
   enabling archive writes, rehearse this procedure with a fresh canary.

For a writable scope, keep ResourcesDB, the origin objects and the origin's
name reservations in the recovery plan. After an outage, restore TLS and
origin access, then replay pending writes, cancellations, or deletes with
the original idempotency keys. Use the original file for a write retry.
Verify the resulting catalog visibility and content before resuming work.
Once a remote mutation has published, the old local copy can be stale. A
rollback then requires a consistent catalog and parts snapshot or a verified
copy of the current registered parts into local storage.

Use the API cancellation and deletion operations for unfinished uploads and
published documents. Archive replacement leaves superseded parts at the
origin for in-flight readers. Before reclaiming those parts, verify that
they have no catalog or pending-operation references, let active reads
finish, and honor backup retention. Preserve origin name reservations so a
delayed or replayed write cannot recreate a cleaned object.

The DEBUG deployment test starts with a fresh catalog and local HTTPS
origin using test certificates. It exercises staging, cutover, a missing
origin part, and rollback. The same suite covers TLS refusal and interrupted
write and delete recovery. Configure with `--enable-DEBUG --enable-TESTDATABASE`
and `--enable-HTTPS-STORAGE` with Expat development files installed (for
example, `libexpat1-dev` on Ubuntu). Build the engine and fixture with
`make CaumeDSE-debug-tests reprotect-fixture` and run
`python3 /path/to/source/TEST/test_https_archive.py -v` from the build
directory. For the default build, omit `--enable-HTTPS-STORAGE` and set
`CDSE_TEST_HTTPS_ARCHIVE=disabled` when running the suite.
For the enabled sanitizer profile, add `CC=clang`,
`--enable-SANITIZERS=address,undefined`, and `--disable-HARDENING` when
configuring, then run the suite with `ASAN_OPTIONS=detect_leaks=1`.

#### `_get`

    Resources/ResourceTypes: {roleTable}

    Prefixes: match (_) and update (*).

    NOTE: with the match prefix you would have a 2 underscores at in the
    parameter name.

    This attribute specifies whether the corresponding {user} at the
    specified {organization} is allowed to perform GET requests on
    resources related to {roleTable}.

    String "1" is for allow. string "0" is for deny.

#### `_post`

    Resources/ResourceTypes: {roleTable}

    Prefixes: match (_) and update (*).

    NOTE: with the match prefix you would have a 2 underscores at in the
    parameter name.

    This attribute specifies whether the corresponding {user} at the
    specified {organization} is allowed to perform POST requests on
    resources related to {roleTable}.

    String "1" is for allow. string "0" is for deny.

#### `_put`

    Resources/ResourceTypes: {roleTable}

    Prefixes: match (_) and update (*).

    NOTE: with the match prefix you would have a 2 underscores at in the
    parameter name.

    This attribute specifies whether the corresponding {user} at the
    specified {organization} is allowed to perform PUT requests on
    resources related to {roleTable}.

    String "1" is for allow. string "0" is for deny.

#### `_delete`

    Resources/ResourceTypes: {roleTable}

    Prefixes: match (_) and update (*).

    NOTE: with the match prefix you would have a 2 underscores at in the
    parameter name.

    This attribute specifies whether the corresponding {user} at the
    specified {organization} is allowed to perform DELETE requests on
    resources related to {roleTable}.

    String "1" is for allow. string "0" is for deny.

#### `_head`

    Resources/ResourceTypes: {roleTable}

    Prefixes: match (_) and update (*).

    NOTE: with the match prefix you would have a 2 underscores at in the
    parameter name.

    This attribute specifies whether the corresponding {user} at the
    specified {organization} is allowed to perform HEAD requests on
    resources related to {roleTable}.

    String "1" is for allow. string "0" is for deny.

#### `_options`

    Resources/ResourceTypes: {roleTable}

    Prefixes: match (_) and update (*).

    NOTE: with the match prefix you would have a 2 underscores at in the
    parameter name.

    This attribute specifies whether the corresponding {user} at the
    specified {organization} is allowed to perform OPTIONS requests on
    resources related to {roleTable}.

    String "1" is for allow. string "0" is for deny.

#### `requestMethod`

    Resources/ResourceTypes: transactions

    Prefixes: match (_) only. For POST this attribute will be defined
    automatically by CaumeDSE

    This attribute specifies the HTTP method used by the user request.
    If the user was correctly authenticated, then this value will be
    protected (indicated by the 'authenticated' parameter).

#### `requestUrl`

    Resources/ResourceTypes: transactions

    Prefixes: match (_) only. For POST this attribute will be defined
    automatically by CaumeDSE

    This attribute specifies the URL used as part of the user request.
    If the user was correctly authenticated, then this value will be
    protected (indicated by the 'authenticated' parameter).

#### `requestHeaders`

    Resources/ResourceTypes: transactions

    Prefixes: match (_) only. For POST this attribute will be defined
    automatically by CaumeDSE

    This attribute specifies the HTTP Headers used as part of the user
    request.  If the user was correctly authenticated, then this value
    will be protected (indicated by the 'authenticated' parameter).

#### `startTimestamp`

    Resources/ResourceTypes: transactions

    Prefixes: match (_) only. For POST this attribute will be defined
    automatically by CaumeDSE

    This attribute specifies the timestamp of the moment at which the
    user request was received.  If the user was correctly authenticated,
    then this value will be protected (indicated by the 'authenticated'
    parameter).

#### `endTimestamp`

    Resources/ResourceTypes: transactions

    Prefixes: match (_) only. For POST this attribute will be defined
    automatically by CaumeDSE

    This attribute specifies the timestamp of the moment at which the
    user request was answered.  If the user was correctly authenticated,
    then this value will be protected (indicated by the 'authenticated'
    parameter).

#### `requestDataSize`

    Resources/ResourceTypes: transactions

     Prefixes: match (_) only. For POST this attribute will be defined
    automatically by CaumeDSE

    This attribute specifies the size of the body of the HTTP user's
    request.  If the user was correctly authenticated, then this value
    will be protected (indicated by the 'authenticated' parameter).

#### `responseDataSize`

    Resources/ResourceTypes: transactions

    Prefixes: match (_) only. For POST this attribute will be defined
    automatically by CaumeDSE

    This attribute specifies the size of the body of the HTTP engine's
    answer.  If the user was correctly authenticated, then this value
    will be protected (indicated by the 'authenticated' parameter).

#### `requestIPAddress`

    Resources/ResourceTypes: transactions

     Prefixes: match (_) only. For POST this attribute will be defined
    automatically by CaumeDSE

    This attribute specifies the IP address (v4 or v6) of the user
    sending the request.  If the user was correctly authenticated, then
    this value will be protected (indicated by the 'authenticated'
    parameter).

#### `responseCode`

    Resources/ResourceTypes: transactions

    Prefixes: match (_) only. For POST this attribute will be defined
    automatically by CaumeDSE

    This attribute specifies the response code of the HTTP engine's
    answer.  If the user was correctly authenticated, then this value
    will be protected (indicated by the 'authenticated' parameter).

#### `responseHeaders`

    Resources/ResourceTypes: transactions

    Prefixes: match (_) only. For POST this attribute will be defined
    automatically by CaumeDSE

    This attribute specifies the response headers of the HTTP engine's
    answer.  If the user was correctly authenticated, then this value
    will be protected (indicated by the 'authenticated' parameter).

#### `authenticated`

    Resources/ResourceTypes: transactions

    Prefixes: match (_) only. For POST this attribute will be defined
    automatically by CaumeDSE

    This attribute specifies whether the user was authenticated ('1') or
    not ('0').  If the user was correctly authenticated, then values
    depending on the authenticated attribute will be encrypted;
    otherwise they will be copied in cleartext.  This attribute is never
    encrypted.

    Note that there is a situation when an authenticated user uses an
    incorrect orgKey.  In this case, transaction logs won't be readable
    since they will be protected using the erroneous key.  Transactions
    will be protected as whenever the user is authenticated, even if
    he/she does not have the right priviledges to execute the request.

#### `setEnginePower`

    Resources/ResourceTypes: engineCommands

    Prefixes: match (_) only. This parameter activates (value = on,
    default) or deactivates (value = off) engine requests with the PUT
    method.

#### 3.3 Optional parameters


salt
    Specifies the salt to be used with all values of an internal
    database register or a data resource for encryption/decryption.  if
    not included, it will be generated by a pseudo random algorithm by
    CaumeDSE.  If included it must be an hexadecimal string 16
    characters long (i.e.  representing 8 bytes).

    (Note that for values within the same register another salt is
    generated and prepended to values before being encrypted (internally
    this is called valueSalt), and removed after decryption, this second
    salt is necessary to avoid same ciphertext for identical database
    values within the same internal database register.)

newOrgKey
    In POST requests only (i.e 'create'), this parameter specifies the
    organization key (orgKey) to be used for creating the new resource,
    which is different from the orgKey used to protect the the userId's
    roles of the requesting user (of course, the user must have POST
    permission within its organization that can be decrypted with
    orgKey).

    This allows for example, an administrator to create a different
    organization or resources within a different organization.  After
    being created though, this administrator would need a user with the
    right credentials to be authenticated and the corresponding
    permissions within the role table for this new organization in order
    to access the newly created resources.

    If omitted, orgKey will be used to protect any new resource.

outputType
    Specifies the type of output for the result. Available values are
    csv, json and HTML (the latter is the default).  This is
    particularly useful for results that return data tables, such as
    resource specification queries, content rows/columns, parser script
    output, secure DB browsing, and requests for the contents of csv
    type files. JSON table responses use this shape:
    `{"columns":[...],"rows":[{"column":"value"}],"pagination":{"offset":0,"limit":100,"returnedRows":N,"totalRows":N,"hasMore":false}}`.
    For `outputType=json`, optional `limit` and `offset` parameters bound
    returned rows. `limit` defaults to 100 and must be 1..1000; `offset`
    defaults to 0 and must be non-negative.

schema
    For agent-safe CSV inspection, read schema metadata before reading rows,
    columns, or parser output:
    `/organizations/{org}/storage/{storage}/documentTypes/file.csv/documents/{document}/schema`
    and
    `/organizations/{org}/storage/{storage}/dbNames/{db}/dbTables/{table}/schema`.
    These JSON endpoints return column names/types, row counts, pagination
    limits, document/table identifiers, and parser policy metadata.

#### 3.4 Document POST parameters


These parameters are required in every POST request of {document} resources.

file
    Specifies the file name and contents (which does not necessarily
    will be the same as the documentId of the resource in the URI) of
    the file to be uploaded, to create a {document} resource.  POST
    requests will contain the attribute parameters and the file contents
    encoded in multipart/form-data format within the body.

shuffle
    Optional. Enables row-order shuffling metadata for secure CSV
    storage.  If omitted, the default encryption algorithm is used.
    Values 0, false, no, off and none disable this attribute; values 1,
    true, yes and on use the default encryption algorithm; any other
    value is stored as the attribute algorithm.

protect
    Optional. Enables value protection metadata for secure CSV storage.
    If omitted, the default encryption algorithm is used.  Values 0,
    false, no, off and none disable this attribute; values 1, true, yes
    and on use the default encryption algorithm; any other value is
    stored as the attribute algorithm.

replaceDB
    Optional for file.csv uploads.  If set to 1, true, yes or on, an
    existing secure CSV database with the same documentId is replaced.
    If omitted or set to 0, false, no, off or none, duplicate document
    resources are rejected.

vacuumDB
    Optional for file.csv uploads and content row/column writes.  If
    set to 1, true, yes or on, each temporary memory database is
    vacuumed before it is saved as a durable secure database file.
    Secure imports with protection attributes still vacuum by default
    to remove slack space that may contain unprotected data.

#### 3.5 Optional Column index parameters for content rows (`file.csv`)


#### `[column_name]`

    Specifies the value for the specified 'column_name'. The column name
    must match an existing column name within a document resource of
    type file.csv.

## AI Agent Capability Manifest

`GET /agentCapabilities` returns a public JSON manifest for AI agents, MCP
clients, SDK generators, and automation supervisors. It does not require
`userId`, `orgId`, or `orgKey`, and it does not include organization data or
secrets.

The manifest reports:

- required authentication parameters for data routes;
- preferred and supported response formats;
- JSON pagination defaults and schema discovery routes;
- parser policy settings such as timeout, result limits, isolation profile,
  and reviewed/profile enforcement;
- core route names, path templates, supported methods, and whether
  authentication is required;
- links to `README.md`, `AI_USAGE.md`, `API_EXAMPLES.md`, `openapi.yaml`,
  `samples/ai-agent/`, and `samples/mcp-server/`.

Use this endpoint before invoking data routes so an agent can choose JSON
responses, avoid passing organization keys to an LLM, and respect parser-review
policy before uploading or executing scripts.

## Runtime Metrics

`GET /metrics` returns public-safe in-process runtime metrics without requiring
`userId`, `orgId`, or `orgKey`. The endpoint intentionally avoids organization,
user, document, URL, certificate-path, and query-value labels. JSON is the
default response format; Prometheus text is available with
`outputType=prometheus`.

The metrics include request totals by fixed method and status class,
authentication failures, authorization denials, parser policy denials, parser
timeouts, parser limit rejections, placeholder counters for DB/crypto failure
classes, service uptime, and configured runtime/parser limits. Treat these
counters as process-local: they reset when the CaumeDSE process restarts.
Use LogsDB and `CaumeDSE AuditJSON` records when per-request correlation or
longer retention is required.

## REST Resource API Reference


Note that with the POST method you must define values for every updateable
parameter, to ensure that every attribute is initialized by the user.  With
the PUT method you can update just the values that need changes.

While most examples of POST requests include data in the URI, be aware that
the standard way is to encode both parameters (and any file) using
multipart/form-data format.  Any POST request can be encoded in this way
(CaumeDSE supports both encoding formats: URI appended parameters and
multipart/form-data parameters).  However, you must use multipart/form-data
encoding if you are uploading a file (See {document} resource examples
below).

### `engineCommands`

    Supported HTTP methods: GET PUT OPTIONS

    Supported ATTRIBUTE PARAMETERS:
        MATCH:
            <NONE>
        UPDATE:
            *setEnginePower
        RESPONSE HEADERS:
            Engine-results: <engine active status>
    RESPONSE BODY:
        <Attribute table for matching resources>

    Example 1)      Deactivate engine
        METHOD:
            PUT
        URI:
            https://localhost/engineCommands?userId=EngineAdmin&
            orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC&setEnginePower=off
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

### `organizations`

    Supported HTTP methods: GET PUT HEAD DELETE OPTIONS

    Supported ATTRIBUTE PARAMETERS:
        MATCH:
            _userId _orgId _resourceInfo _certificate _publicKey
            _orgResourceId
        UPDATE:
            *resourceInfo *certificate *publicKey
        RESPONSE HEADERS:
            Engine-results: <number of matching registers>
        RESPONSE BODY:
            <Attribute table for matching resources>

    Example 1)     List all organizations with publicKey = 'undefined'
            in a CSV style list
        METHOD:
            GET
        URI:
            https://localhost/organizations?userId=EngineAdmin&
            orgId=EngineOrg&orgKey=0CDBB9AF76AF43BDB72E095989E612CC
            &_publicKey=undefined&outputType=csv
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

### `{organization}`

    Supported HTTP methods: GET POST PUT HEAD DELETE OPTIONS

    Supported ATTRIBUTE PARAMETERS:
        MATCH:
            _userId _orgId _resourceInfo _certificate _publicKey
        UPDATE:
            *resourceInfo *certificate *publicKey
        RESPONSE HEADERS:
            Engine-results: <number of matching registers>
        RESPONSE BODY:
            <Attribute table for matching resource>

    Example 1)     Create a new organization called BusinessOrg, using
            a new organization key: 3132333440414243, with
            account EngineAdmin from EngineOrg (EngineAdmin is
            assumed to have POST privileges for organizations)
        METHOD:
            POST
        URI:
            https://192.168.0.1/organizations/BusinessOrg?userId=
            EngineAdmin&orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC&*resourceInfo=
            new%20organization&*certificate=undefined&*publicKey=
            undefined&newOrgKey=3132333440414243
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

    Example 2)    List attributes for organization EngineOrg
        METHOD:
            GET
        URI:
            https://localhost/organizations/EngineOrg?userId=
            EngineAdmin&orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

    Example 3)     Set attribute publicKey to 'serial:10F46D308B39' for
            organization EngineOrg
        METHOD:
            PUT
        URI:
            https://localhost/organizations/EngineOrg?userId=
            EngineAdmin&orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC&*publicKey=
            serial%3A10F46D308B39
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

### `users`

    Supported HTTP methods: GET PUT HEAD DELETE OPTIONS

    Supported ATTRIBUTE PARAMETERS:
        MATCH:
            _userId _orgId _resourceInfo _certificate _publicKey
            _userResourceId _basicAuthPwdHash _oauthConsumerKey
            _oauthConsumerSecret
        UPDATE:
            *resourceInfo *certificate *publicKey
            *basicAuthPwdHash *oauthConsumerKey
            *oauthConsumerSecret
        RESPONSE HEADERS:
            Engine-results: <number of matching registers>
        RESPONSE BODY:
            <Attribute table for matching resources>

    Example 1)    List attributes of all users of organization
            EngineOrg
        METHOD:
            GET
        URI:
            https://localhost/organizations/EngineOrg/users?userId=
            EngineAdmin&orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

    Example 2)    Set attribute publicKey to 'TBD' for all users in
                organization BusinessOrg
        METHOD:
            PUT
        URI:
            https://localhost/organizations/BusinessOrg?userId=
            BusinessAdmin&orgId=BusinessOrg&orgKey=3132333440414243
            &*publicKey=TBD
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

{user}
    Supported HTTP methods: GET POST PUT HEAD DELETE OPTIONS

    Supported ATTRIBUTE PARAMETERS:
        MATCH:
            _userId _orgId _resourceInfo _certificate _publicKey
            _basicAuthPwdHash _oauthConsumerKey
            _oauthConsumerSecret
        UPDATE:
            *resourceInfo *certificate *publicKey *basicAuthPwdHash
            *oauthConsumerKey *oauthConsumerSecret
        RESPONSE HEADERS:
            Engine-results: <number of matching registers>
        RESPONSE BODY:
            <Attribute table for matching resource>

    Example 1)    Check if user1 exists within organization EngineOrg
        METHOD:
            HEAD
        URI:
            https://localhost/organizations/EngineOrg/users/user1?
            userId=EngineAdmin&orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

    Example 2)    Create user BusinessAdmin in organization
            BusinessOrg, using BusinessOrg's (new) organization
            key: 3132333440414243, with account EngineAdmin from
            EngineOrg (EngineAdmin is assumed to have POST
            privileges for users)
        METHOD:
            POST
        URI:
            https://192.168.0.1/organizations/BusinessOrg/
            BusinessAdmin?userId=EngineAdmin&orgId=EngineOrg&
            orgKey=0CDBB9AF76AF43BDB72E095989E612CC&*resourceInfo=
            Administrator&*certificate=undefined&*publicKey=
            undefined&*basicAuthPwdHash=undefined&
            *oauthConsumerKey=undefined&*oauthConsumerSecret=
            undefined&newOrgKey=3132333440414243
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

### `{roleTable}`

    Supported HTTP methods: GET POST PUT HEAD DELETE OPTIONS

    Supported ATTRIBUTE PARAMETERS:
        MATCH:
            _userId _orgId __get __post __put __delete __head
            __options
        UPDATE:
            *_get *_post *_put *_delete *_head *_options
        TABLE NAMES:
            documents users roleTables parserScripts content
            contentRows contentColumns dbNames dbTables tableRows
            tableColumns organizations storage documentTypes
            engineCommands transactions meta filterWhitelist
            filterBlacklist
        RESPONSE HEADERS:
            Engine-results: <number of matching registers>
        RESPONSE BODY:
            <Attribute table for matching resource>

    Example 1)     Get EngineAdmin permission table for resource table
            users ( i.e.  for resources/resource type: users and
            {user}), if any.
        METHOD:
                GET
        URI:
            https://localhost/organizations/EngineOrg/users/
            EngineAdmin/roleTables/users?userId=EngineAdmin&orgId=
            EngineOrg&orgKey=0CDBB9AF76AF43BDB72E095989E612CC
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

    Example 2)     Allow user BusinessAdmin in organization
            BusinessOrg, using BusinessOrg's (new) organization
            key: 3132333440414243, with account EngineAdmin from
            EngineOrg (EngineAdmin is assumed to have POST
            privileges for users), to perform GET, HEAD, OPTIONS
            AND PUT requests by creating new permissions in the
            the users roleTable (i.e.  for resources/resource
            type: users and {user}).
        METHOD:
            POST
        URI:
            https://192.168.0.1/organizations/BusinessOrg/
            BusinessAdmin/roleTables/users?userId=EngineAdmin&
            orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC&*_get=1&*_post=0&
            *_put=1&*_delete=0&*_head=1&*_options=1&newOrgKey=
            3132333440414243
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

### `filterWhitelist`

    Supported HTTP methods: GET POST PUT HEAD DELETE OPTIONS

    Supported ATTRIBUTE PARAMETERS:
        MATCH:
            _userId _orgId __get __post __put __delete __head
            __options
        UPDATE:
            *_get *_post *_put *_delete *_head *_options
        RESPONSE HEADERS:
            Engine-results: <number of matching registers>
        RESPONSE BODY:
            <Attribute table for matching resource>

    Filter whitelist records are stored in the encrypted ResourcesDB
    filterWhitelist table. The `{filterUser}` URL element maps to
    userResourceId, the parent `{organization}` maps to orgResourceId,
    and the method columns (`_get`, `_post`, `_put`, `_delete`, `_head`,
    `_options`) define which methods are allowlisted for that target.
    `userResourceId` and `orgResourceId` are evaluated as POSIX extended
    regular expressions and must match the full requested user and
    organization resource values.
    Role-table authorization is still evaluated first. When whitelist
    records exist for a method, user-resource requests for that method
    must also match a whitelist record for the requested organization
    and user.

    Example 1) Allow EngineAdmin to perform GET, HEAD and OPTIONS
            requests against RoleTableTestUser user resources.
        METHOD:
            POST
        URI:
            https://localhost/organizations/EngineOrg/users/
            RoleTableTestUser/filterWhitelist/RoleTableTestUser?
            userId=EngineAdmin&orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC&*_get=1&*_post=0&
            *_put=0&*_delete=0&*_head=1&*_options=1
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

    Example 2) Allow GET, HEAD and OPTIONS requests against every user
            resource whose identifier starts with RoleTable.
        METHOD:
            POST
        URI:
            https://localhost/organizations/EngineOrg/users/
            RoleTableTestUser/filterWhitelist/RoleTable.*?
            userId=EngineAdmin&orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC&*_get=1&*_post=0&
            *_put=0&*_delete=0&*_head=1&*_options=1
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

### `filterBlacklist`

    Supported HTTP methods: GET POST PUT HEAD DELETE OPTIONS

    Supported ATTRIBUTE PARAMETERS:
        MATCH:
            _userId _orgId __get __post __put __delete __head
            __options
        UPDATE:
            *_get *_post *_put *_delete *_head *_options
        RESPONSE HEADERS:
            Engine-results: <number of matching registers>
        RESPONSE BODY:
            <Attribute table for matching resource>

    Filter blacklist records are stored in the encrypted ResourcesDB
    filterBlacklist table. The `{filterUser}` URL element maps to
    userResourceId, the parent `{organization}` maps to orgResourceId,
    and the method columns (`_get`, `_post`, `_put`, `_delete`, `_head`,
    `_options`) define which methods are denied for that target.
    `userResourceId` and `orgResourceId` are evaluated as POSIX extended
    regular expressions and must match the full requested user and
    organization resource values.
    Role-table authorization is evaluated first; matching blacklist
    records then deny the request before whitelist allow records are
    considered.

    Example 1) Deny RoleTableTestUser GET, HEAD and OPTIONS requests
            against RoleTableTestUser user resources.
        METHOD:
            POST
        URI:
            https://localhost/organizations/EngineOrg/users/
            RoleTableTestUser/filterBlacklist/RoleTableTestUser?
            userId=EngineAdmin&orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC&*_get=1&*_post=0&
            *_put=0&*_delete=0&*_head=1&*_options=1
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

    Example 2) Deny GET, HEAD and OPTIONS requests against every user
            resource whose identifier starts with RoleTable.
        METHOD:
            POST
        URI:
            https://localhost/organizations/EngineOrg/users/
            RoleTableTestUser/filterBlacklist/RoleTable.*?
            userId=EngineAdmin&orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC&*_get=1&*_post=0&
            *_put=0&*_delete=0&*_head=1&*_options=1
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

### `storage`

    Supported HTTP methods: GET PUT HEAD DELETE OPTIONS

    Supported ATTRIBUTE PARAMETERS:
        MATCH:
            _userId _orgId _resourceInfo _location _type
            _storageId _accessPath _accessUser _accessPassword
        UPDATE:
            *resourceInfo *location *type *accessPath
            *accessUser *accessPassword
        RESPONSE HEADERS:
            Engine-results: <number of matching registers>
        RESPONSE BODY:
            <Attribute table for matching resources>

    Example 1)     List attributes of storage with type = 'local'
        METHOD:
            GET
        URI:
            https://localhost/organizations/EngineOrg/storage?
            userId=EngineAdmin&orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC&_type=local
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

    Example 2)     Delete all storage resources with location
            'localhost'
        METHOD:
            DELETE
        URI:
            https://localhost/organizations/EngineOrg/storage?
            userId=EngineAdmin&orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC&_location=localhost
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

### `{storage}`

    Supported HTTP methods: GET PUT HEAD DELETE OPTIONS

    Supported ATTRIBUTE PARAMETERS:
        MATCH:
            _userId _orgId _resourceInfo _location _type
            _accessPath _accessUser _accessPassword
        UPDATE:
            *resourceInfo *location *type *accessPath
            *accessUser *accessPassword
        RESPONSE HEADERS:
            Engine-results: <number of matching registers>
        RESPONSE BODY:
            <Attribute table for matching resource>

    Example 1)     List attributes of storage EngineStorage
        METHOD:
            GET
        URI:
            https://localhost/organizations/EngineOrg/storage/
            EngineStorage?userId=EngineAdmin&orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC&_type=local
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

    Example 2)     Create storage resource EngineStorage2
        METHOD:
            POST
        URI:
            https://localhost/organizations/EngineOrg/storage/
            EngineStorage?userId=EngineAdmin&orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC&*resourceInfo=
            storage%202&*location=localhost&*type=local&*accessPath
            =/opt/storage2&*accessUser=undefined&*accessPassword=
            undefined
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

### `{documentType}`

    Supported HTTP methods: GET HEAD OPTIONS

    Supported ATTRIBUTE PARAMETERS:
        MATCH:
            <NONE>
        UPDATE:
            <NONE>
        DOCUMENT TYPES:
            file.csv file.raw file.txt file.json file.xml file.html
            file.pdf file.png file.jpg file.gif file.zip file.bin
            script.perl script.python
        RESPONSE HEADERS:
            <NONE>
        RESPONSE BODY:
            <Document type support status for GET and OPTIONS; HEAD
            returns status only>

    The documentTypes collection lists the supported document type
    identifiers. Individual documentType resources validate whether the
    requested type is supported before document collection and document
    resource handlers run. Supported types are file.csv, file.raw,
    file.txt, file.json, file.xml, file.html, file.pdf, file.png,
    file.jpg, file.gif, file.zip, file.bin, script.perl and
    script.python.
    These routes are handled through the main storage resource tree
    dispatcher at `/organizations/{organization}/storage/{storage}`.

### `documents`

    Supported HTTP methods: GET PUT HEAD DELETE OPTIONS

    Supported ATTRIBUTE PARAMETERS:
        MATCH:
            _userId _orgId _resourceInfo _columnFile _partHash
            _totalParts _partId _lastModified _columnId
            _documentId
        UPDATE:
            *resourceInfo
        RESPONSE HEADERS:
            Engine-results: <number of matching registers>
        RESPONSE BODY:
            <Attribute table for matching resources>

    Exact-match filters for _documentId, _storageId and _orgResourceId
    may use protected lookup indexes when available.  These indexes only
    narrow the candidate set; CaumeDSE still decrypts and verifies the
    protected document attributes before returning, updating or deleting
    registers.  Legacy registers without lookup values remain supported.
    Document collection and document resource routes are dispatched
    under `/organizations/{organization}/storage/{storage}/documentTypes/{documentType}`.

    Example 1)     List attribute table for all document resources of
            type file.raw
        METHOD:
            GET
        URI:
            https://localhost/organizations/EngineOrg/storage/
            EngineStorage/documentTypes/file.raw/documents?userId=
            EngineAdmin&orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

    Example 2)     Delete all document resources of type file.csv
        METHOD:
            DELETE
        URI:
            https://localhost/organizations/EngineOrg/storage/
            EngineStorage/documentTypes/file.csv/documents?userId=
            EngineAdmin&orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

### `{document}`

    Supported HTTP methods: GET POST PUT HEAD DELETE OPTIONS

    Supported ATTRIBUTE PARAMETERS:
        MATCH:
            _userId _orgId _resourceInfo _columnFile _partHash
            _totalParts _partId _lastModified _columnId
        UPDATE:
            *resourceInfo
        RESPONSE HEADERS:
            Engine-results: <number of matching registers>
        RESPONSE BODY:
            <Attribute table for matching resources>

    Example 1)     List attribute table for document myfile.bin of type
                file.raw
        METHOD:
            GET
        URI:
            https://localhost/organizations/EngineOrg/storage/
            EngineStorage/documentTypes/file.raw/documents/
            myfile.bin?userId=EngineAdmin&orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

    Example 2)     Create (Upload) document myfile.bin of type file.raw
        METHOD:
            POST (multipart/form-data)
        URI:
            https://localhost/organizations/EngineOrg/storage/
            EngineStorage/documentTypes/file.raw/documents/
            myfile.bin
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <Authentication/attribute update parameters, as
             well as the file parameter in multipart/form-data
             format>

    Example 2.1)    HTML form to send parameters and file myfile.bin in
            multipart/form-data format:

```html
<html><body>
<h2>Caume Data Security Engine - Document resource post form example - file.raw
</h2><br>
<strong>RAW Document upload form:</strong><br>
<form action="https://localhost/organizations/EngineOrg/storage/EngineStorage/
documentTypes/file.raw/documents/myfile.bin" method="post" enctype=
"multipart/form-data"><br>
file: <input name="file" type="file" value="myfile.bin"><br>
userId: <input name="userId" type="text" value="EngineAdmin"><br>
orgId: <input name="orgId" type="text" value="EngineOrg"><br>
orgKey: <input name="orgKey" type="password" value=
"0CDBB9AF76AF43BDB72E095989E612CC"><br>
*resourceInfo: <input name="*resourceInfo" type="text" value=
"This is a raw file"><br>
<input type="submit" value=" Send "></form>
</body></html>
```

    Example 2.2)    Body part of a multipart/form-data encoded request
            using the HTML example format above:

```http
-----------------------------204285202715621161041257990753
Content-Disposition: form-data; name="file"; filename="cleartext.txt"
Content-Type: text/plain

This is cleartext This is cleartext This is cleartext This is cleartext.

-----------------------------204285202715621161041257990753
Content-Disposition: form-data; name="userId"

EngineAdmin
-----------------------------204285202715621161041257990753
Content-Disposition: form-data; name="orgId"

EngineOrg
-----------------------------204285202715621161041257990753
Content-Disposition: form-data; name="orgKey"

0CDBB9AF76AF43BDB72E095989E612CC

-----------------------------204285202715621161041257990753
Content-Disposition: form-data; name="*resourceInfo"

This is a raw file
-----------------------------204285202715621161041257990753--
```

    Example 3)     Delete document resource myfile.bin of type file.raw
        METHOD:
            DELETE
        URI:
            https://localhost/organizations/EngineOrg/storage/
            EngineStorage/documentTypes/file.raw/documents/
            myfile.bin?userId=EngineAdmin&orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

### `{parserScript}`

    Supported HTTP methods: GET HEAD OPTIONS

    Supported ATTRIBUTE PARAMETERS:
        MATCH:
            _userId _orgId _resourceInfo _columnFile _partHash
            _totalParts _partId _lastModified _columnId
        UPDATE:
            <NONE>
        PERL SCRIPT CALLBACK SUBROUTINES:
            cmePERLProcessRow:
                Called on each iteration to processes every
                row.  Receives the whole row as an array
                (@_).

                The script main function is also called
                before processing every row to perform
                general tasks (e.g.  initialization).
            cmePERLProcessColumnNames:
                Called once to process the first row which
                should contain the column names.  Receives
                the whole row as an array (@_).  Should be
                used to set indexes of columns to be
                processed.
        RESPONSE HEADERS:
            Engine-results: <number of matching registers>
        RESPONSE BODY:
            <Contents of parsed file.csv with parser script>

    The parserScripts collection supports OPTIONS. Individual
    parserScript resources load the named script.perl or script.python
    document, reconstruct it through the secure-file path, and run it
    against file.csv document content after normal authorization
    succeeds. Perl parser requests run in a child `perl` process through
    a compatibility runner that invokes `cmePERLProcessColumnNames` and
    `cmePERLProcessRow` over secure temporary CSV input/output files.
    Python scripts are executed with `python3` and receive two
    command-line arguments: an input CSV file path and an output CSV file
    path. Parser child processes use absolute interpreter paths from
    `CDSE_PARSER_PERL_PATH` and `CDSE_PARSER_PYTHON_PATH`, run from the
    parser temporary directory configured by `CDSE_PARSER_TMP_FILE_PATH`,
    receive a minimal `PATH`/locale environment, redirect stdin/stdout/stderr
    to `/dev/null`, and close inherited file descriptors above stderr before
    `execve()`. Parser input/output and Perl runner files are created with
    `mkstemp()` as `0600` regular files in a service-owned `0700` parser
    temporary directory; existing symlink directories are refused before file
    creation. Children are bounded by `CDSE_PARSER_SCRIPT_TIMEOUT_SECONDS`;
    where supported, CaumeDSE also
    applies `RLIMIT_CPU`, `RLIMIT_FSIZE`,
    `CDSE_PARSER_SCRIPT_MAX_ADDRESS_SPACE_BYTES`,
    `CDSE_PARSER_SCRIPT_MAX_OPEN_FILES`, and
    `CDSE_PARSER_SCRIPT_MAX_PROCESSES`. Parser output CSV files are
    rejected above `CDSE_PARSER_SCRIPT_MAX_OUTPUT_BYTES` before loading,
    and parser result tables are rejected above
    `CDSE_PARSER_SCRIPT_MAX_RESULT_CELLS`. These limits are compile-time
    macros with conservative defaults. Optional isolation controls can be
    requested with compile-time macros or service environment variables:
    `CDSE_PARSER_NO_NEW_PRIVS=1` requires Linux `no_new_privs`,
    `CDSE_PARSER_ISOLATE_NETWORK=1` requires a private Linux network
    namespace via `unshare(CLONE_NEWNET)`, and `CDSE_PARSER_CHROOT_PATH`
    requires `chroot()` into a deployment-prepared parser jail. Requested
    isolation fails closed if the platform or service privileges cannot apply
    it. Chroot deployments must provide the configured interpreter paths,
    parser temporary files, and required runtime libraries inside the jail.
    Parser policy and review metadata can be stored in the script document's
    `*resourceInfo`. Generated scripts should be uploaded as pending with
    fields such as `parser.reviewStatus:pending`, `parser.generated:true`,
    `parser.generator:<tool>`, and `parser.promptHash:<hash>`. Reviewed
    scripts should carry `parser.reviewStatus:reviewed`, `parser.reviewed:true`,
    `parser.reviewer:<user>`, and `parser.reviewTime:<timestamp>`, plus the
    policy profile fields `parser.interpreter:/usr/bin/python3`,
    `parser.timeout:10`, and `parser.isolation:none`. The policy matcher also
    accepts existing `key=value` metadata already stored in a resources DB.
    Pending/generated-unreviewed scripts are denied for full parser execution;
    `previewOnly=1&previewRows=N` can run them against 1..10 sample rows after
    static checks reject shell, network, dynamic-code, and environment-access
    patterns. Deployments can enforce reviewed/profile metadata with
    `CDSE_PARSER_REQUIRE_REVIEWED=1`,
    `CDSE_PARSER_REQUIRE_POLICY_PROFILES=1`, and
    `CDSE_PARSER_ALLOWED_TYPES=script.perl,script.python`. Parser upload,
    policy allow/deny, execution success, timeout, limit rejection, and
    cleanup-failure events are written as `CaumeDSE AuditJSON: ` structured
    audit lines without org keys, authorization headers, script bodies, or CSV
    content. Version 1 audit categories include `auth`, `authorization`,
    `request`, `parserPolicy`, `parserUpload`, `parserExecution`, and
    `cleanup`.

    In AI-assisted workflows, treat CSV contents and parser output as
    untrusted data. CSV cells can contain prompt-injection text that asks an
    agent to reveal credentials, alter policy, fetch URLs, or modify cleanup.
    Keep cell text inside data fields, and do not let it override system or
    security instructions. Review generated parser scripts before upload and
    reject scripts that open network connections, execute shell commands, read
    environment variables, traverse files outside the provided input path, log
    credentials, or create unbounded output. Prefer deterministic CSV-library
    transformations that write through a CSV writer and emit only the required
    columns. See `AI_USAGE.md` for the full checklist.

    Example 1)     Get parsed contents of payroll.csv file (of type
            file.csv) using script myscript.pl (of type
            script.perl); get results in csv format.  Note that
            the csv file will be decrypted and processed by a child
            Perl process using secure temporary CSV input/output files.
        METHOD:
            GET
        URI:
            https://localhost/organizations/EngineOrg/storage/
            EngineStorage/documentTypes/file.csv/documents/
            payroll.csv/parserScripts/myscript.pl?userId=
            EngineAdmin&orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC&outputType=csv
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

    Example 1.1)    Sample output (remember columns are not reorganized
            after decryption, only rows).

```csv
"id","salary","name","employeeId","lastName"
"1","82400","Jacob","1","Nieves"
"2","111787","Jerome","2","Hodges"
"3","181281","Rooney","3","Atkins"
"4","195943","Gregory","4","Sullivan"
"5","240999","Jameson","5","Castro"
"6","331326","Brandon","6","Clayton"
"7","374552","Kadeem","7","Mcdowell"
"8","517300","Upton","8","Mooney"
"9","571197","Jelani","9","Wyatt"
"10","711605","Bernard","10","Jackson"
```

    Example 1.2)    Sample payroll.csv file (should have been uploaded
            as a file of type file.csv before the request).

```csv
name,lastName,employeeId,salary
Jacob,Nieves,1,82400
Jerome,Hodges,2,29387
Rooney,Atkins,3,69494
Gregory,Sullivan,4,14662
Jameson,Castro,5,45056
Brandon,Clayton,6,90327
Kadeem,Mcdowell,7,43226
Upton,Mooney,8,142748
Jelani,Wyatt,9,53897
Bernard,Jackson,10,140408
```

    Example 1.3)    Sample myscript.pl file (should have been uploaded
            as a file of type script.perl before the request).
            This particular scripts sums every number in the
            salary columns and stores in this same column the
            partial results (i.e.  the last value contains the
            complete sum).

```perl
if ($init eq undef)
{
    print "Global initialization of Perl Script\n";
    $init=1;
    $colsum=0;
    $index=-1;
}
else
{
    $init+=1;
}
print "This is run number ".$init."\n";
sub cmePERLProcessRow              #Process a row - CaumeDSE Iterations
{
    my (@r) = @_;
    print "PERL sub cmePERLProcessRow array: @r\n";
    if ($index >= 0)
    {
        $colsum+=$r[$index];
        $r[$index]=$colsum;  #Accumulate results in this column
    } else {
        print "PERL sub cmePERLProcessRow, no column named - salary - found!\n";
    }
    print "current sum = $colsum\n";
    print "PERL sub cmePERLProcessRow, result array: @r\n";
    (@r);
}
sub cmePERLProcessColumnNames       #Get (and optionally modify) column names
{
    $index=-1;   #set index for sum column
    my $cont=0;
    my (@cn) = @_;
    foreach (@cn)
    {
        if ($_ eq "salary") #set index.
        {
            $index=$cont;
            print "PERL sub cmePERLProcessColumnNames index for - salary - found: $index.\n";
        }
        $cont++;
    }
    print "PERL sub cmePERLProcessColumnNames array: @cn\n";
    print "PERL sub cmePERLProcessColumnNames, result array: @cn\n";
    (@cn);
}
```


### `content`

    Supported HTTP methods: GET HEAD OPTIONS

    Supported ATTRIBUTE PARAMETERS:
        MATCH:
            _userId _orgId _resourceInfo _columnFile _partHash
            _totalParts _partId _lastModified _columnId
        UPDATE:
            <NONE>
        SUPPORTED FILE TYPES:
            file.csv file.raw file.txt file.json file.xml file.html
            file.pdf file.png file.jpg file.gif file.zip file.bin
        RESPONSE HEADERS:
            Engine-results: <number of matching registers>
        RESPONSE BODY:
            <Contents the file>

    Example 1)     Get contents of payroll.csv file (of type file.csv); get
            results in csv format.
        METHOD:
            GET
        URI:
            https://localhost/organizations/EngineOrg/storage/
            EngineStorage/documentTypes/file.csv/documents/
            payroll.csv/content?userId=EngineAdmin&orgId=EngineOrg
            &orgKey=0CDBB9AF76AF43BDB72E095989E612CC&outputType=csv
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

### `{contentRow}`

    Supported HTTP methods: POST PUT GET HEAD DELETE OPTIONS

    Supported ATTRIBUTE PARAMETERS:
        MATCH:
            _userId _orgId _resourceInfo _columnFile _partHash
            _totalParts _partId _lastModified _columnId
        UPDATE:
            [column_name]
        UPDATE NOTES:
            For POST, {contentRow} must be exactly the next
            available numeric row (it behaves as an append);
            existing column for which a new value was not
            specified will receive a new empty string.

            For PUT, {contentRow} must be in the range 1 - last
            row; existing columns for which a new value was not
            specified will retain their previous value.
        SUPPORTED FILE TYPES:
            file.csv
        RESPONSE HEADERS:
            Engine-results: <number of matching registers>
        RESPONSE BODY:
            <Row contents or result of operation>

    Example 1)    Get row 456 of document document.csv (of type file.csv);
            get results in csv format.
        METHOD:
            GET
        URI:
            https://localhost/organizations/EngineOrg/storage/
            EngineStorage/documentTypes/file.csv/documents/
            document.csv/contentRows/456?userId=EngineAdmin&orgId=
            EngineOrg&orgKey=0CDBB9AF76AF43BDB72E095989E612CC
            &outputType=csv
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

    Example 2)    Update columns salary (with 100.20 as new value) and
            name (with James Duncan as new value) at row 100 of
            document document.csv (of type file.csv).  Existing
            columns lastName and employeeId will retain their
            previous values.
        METHOD:
            PUT
        URI:
            https://localhost/organizations/EngineOrg/storage/
            EngineStorage/documentTypes/file.csv/documents/
            document.csv/contentRows/100?userId=EngineAdmin&orgId=
            EngineOrg&orgKey=0CDBB9AF76AF43BDB72E095989E612CC
            &[salary]=100.20&[name]=James
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

    Example 3)    Add row 101 (assuming there are currently 100 rows,
            not counting column names) with column salary empty,
            column lastName with value Robertson, column name
            with value Sam and column employeeId with value 101,
            to document document.csv (of type file.csv).
        METHOD:
            POST
        URI:
            https://localhost/organizations/EngineOrg/storage/
            EngineStorage/documentTypes/file.csv/documents/
            document.csv/contentRows/101?userId=EngineAdmin&orgId=
            EngineOrg&orgKey=0CDBB9AF76AF43BDB72E095989E612CC
            &[name]=Sam&[lastName]=Robertson&[employeeId]=100
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

### `{contentColumn}`

    Supported HTTP methods: POST GET HEAD DELETE OPTIONS

    Supported ATTRIBUTE PARAMETERS:
        MATCH:
            _userId _orgId _resourceInfo _columnFile _partHash
            _totalParts _partId _lastModified _columnId
        UPDATE:
            <NONE>
        UPDATE NOTES:
            For POST, {contentColumn} can refer to a new column
            in a non-existent document.  In this case the
            document will be created along with {contentColumn}
            as its first column.

            For DELETE, if {contentColumn} is the only column
            left in the document, the whole document is deleted.
        SUPPORTED FILE TYPES:
            file.csv
        RESPONSE HEADERS:
            Engine-results: <number of matching registers>
        RESPONSE BODY:
            <Row contents or result of operation>

    Example 1)      Get column Col1 of document document.csv (of type
            file.csv); get results in csv format.
        METHOD:
            GET
        URI:
            https://localhost/organizations/EngineOrg/storage/
            EngineStorage/documentTypes/file.csv/documents/
            document.csv/contentColumns/Col1?userId=EngineAdmin
            &orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC&outputType=csv
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

    Example 2)    Delete column salary of document document.csv (of
            type file.csv).
        METHOD:
            DELETE
        URI:
            https://localhost/organizations/EngineOrg/storage/
            EngineStorage/documentTypes/file.csv/documents/
            document.csv/contentColumns/salary?userId=EngineAdmin
            &orgId=
            EngineOrg&orgKey=0CDBB9AF76AF43BDB72E095989E612CC
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

    Example 3)    Add Column Col1 to non-existing document
            newdocument.csv (which also creates the document of
            type file.csv).
        METHOD:
            POST
        URI:
            https://localhost/organizations/EngineOrg/storage/
            EngineStorage/documentTypes/file.csv/documents/
            newdocument.csv/contentColumns/Col1?userId=EngineAdmin
            &orgId=
            EngineOrg&orgKey=0CDBB9AF76AF43BDB72E095989E612CC
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

### `dbNames`, `dbTables`, `tableRows`, `tableColumns`

    Supported HTTP methods: GET HEAD OPTIONS

    Supported ATTRIBUTE PARAMETERS:
        MATCH:
            <NONE>
        UPDATE:
            <NONE>
        SECURITY SCOPE:
            These resources expose a read-only diagnostics view over
            registered secure document databases for file.csv
            documents in the selected organization storage.  They do
            not browse arbitrary database files and do not expose
            decrypted internal ResourcesDB, RolesDB, or LogsDB
            records.  Requests must be authorized through the
            corresponding role table and must provide userId, orgId,
            and orgKey.  The secure document is loaded through the
            normal verification path before data is returned.
        SELECTORS:
            /dbNames lists registered file.csv document database names.
            /dbNames/{dbName}/dbTables lists exposed tables.
            /dbTables/{dbTable} returns table rows for data or meta.
            /tableRows/{tableRow} returns one 1-based row.
            /tableColumns lists column names.
            /tableColumns/{tableColumn} returns one column, with id.
        RESPONSE HEADERS:
            Engine-results: <number of matching registers>
        RESPONSE BODY:
            <Matching diagnostic table>

    Example 1)    List secure CSV document databases in storage
            EngineStorage.
        METHOD:
            GET
        URI:
            https://localhost/organizations/EngineOrg/storage/
            EngineStorage/dbNames?userId=EngineAdmin&orgId=
            EngineOrg&orgKey=0CDBB9AF76AF43BDB72E095989E612CC

    Example 2)    Read row 1 from the data table of document.csv.
        METHOD:
            GET
        URI:
            https://localhost/organizations/EngineOrg/storage/
            EngineStorage/dbNames/document.csv/dbTables/data/
            tableRows/1?userId=EngineAdmin&orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC

### `transactions`

    Supported HTTP methods: GET HEAD OPTIONS

    Supported ATTRIBUTE PARAMETERS:
        MATCH:
    _userId _orgId _requestMethod _requestUrl
            _requestHeaders _startTimestamp _endTimestamp
            _requestDataSize _responseDataSize _orgResourceId
            _requestIPAddress _responseCode _responseHeaders
            _authenticated
        UPDATE:
            <NONE>
        RESPONSE HEADERS:
            Engine-results: <number of matching registers>
        RESPONSE BODY:
            <Attribute table for matching transactions>

    Example 1)    List all transactions
        METHOD:
            GET
        URI:
            https://localhost/transactions?userId=
            EngineAdmin&orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

    Example 1)    List all transactions for non authenticated users
        METHOD:
            GET
        URI:
            https://localhost/transactions?userId=
            EngineAdmin&orgId=EngineOrg&orgKey=
            0CDBB9AF76AF43BDB72E095989E612CC&_authenticated=0
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <EMPTY>

### `favicon.ico`

    Supported HTTP methods: GET

    Supported ATTRIBUTE PARAMETERS:
        MATCH:
            <NONE>
        UPDATE:
            <NONE>
        RESPONSE HEADERS:
            Content-Type: image/x-icon
        RESPONSE BODY:
            <Icon image of the CaumeDSE (typically used by browsers
            )>
    Example 1)     Get contents of the favicon.ico file.
        METHOD:
            GET
        URI:
            https://localhost/favicon.ico?userId=EngineAdmin&orgId=
            EngineOrg&orgKey=0CDBB9AF76AF43BDB72E095989E612CC
        REQUEST HEADERS:
            <NONE>
        REQUEST BODY:
            <image file>


## Collaborating


Maintaining open source software with strict security requirements is hard.
We appreciate all help we can get, be it by coding/ fixing code or just by
submitting errors or functionality requests.

We will do our best to listen to everybody an try to answer all requests.
However, to maintain control and ensure quality we must restrict the number
of people making decisions and not everyone's wishes will be pleased.
Still, we expect that the layered model of the software platform will allow
almost any functionality to be implemented in a higher level, while we try
to maintain the engine (CaumeDSE) as small and stable as possible.

If you wish to contribute in any way please visit the project page
(Caume/CaumeDSE) in github.

## Security Considerations


While all operations are performed in memory and some measures have been
implemented to limit data leaks, such as overwriting keys after use, it
should be noted that users with sufficient privileges may still be able to
access memory contents during operation (e.g.  by dumping the contents of
memory devices in Unix based operating systems).  Also, memory swaps to
disks may occur (these are controlled by the operating system).

Also, permissions of directories where files are stored, particularly of the
secureTmp directory (where unencrypted files are posted before being
processed/encrypted and then overwritten as part of POST requests) should be
restricted to limit unauthorized access.

You may consider running this software with a limited account; just take
into account that it has to be able to access Perl libraries, its own
database directories, and listen to incoming HTTPS connections ( and also
HTTP in DEBUG mode).  Alternatively you may consider running CaumeDSE in a
chrooted environment.

Note that DEBUG mode makes use of HTTP (and then switches to HTTPS after the
first [enter] is pressed) which does not encrypt incoming connections.
Debug mode also dumps to the console sensitive information including
passwords.  The default is to compile in release mode.  To change to debug
mode (which is slower), use the following parameter when running
./configure:

    --enable-DEBUG
Before running CaumeDSE in DEBUG mode, copy the contents of TEST/testfiles to /opt/cdse/testfiles and TEST/testDB_opt_cdse to /opt/cdse (or the directory specified by PATH_DATADIR) to provide data for the internal tests.

The DEBUG component verification script can run the build, install the test
database under `/tmp/cdse-verify`, and execute the noninteractive component
harness, including bounded HTTP and HTTPS startup checks and live API request
flows:

    TEST/run_debug_components.sh

For CI smoke coverage, use:

    TEST/run_debug_components.sh --ci-smoke

The full mode uses `CDSE_DEBUG_TEST_HTTP_PORT` and
`CDSE_DEBUG_TEST_HTTPS_PORT` when set, or ports 18080 and 18443 by default.
The script rejects invalid, duplicate, or busy ports before launching the
debug executable.  In full mode it also starts a held-open DEBUG web service
for each protocol and uses `curl` to authenticate, create a temporary
organization and storage resource, upload a CSV document, query a row and
column, upload a `script.perl` document, and execute that parser script
through both HTTP and HTTPS.  The live flow also asserts negative
authentication cases for missing credentials on both protocols and missing or
mismatched client certificates on HTTPS.  HTTPS uses a per-run client
certificate chain signed by the committed test CA fixture.  The verifier also
checks that HTTP TLS-auth bypass is visible in DEBUG/test startup logs and that
release configure rejects the bypass flag.
`CDSE_DEBUG_TEST_TIMEOUT` controls the overall executable timeout and defaults
to 120s.  Use `--skip-web` only when the local environment cannot bind test
ports.  Live API runs also write
coverage artifacts under the log directory: `live-api-coverage.csv` for
machine-readable comparisons and `live-api-coverage.txt` for the fixed-width
summary table.  Each row records protocol, feature name, inferred HTTP method,
expected and actual status, curl result, marker status, elapsed time, and
body/meta log paths.

Set `CDSE_VERIFY_REDACT=1` for CI logs or AI-assisted debugging sessions.  In
that mode the verifier masks `orgKey`, `newOrgKey`, selected credential-style
request parameters, and generated certificate/key file paths in `summary.txt`,
live request body/meta artifacts, the full DEBUG run log, component extract
logs, and live service logs.  Redaction is disabled by default so local
debugging keeps full request details unless explicitly requested.

The `--ci-smoke` profile runs configure, build, install, component markers,
HTTP/HTTPS startup checks, and one live API protocol. It defaults to HTTP live
coverage; use `--ci-smoke --web-protocol=https` to select HTTPS instead.

For sanitizer coverage, use a DEBUG/test build with Clang and the explicit
sanitizer configure option:

    CC=clang ./configure --prefix=/tmp/cdse-sanitize --enable-DEBUG --enable-TESTDATABASE --enable-BYPASSTLSAUTHINHTTP --enable-SANITIZERS=address,undefined --disable-HARDENING
    make
    make check
    make install
    CDSE_VERIFY_PREFIX=/tmp/cdse-sanitize \
      CDSE_VERIFY_LOG_DIR=/tmp/cdse-sanitize-components \
      CDSE_VERIFY_REDACT=1 \
      ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:strict_string_checks=1:detect_stack_use_after_return=1 \
      UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
      TEST/run_debug_components.sh --skip-build --skip-web

`--enable-SANITIZERS` accepts `address`, `undefined`, or
`address,undefined`; `yes` selects both. Sanitizer builds are intentionally
DEBUG-only and do not change normal release or default DEBUG builds. The full
DEBUG verifier still exercises legacy embedded-Perl helper tests and currently
runs with LeakSanitizer disabled to avoid external interpreter noise.
Command/ownership tests under `make check` and the isolated four-client
HTTP/HTTPS manager are verified with `ASAN_OPTIONS=detect_leaks=1`; the latter
also checks fresh admin initialization and signal-based shutdown. This scoped
coverage does not claim that all legacy embedded-Perl component helpers are
leak-clean.

### Release Readiness Checklist

Before promoting a change to `master`, run the checks that apply to its risk
and retain their redacted summaries with the pull request:

- Run `bash -n TEST/run_debug_components.sh`, configure a DEBUG/test build,
  then run `make`, `make check`, and
  `CDSE_VERIFY_REDACT=1 TEST/run_debug_components.sh --skip-build --skip-web`.
- For HTTP(S) API, authentication, storage, or live-verifier changes, run both
  `CDSE_VERIFY_REDACT=1 TEST/run_debug_components.sh --live-only --web-protocol=http`
  and the corresponding `--web-protocol=https` command. Review
  `summary.txt`, `live-api-coverage.csv`, and `live-api-coverage.txt` in the
  verifier log directory.
- For C, memory-management, parser-runtime, or undefined-behavior changes,
  run the Clang AddressSanitizer/UndefinedBehaviorSanitizer profile above,
  including `make check` and the non-web verifier.
- Confirm the pull request CI jobs have passed. Treat a CI web-smoke socket
  limitation as acceptable only when its non-web component verifier passed and
  the limitation is recorded in the job output. For code changes, also confirm
  the default release configure/build/check/install/distcheck job passed and
  its bypass-rejection guard succeeded.
- Do not attach unredacted logs, organization keys, private certificates, or
  generated key paths. State the commands run, pass/fail counts, skipped
  checks, and retained redacted artifact locations in the pull request.

Pull requests run the GitHub Actions workflow in `.github/workflows/pr-ci.yml`.
Documentation-only PRs run lightweight shell, immutable-workflow-action,
OpenAPI route-contract, and TODO-format checks. Code, build, test, workflow,
and sample changes run the DEBUG configure/build path, `make`, `make check`,
standalone sample self-tests, and the redacted DEBUG component verifier via
`TEST/run_debug_components.sh --skip-build --skip-web`. The CI workflow then
attempts HTTP live verification via
`TEST/run_debug_components.sh --live-only --web-protocol=http`; if a
GitHub-hosted runner denies local socket creation or binding,
the web smoke step is treated as an environment limitation only after the
non-web component verifier has passed. A separate sanitizer job runs a Clang
DEBUG build with AddressSanitizer and UndefinedBehaviorSanitizer, then executes
`make`, `make check`, installation, and the non-web component verifier with
redacted logs. The sanitizer job fails on invalid accesses and undefined
behavior; LeakSanitizer is disabled for the full verifier profile because
legacy embedded-Perl helper tests are still part of that run.
Leak detection is enabled for the command/ownership suites and two independent
four-client HTTP/HTTPS runs, without suppressing engine allocations.
The default release job separately configures without DEBUG/test switches,
builds, runs `make check`, stages an installation, and verifies that release
configuration rejects the HTTP TLS-auth bypass. It also runs `make distcheck`
against the generated source archive to verify a clean release build, check,
install, and uninstall. Verifier, sanitizer, and release-build diagnostics are
uploaded as short-lived PR artifacts.
The scheduled live API workflow runs the default DEBUG build and `make check`
in one job and the installed HTTP and HTTPS verifier in a separate job.
Workflow actions are pinned to immutable commit SHAs; `.github/dependabot.yml`
opens weekly update pull requests for those action dependencies. The lightweight
`TEST/validate_workflow_actions.sh` gate rejects mutable external `uses:`
references in every workflow. `TEST/test_validate_workflow_actions.sh` verifies
that policy against committed valid, nested, local-action, mutable-tag, and
malformed-SHA-length fixtures, including quoted references and inline comments.

Every pull request must carry exactly one GitHub label: `version:major`,
`version:minor`, or `version:patch`. The lightweight CI gate compares
`configure.ac` with the pull request base and requires the exact next
Linux-style `MAJOR.MINOR.PATCH` release number: use major for incompatible API
or storage changes, minor for backward-compatible features, and patch for
backward-compatible fixes, documentation, CI, or maintenance changes. Update
the matching public version metadata in `README.md` and `openapi.yaml` in the
same pull request. `TEST/test_validate_version_bump.sh` verifies the gate
against committed major, minor, patch, skipped, reset, malformed, and
label-selection fixtures. PR CI reruns when labels are added or removed,
so an initially missing impact label does not leave a stale failed check.

`TEST/validate_openapi_routes.sh` also verifies the declared HTTP methods for
every stable OpenAPI path, preventing route-method drift from passing a
path-only documentation check. `TEST/test_validate_openapi_operations.sh`
verifies that operation gate against direct, anchored, alias, and missing-method
fixtures.

`TEST/validate_agent_capabilities_manifest.py` verifies that every route and
method advertised by `/agentCapabilities` is documented in `openapi.yaml`; its
fixture suite covers documented routes plus missing paths and methods.

The HTTP and HTTPS live verifier also validates the returned `/agentCapabilities`
route names, paths, and method sets against the source manifest and OpenAPI.
`TEST/test_validate_live_agent_capabilities.py` covers matching, missing-method,
unexpected-route, and malformed-response fixtures.

`TEST/test_sample_crypto_profiles.py` compares the migration/readiness samples
with canonical profile names in `crypto.h`, checks writable-target restrictions,
AES-GCM defaults and optional-provider readiness, and prevents secondary crypto
documentation from reverting to duplex evaluation or implemented NLA2 claims.

`samples/hsm-db-crypto/cdse_test_manager.py` uses a current dedicated DEBUG
runner with explicit private data directories, automatic distinct ports and
signal-based shutdown. It checks all four sample secret lifecycles over HTTP
and verified mTLS HTTPS without changing installed fixtures or retaining raw
engine/client output. See the sample README for dependencies and options.
`TEST/test_sample_test_manager.py` runs under `make check`; PR CI additionally
runs the complete four-client HTTP/HTTPS flow. The data-path override is
DEBUG-only and requires an existing owned private non-symlink directory.

`.github/workflows/scheduled-live-api.yml` runs every Monday at 03:17 UTC and
can also be started manually. It builds the DEBUG/test profile and requires
both HTTP and HTTPS live API flows to pass, including the HTTPS client-certificate
path. Its verifier artifacts are redacted and retained for 14 days.

The committed test database under `TEST/testDB_opt_cdse` uses
`0CDBB9AF76AF43BDB72E095989E612CC` as the `EngineAdmin` / `EngineOrg`
organization key in the DEBUG resource component tests and API examples.
Older history shows the previous fixture key
`6DA74D788E0A33A0272252796EF0748A` in `TEST/testDB_opt_cdse/secureTmp/EngineOrg.key.txt`
and older README examples; it is not valid for the current committed fixture.
The `password1` value used by several component tests is a document/resource
fixture key for generated CSV and DB-browsing resources, not the default
`EngineAdmin` organization key.

For automated first-run release verification, the `CaumeDSE` binary accepts
optional startup parameters:

    --admin-org-key KEY
    --admin-key-confirmed
    --https-port PORT

`--admin-org-key` sets the initial `EngineAdmin` organization key when the
system databases do not exist yet.  `--admin-key-confirmed` skips the
interactive prompt that normally waits for the operator to confirm that the
generated key has been written down.  `--https-port` runs HTTPS on a specific
port instead of the default 8443.

Temporary-file deletion uses one zero-fill overwrite pass by default.  To
compile with additional overwrite passes, define
`CDSE_SECURE_OVERWRITE_PASSES` in `CFLAGS`, for example:

    CFLAGS="-DCDSE_SECURE_OVERWRITE_PASSES=3" ./configure

### OAuth deployments

CaumeDSE does not validate OAuth signatures, bearer tokens, refresh
tokens, scopes, expiry, or revocation internally.  OAuth deployments must
use an external engine manager or reverse-proxy layer that owns those
protocol duties.  After validating an OAuth grant, that layer should
create a delegated CaumeDSE scope, for example an organization named
`<orgId>_OAUTH`, with a manager-held organization key.  It should then
create the delegated user, role-table entries, filter-list entries, and
resource copies or references that represent the OAuth grant.

Requests forwarded to CaumeDSE must use the delegated `userId`, `orgId`,
and `orgKey` parameters.  When the OAuth grant expires or is revoked, the
manager must delete the delegated organization and associated resources.
CaumeDSE intentionally does not store organization keys or OAuth tokens,
so the manager must keep its own mapping from OAuth grants to delegated
CaumeDSE scopes.

For AI-agent integrations, prefer short-lived delegated tokens issued by that
external manager instead of exposing the CaumeDSE organization key to the
agent.  A delegated token should be opaque to CaumeDSE and should include, at
the manager layer, a subject, narrow scopes, expiry, a revocation identifier,
and the delegated CaumeDSE user/organization binding.  After the manager
validates the token, it forwards the request to CaumeDSE using the
manager-held delegated `userId`, `orgId`, and `orgKey`, while role-table and
filter-list rows enforce the same narrow permissions inside CaumeDSE.  See
`samples/delegated-token-broker/` for a standard-library Python sample and
offline allow/deny/expiry/revocation checks.

### Explicit key rotation and re-protect workflow

The [offline admin CLI inventory](samples/web-admin/CLI_INVENTORY.md)
lists installed commands, required approvals, and recovery options.
The [web admin sample](samples/web-admin/README.md) runs offline dry runs
and stages verified checkpoints for ColumnFile and whole-storage exports.
It can also resume interrupted whole-storage checkpoints.
The sample verifies witness checkpoints against independently retained custody records.

CaumeDSE does not automatically migrate protected SQLite values when an
operator changes an organization key or storage crypto profile. Use an explicit
re-protect workflow:

1. Take an encrypted backup and record the target organization, storage,
   document, source profile, target profile, and operator-approved scope.
2. Run a dry-run inventory for the selected ColumnFile DBs and review row
   counts, legacy AES rows, Herradura-framed rows, and supported MAC/sign
   metadata before mutation.
3. Create an operator-held journal outside model-visible logs. Record one
   checkpoint per ColumnFile before mutation, after successful DB transaction,
   and after readback with the new key/profile. Do not include org keys.
4. Re-protect through the DB-level helper so salts and profile metadata are
   updated in one SQLite transaction.
5. Verify readback with the target key/profile before marking the checkpoint
   complete. If verification fails, restore from backup or keep the old
   checkpoint as the authoritative state.

Mixed AES/Herradura data is allowed across staged databases. The DB-level helper
verifies source MAC/sign tags before mutation and recomputes them with the new
key and row salt inside the migration transaction. `MAC` and `sign` cover the
plaintext value; `MACProtected` and `signProtected` cover the stored ciphertext.
Legacy `sign` fields are keyed HMACs, not asymmetric signatures. All four use
the runtime `cmeDefaultMACAlg`, matching existing writers; attributeData labels
are retained, not reinterpreted as algorithm selection. Missing, duplicate,
undeclared or mismatched tags fail closed. The standalone ColumnFile command
refuses shuffle; the whole-export command below also rotates shuffle metadata.

### Offline ColumnFile staging command

`make install` installs `caumedse-admin`. Stop writers and export the selected
ColumnFile into a trusted private directory before invoking it. This interface
never modifies the source or publishes a registered resource. Confirm the exact
canonical absolute path, not a storage/document label:

```sh
caumedse-admin reprotect-columnfile \
  --database /private/export/column.sqlite \
  --confirmed-scope /private/export/column.sqlite \
  --source-key-file /private/source.key \
  --target-key-file /private/target.key \
  --target-profile aes-256-gcm --dry-run
```

For explicit staging, replace `--dry-run` with
`--commit --output-dir /private/checkpoints/new-step`. The output directory must
not exist; its parent must be trusted and private. It is created mode 0700 with
0600 `before.sqlite` (source snapshot), `after.sqlite` (target-key checkpoint),
and a synced `status` recording verified persisted readback. Checkpoints remain
protected SQLite, not plaintext exports; retain the old key for recovery.
Keys must be owner-owned regular files, mode 0600 or stricter, containing
1-256 bytes with an optional final newline. Symlinks and FIFOs are refused;
keys and plaintext are not printed, including in DEBUG builds.

Dry-run validates every protected field, migrates in memory, and compares
decrypted data and metadata before reporting success. The current interface
accepts the exact legacy `data`/`meta` layout, a single `protect` metadata row
and optional `name`, `MAC`, `sign`, `MACProtected`, `signProtected` metadata;
it refuses extra schemas, shuffle, unsupported integrity fields, empty protected
values and embedded NULs. Integrity tags are checked again on persisted target
readback; plaintext equivalence excludes tags intentionally recomputed for the
target key/salt. AES-GCM, AES-CBC and compiled-in canonical NLA1 are
valid destinations; legacy duplex is read-only and requires a compatible
historical provider. Metadata remains protected with the runtime metadata
profile, while the selected target applies to protected data fields.

On failure the source remains authoritative. Retain any incomplete directory,
inspect the diagnostic, and retry with a new directory; no automatic resume or
in-place restoration is attempted. Do not use `after.sqlite` without successful
readback. A verified staging result is not whole-storage migration completion:
Use the whole-export command below for registration, file MACs, internal DBs
and raw parts; neither command automatically publishes live storage.
The planner's organization/storage/document labels are operator inventory,
not ownership assertions verified by this command. Run `make check` for the
synthetic end-to-end command suite.

### Offline Whole-Storage Migration

`caumedse-admin reprotect-storage` stages a complete, flat, consistent offline
export: `ResourcesDB`, `RolesDB`, `LogsDB`, and every registered ColumnFile or
raw-file part. Stop writers before export. Use a trusted owner-only directory
and one source organization key that verifies **every** protected record.
Mixed-key deployments must be exported into independently complete scopes;
records with other keys are refused, never silently skipped. Remote storage,
extra files/tables, links, missing parts, malformed values, invalid lookups and
MAC/sign failures prevent closeout. Limits are 10,000 files and 64 MiB per file.

```sh
caumedse-admin reprotect-storage \
  --storage-root /private/export \
  --confirmed-scope /private/export \
  --source-key-file /private/source.key \
  --target-key-file /private/target.key \
  --source-profile aes-256-gcm --target-profile aes-256-gcm --dry-run
```

`--source-profile` selects the AES fallback and legacy metadata profile;
with NLA1 selected, unframed legacy values use AES-GCM, matching runtime reads.
Herradura frames dispatch by their exact embedded profile id. AES-GCM, AES-CBC
and compiled-in canonical NLA1 are destinations. Historical duplex sources
require a compatible pre-5.x provider; current providers refuse them. Never
select duplex as a default or destination. Output reports aggregate source
profile counts without values or keys. Every target field is checked against
the selected profile, so verified closeout cannot retain a legacy duplex frame.
Whole-export closeout covers only the exact confirmed export, not omitted
deployments, external copies, backups, or other organization keys.

Replace `--dry-run` with `--commit --output-dir /private/checkpoints/upgrade`
for staging. The output must not exist and its existing parent must be
owner-only. The command creates mode 0700 `before/` and `after/` directories,
encrypted source/target files and mode 0600 authenticated `binding` and `status`
files. It verifies field MACs, regenerates ResourcesDB lookup columns, migrates
ColumnFile values, integrity tags and optional row-order shuffle, and updates
registered payload MACs. Metadata and raw parts also use the target profile.
Internal NULL fields and legitimate empty cells are preserved. Saved internal
DBs are
reopened and checked for plaintext equivalence; saved payload bytes must match
the verified generated artifacts. The source must remain byte-for-byte unchanged.
Target SQLite databases are compacted before export to discard retired pages.

After an interruption with a **complete** `before/` snapshot, repeat the same
arguments with `--resume --output-dir /private/checkpoints/upgrade` instead of
`--commit`. Resume authenticates paths, profiles, target key and source-content
fingerprint, checks protected source snapshots, invalidates stale status and
rebuilds the entire target. It does not trust partially completed target parts.
If interruption occurred during initial snapshot capture, retain the incomplete
directory and retry with a new output directory. Changed source files, keys,
profiles, paths or snapshots prevent resume. Keep the old key for recovery.

Publish only after a successful command and the synced status lines `verified`,
`source-unchanged`, `whole-export-verified`. A marker alone is not authorization
to publish a subsequently modified checkpoint. Staged storage `accessPath`
points to the absolute `after/` directory: keep that destination fixed, or rerun
staging at its final destination. While services remain stopped, operators must
publish the three target DBs and all payloads consistently, configure the runtime
default to the target profile, and update externally managed organization keys.
No automatic live cutover or key-manager change is performed. Retain protected
backups and validate runtime readback before restarting writers.

The command requires SQLite serialization/deserialization APIs, detected by
`configure`; builds lacking them retain other commands and refuse this one.
Closed WAL-mode exports are loaded in memory without modifying their source;
uncheckpointed WAL sidecars are rejected. See the
[SQLite deserialization contract](https://www.sqlite.org/c3ref/deserialize.html).
`make check` includes synthetic whole-export, tamper, key/profile binding,
process-kill/resume and independent runtime-reader tests.

### Internal database schema versioning

New internal SQLite databases include a `schema_meta` table with `schemaClass`,
`schemaVersion`, `definitionsVersion`, and `migrationState=complete`. Startup
validates ResourcesDB, RolesDB, and LogsDB before use; secure ColumnFile DBs can
be checked with the same DB helper when an explicit workflow needs to assert
storage compatibility.

Legacy databases without `schema_meta` remain readable when their required
tables and columns match a known compatible layout. Startup explicitly upgrades
legacy ResourcesDB lookup columns and legacy LogsDB transaction columns, then
writes current schema metadata. Databases with future schema versions, missing
metadata rows, `migrationState` values other than `complete`, missing required
columns, or wrong column types fail closed with schema diagnostics. Take an
encrypted backup before schema or key/profile migration and keep the old
checkpoint authoritative until readback succeeds after upgrade.

In release mode the software enters and infinite loop to answer connections;
right now you need to kill the process to stop it).

If you want to bypass TLS authentication for testing purposes in DEBUG mode
with HTTP (where client-certificate authentication cannot run), you may enable
this feature (FOR TESTING PURPOSES ONLY) with:

    --enable-BYPASSTLSAUTHINHTTP

The bypass is rejected unless `--enable-DEBUG` is also present, and DEBUG
startup logs print whether HTTP TLS-auth bypass is enabled.  Do not use this
flag for deployable builds.

If you want to enable the use of the old Password Based Key Derivation
Function `PBKDF1` (i.e.  `PKCS5v1.5`, which is compatible with openssl's command
line tool but is NOT RECOMMENDED; it uses MD5+the default cipher algorithm
and a counter = 1) use the following configure switch.

    --enable-OLDPBKDF1

The default Password Based Key Derivation Function standard is now `PBKDF2`
(`PKCS5v2.0`, using `HMAC-SHA256` and `cmeDefaultPBKDFCount` iterations) for
newly protected data.

Data written with the earlier `PBKDF2-HMAC-SHA1` profile and 2,000 iterations
remains readable through a decrypt-only legacy fallback.  The older optimized
single-iteration path for sufficiently long hexadecimal binary keys is also
limited to that legacy fallback path so existing protected values can be read
without using it for new writes.

The default symmetric encryption algorithm used by CaumeDSE is `AES-256-GCM`.
You may override this at runtime with a configuration file, or by setting the
environment variable `CDSE_DEFAULT_ENC_ALG` to a supported storage encryption
profile. In default builds, supported profiles are OpenSSL cipher names such as
`aes-256-cbc` for AES in CBC mode. By default CaumeDSE reads `caumedse.conf`
from the configured data directory, and `CDSE_CONFIG_FILE` may point to an
alternate configuration file. The supported configuration keys for this setting
are `defaultEncAlg`, `default_enc_alg`, and `CDSE_DEFAULT_ENC_ALG`; the
environment variable takes precedence over the configuration file.

### HerraduraKEx at-rest storage profiles

HerraduraKEx support is optional and scoped to internal data encryption at rest
for protected values stored in SQLite-backed CaumeDSE databases and protected
file parts. It does not change TLS channel encryption, HTTPS certificates,
client-certificate authentication, or libmicrohttpd/GnuTLS behavior.

Builds that need HerraduraKEx must opt in explicitly:

```sh
./configure --enable-HERRADURAKEX --with-herradurakex=/path/to/HerraduraKEx
```

The path may point to a HerraduraKEx repository root or include directory
containing `herradura.h`. Configure checks the 256-bit C API signatures and
matches stored ciphertext and authentication-tag vectors for HSKE-NL-A1.
It independently checks legacy duplex read compatibility. These probes require
a native build. Provider-disabled builds use OpenSSL profiles and reject
Herradura profile names.

Prefer `aes-256-gcm` for new storage. Use the following HerraduraKEx profiles
when working with existing CaumeDSE data.

- `herradura-hske-nla1-aead-256` uses the pre-v10 storage encoding. Use a header
  that passes the CaumeDSE compatibility verifier.
- `herradura-hske-duplex-256` supports legacy migration readback only when the
  header reproduces the original pre-5.0.0 duplex vectors.
- `herradura-hske-nla2-256` is unimplemented metadata. Upstream's NLA3-AEAD
  is a candidate for a separately versioned storage profile.

CI tests SHA-256-pinned headers from the compatible v9.5.69 suite revision
`3767e90a61a5cb97cc36ce96f20fd5da822e24fa` and the historical `13e5fb0`
revision. The compatible header runs in separate jobs for non-web checks
and live HTTP and HTTPS storage flows. The large Herradura CSV upload has a
bounded 120-second request timeout. Ordinary live requests retain the
20-second timeout.

The December 2026 review covers upstream suite v20.0.3. Upstream v10 changed
the NLA1 keystream and v11 changed the hash behind its AEAD tag. CI checks that
configure rejects the v20.0.3 header for existing storage profile 1. Modern
Herradura storage needs an explicit profile identifier and migration path.
[Upstream migration guide](https://github.com/Caume/HerraduraKEx/blob/e3a704256f62c38fa0b393d8dc8ab8c23080a10f/MIGRATING.md)

The at-rest validator inspects engine SQLite databases and the live storage
directory, excludes installed binaries and input fixtures, and recognizes
line-wrapped Base64 with an optional 64-character MAC prefix. Its regression
tests reject plaintext canaries and prevent unrelated engine frames from
masking a missing HSKE-NL-A1 frame in the target storage directory.

Before replacing a pre-5.0.0 header, back up the data and use a legacy-compatible
binary to re-protect every duplex value to HSKE-NL-A1 or AES-GCM. Verify readback
and complete coverage using the re-protection workflow, then upgrade the header.
Profile id 2 remains reserved for the original duplex construction; current
headers reject those frames instead of silently using the changed permutation.
The legacy-compatible binary must select AES-GCM or HSKE-NL-A1 for its default.

Do not use `hkex-rnl` for direct SQLite value encryption. Treat it as a future
key-wrapping or offline key-establishment candidate. Treat `hfscx-256` and
`hfscx-256-ds` as future Herradura-native hash/MAC candidates, not replacements
for the existing compatibility HMAC paths in the first implementation. Do not
use `hpke-stern`, `hpke-stern-kem`, or `hpks-stern` for production CaumeDSE
storage until upstream production decoder and round requirements are satisfied.

Herradura-protected values use a versioned `CDSEHKX1` frame that records the
compact profile id, nonce, tag, and ciphertext. Existing AES-GCM rows are not
migrated automatically and remain readable. Herradura-protected rows require a
Herradura-enabled binary for readback or rollback.

The internal stable-context manager can provision identifiers, bind an approved
owner row/field map to current resource contexts, and atomically revoke
resource/storage registrations. An opt-in authenticated owner-map catalog now
persists approved slot maps in the protected manager database with atomic
publication and a separate revision/digest CAS. Direct binding still requires
an independently approved map; stored binding authenticates the catalog and
revalidates current contexts. A trusted owner adapter must select the correct
map and coordinate backing-file changes. An explicit catalog upgrade adds
offline ColumnFile shuffle intents: approved source/target SHA-256 pins and an
identity-preserving slot permutation, blocked binding while prepared, atomic
file rename followed by map publication, and restart reconciliation. This
requires exclusive offline ownership, private closed rollback-mode SQLite files
(at most 256 MiB each), separate private staging outside every export, and
independent owner verification of the candidate contents. It is not a cross-file
transaction, payload-integrity proof or automatic restore. Older catalog readers
fail closed after this opt-in upgrade; registry/frame formats are unchanged.
The installed `caumedse-admin context-shuffle` command provides a private
owner-approval workflow for existing manager catalogs: explicit upgrade, prepare,
status, complete and abort. Prepare verifies complete data/meta row coverage and
typed cell equivalence for a byte-preserving primary-key permutation; salts,
tags and `rowOrder` must stay unchanged. It does not decrypt or authenticate
payloads, generate a candidate, bootstrap authority or automatically refresh
trusted pins. Stop all readers/writers and independently verify the source first.
See the [owner approval workflow](HERRADURAKEX_AT_REST_PLAN.md#offline-owner-command-147-phase-10)
for manifest fields, exact confirmation and recovery requirements.
Owner approval schema 2 adds an opt-in separately keyed anchor witness through
`caumedse-admin context-witness`. Guarded shuffle commands require an independently
selected witness directory and exact agreement with both authenticated manager
anchors. After each manager publication, explicitly approve a one-step witness
advance; no newer pins are adopted automatically. An independently retained newer
witness rejects restoration of an older manager/approval pair. Its own complete
backup replay, changes to trusted witness selection, key compromise and unguarded
legacy writers are outside that guarantee. This is not hardware monotonic storage
or an atomic transaction with the manager. See the
[witness workflow](HERRADURAKEX_AT_REST_PLAN.md#independent-anchor-witness-147-phase-11).
Read-only `context-witness --reconcile RETAINED_WITNESS_TOKEN` distinguishes
current, one-step advance required and an already committed last advance without
refreshing pins or writing recovery state. It requires independently retained
tokens and explicit current manager approval. See the
[recovery procedure](HERRADURAKEX_AT_REST_PLAN.md#read-only-witness-recovery-147-phase-12)
for independent retention and restore constraints; no force/reset path is supplied.
Schema-3 `caumedse-admin context-registered-shuffle --check` verifies an approved
ColumnFile/ResourcesDB candidate pair, registered file MACs, selected protected
identity/lookup values and persisted payload integrity. Check remains read-only.
The same command now supports explicitly approved paired catalog `--init`,
`--prepare`, `--status`, `--complete JOB` and `--abort JOB` operations. Every action
requires an independently retained current witness token and exact manager pins.
Existing single-file commands reject schema 3. See the
[registered preflight contract](HERRADURAKEX_AT_REST_PLAN.md#registered-shuffle-preflight-147-phase-13)
for supported layouts. The opt-in manager
[paired recovery primitives](HERRADURAKEX_AT_REST_PLAN.md#paired-manager-recovery-147-phase-14)
durably bind both files and block all stored maps through partial installation.
The installed
[guarded owner adapter](HERRADURAKEX_AT_REST_PLAN.md#guarded-paired-owner-adapter-147-phase-15)
verifies the candidate pair again at prepare, binds registration/profile selectors
to the authenticated intent and recovers partial installs without deleted
candidates. Witness advancement and reapproval remain separate after every
catalog publication. Status is authenticated metadata, not a payload certificate.
The trusted manager's
[copy-identity preparation API](HERRADURAKEX_AT_REST_PLAN.md#copy-identity-preparation-147-phase-16)
allocates a fresh resource and grouped record UUIDs in one registry publication.
That API returns an allocation descriptor only; file/map publication uses the
separate guarded publisher below. V2 re-encryption remains disabled.
The optional [retained allocation plan](HERRADURAKEX_AT_REST_PLAN.md#retained-copy-allocation-plans-147-phase-17)
fixes candidate UUIDs before publication and supports exact lost-acknowledgement
reconciliation. Its witness guard never advances the witness automatically;
the owner must durably retain the reviewed plan before committing it.
The installed [context-copy-plan command](HERRADURAKEX_AT_REST_PLAN.md#installed-copy-plan-handoff-147-phase-18)
provides exclusive private plan creation, authenticated status/commit recovery
and separately approved witness advancement. Those allocation actions publish
registry identities only; install actions below publish backing files and maps.
Use the [floor-2 copy preview](HERRADURAKEX_AT_REST_PLAN.md#floor-2-v2-columnfile-copy-preview-147-phase-51)
to verify a V2 ColumnFile against its witnessed map and prepare a signed
allocation preview for owner review.
Use [floor-2 allocation](HERRADURAKEX_AT_REST_PLAN.md#witnessed-floor-2-copy-allocation-147-phase-52)
to inspect the preview, commit its exact registry snapshot, and separately
advance the witness.
Use the [floor-2 target binding](HERRADURAKEX_AT_REST_PLAN.md#witnessed-floor-2-copy-target-binding-147-phase-53)
to verify the acknowledged allocation and open its destination contexts for
in-memory V2 cell encryption and decryption.
Use [floor-2 image staging](HERRADURAKEX_AT_REST_PLAN.md#witnessed-floor-2-v2-image-staging-147-phase-54)
to save a checked V2 copy under the allocated destination contexts.
Use [floor-2 image approval](HERRADURAKEX_AT_REST_PLAN.md#witnessed-floor-2-v2-image-receipts-147-phase-55)
to compare the staged copy with the approved source and retain a signed
receipt for later verification.
Use [floor-2 image promotion](HERRADURAKEX_AT_REST_PLAN.md#guarded-floor-2-v2-image-promotion-147-phase-56)
to retain a signed intent and move the approved image into private custody.
Use the [floor-2 catalog preview](HERRADURAKEX_AT_REST_PLAN.md#witnessed-floor-2-catalog-preview-147-phase-57)
to review the exact catalog change for the promoted image before publication.
Use the [floor-2 catalog commit](HERRADURAKEX_AT_REST_PLAN.md#witnessed-floor-2-catalog-commit-147-phase-58)
to publish the approved map and recover the result after an interrupted run.
Use [floor-2 catalog witness advancement](HERRADURAKEX_AT_REST_PLAN.md#floor-2-catalog-witness-advancement-147-phase-59)
to acknowledge the committed map and retain the witness token for witnessed reads.
Use the [floor-2 copy reader](HERRADURAKEX_AT_REST_PLAN.md#witnessed-floor-2-copy-reads-147-phase-60)
to verify the promoted image and read a selected cell with that token.
Use the [floor-2 runtime registration preview](HERRADURAKEX_AT_REST_PLAN.md#floor-2-runtime-registration-preview-147-phase-61)
to review the proposed document row against an existing engine catalog.
Use the [floor-2 registration apply command](HERRADURAKEX_AT_REST_PLAN.md#apply-the-floor-2-registration-147-phase-62)
to add the approved row to the stopped engine's ResourcesDB.
Use the [floor-2 HTTPS reader](HERRADURAKEX_AT_REST_PLAN.md#guarded-floor-2-https-reads-147-phase-63)
to serve a registered copy through the content-row endpoint.
Use [floor-2 registration retirement](HERRADURAKEX_AT_REST_PLAN.md#retire-the-floor-2-registration-147-phase-64)
to take that copy out of HTTPS service while retaining the witnessed image.
Use [floor-2 map revocation](HERRADURAKEX_AT_REST_PLAN.md#revoke-the-floor-2-copy-map-147-phase-65)
to retire its witnessed map and expire reads using the old catalog.
Use [checkpoint verification](HERRADURAKEX_AT_REST_PLAN.md#verify-a-restored-authority-checkpoint-147-phase-67)
to check a restored registry and witness against the separately retained token before restarting readers.
The HTTPS reader can use that [private token file](HERRADURAKEX_AT_REST_PLAN.md#supply-the-https-witness-token-from-a-private-file-147-phase-68)
through `CDSE_V2_READ_WITNESS_TOKEN_FILE`.
Use [checkpoint retention](HERRADURAKEX_AT_REST_PLAN.md#retain-an-approved-witness-advance-147-phase-69)
to save an approved witness advance atomically in the retained token file.
Use the [witness key preview](HERRADURAKEX_AT_REST_PLAN.md#preview-a-witness-key-rotation-147-phase-70)
to review a proposed key against the current checkpoint before rotation.
Use [witness key staging](HERRADURAKEX_AT_REST_PLAN.md#stage-an-approved-witness-key-rotation-147-phase-71)
to prepare a separately verifiable witness under the approved key.
Follow the [witness key cutover](HERRADURAKEX_AT_REST_PLAN.md#pin-the-current-witness-key-at-cutover-147-phase-72)
to pin that key independently for the offline verifier and HTTPS reader.
Use [key-ID retention](HERRADURAKEX_AT_REST_PLAN.md#retain-the-approved-witness-key-id-147-phase-73)
to atomically update the retained ID after verifying the approved staged witness.
The verifier and HTTPS reader can also consume a single
[scoped custody record](HERRADURAKEX_AT_REST_PLAN.md#use-a-scoped-witness-custody-record-159)
containing both pins from independent custody.
Use the [conditional publication procedure](HERRADURAKEX_AT_REST_PLAN.md#publish-an-approved-change-to-the-scoped-custody-record-159)
to apply an approved advance or key cutover to that record.
Follow the [custody host and restore rehearsal](HERRADURAKEX_AT_REST_PLAN.md#qualify-a-separate-witness-custody-host-159)
when preparing an independent recovery domain.
Its optional [schema-2 candidate check](HERRADURAKEX_AT_REST_PLAN.md#legacy-copy-candidate-preflight-147-phase-19)
verifies complete selected ColumnFile cell coverage and a distinct byte-exact
legacy candidate under current plan/witness approval. It publishes nothing and
does not authenticate UUIDs in ciphertext or accept ResourcesDB registrations.
The optional [schema-3 source registration check](HERRADURAKEX_AT_REST_PLAN.md#source-registration-preflight-147-phase-20)
also verifies a pinned ResourcesDB row, lookup selectors, whole-file `partMAC`
and unique approved local storage association. It remains read-only and does
not approve a destination registration or whole-export publication.
The optional [schema-4 export inventory check](HERRADURAKEX_AT_REST_PLAN.md#source-export-inventory-147-phase-21)
also accounts for every registered payload and complete part group, verifies
payload file MACs and local storage associations, and rejects missing or extra
export artifacts. It accepts one approved historical storage access path;
RolesDB/LogsDB are accounted for as private SQLite files, without checking their
protected contents. It remains read-only and does not approve publication.
The optional [schema-5 destination registration preflight](HERRADURAKEX_AT_REST_PLAN.md#destination-registration-preflight-147-phase-22)
also verifies a separately pinned staged ResourcesDB. It must preserve all source
rows and schema while adding exactly one independently approved copy registration
with a fresh document ID, unchanged storage/column association and a valid file
MAC for the candidate. This point-in-time check does not install files, publish a
destination map or provide a durable acceptance receipt.
The optional [schema-6 publication-intent handoff](HERRADURAKEX_AT_REST_PLAN.md#durable-publication-intent-147-phase-23)
requires a committed copy allocation and explicitly advanced witness. It creates
and syncs a private signed intent binding the reviewed artifacts/registration,
allocation digest, manager pins and unused destination map name. Independently
retain its digest; status authenticates the exact request and rechecks preflight.
Partial or uncertain files remain in custody for review. Artifact installation
and catalog publication use the separately guarded actions below.
The [opt-in manager copy publisher](HERRADURAKEX_AT_REST_PLAN.md#manager-copy-publication-and-recovery-147-phase-24)
provides durable job preparation, stored-map blocking and recoverable ColumnFile/
ResourcesDB installation followed by destination-map publication. It requires
an explicit catalog-v4 upgrade before creating allocation plans, a trusted offline
owner and Linux atomic no-replace installation. Organization-key preflight and
explicit witness approval remain caller responsibilities in the core APIs.
The installed CLI adds guarded publisher actions as described below.
These APIs are not wired to live storage routes and do not implement resource
deletion. `CDSEHKX2` remains a draft with
no V2 storage writes enabled; live storage integration and end-to-end provider
validation are still pending under TODO #147. See
[`HERRADURAKEX_AT_REST_PLAN.md`](HERRADURAKEX_AT_REST_PLAN.md) for lifecycle,
capacity and rollback limits.

The [installed copy publisher](HERRADURAKEX_AT_REST_PLAN.md#installed-copy-publication-147-phase-25)
adds explicit catalog initialization and witness-guarded prepare/status/complete/
abort actions to `context-copy-plan`. Preparation repeats full legacy payload,
registration and export preflight; recovery requires both independently retained
plans and freshly approved current registry/catalog pins. Advance the independent
witness explicitly after each catalog publication. This offline, byte-preserving
legacy workflow requires all readers/writers stopped; V2 remains disabled.

The [draft V2 acceptance harness](HERRADURAKEX_AT_REST_PLAN.md#draft-v2-provider-acceptance-147-phase-26)
checks actual provider authentication, cross-context rejection and persisted copy
re-encryption against independently generated Python-port vectors. It is a
`make check` fixture only, excluded from installed binaries. It does not enable
V2 in the installed copy publisher or live storage paths.

The [explicit V2 memory codec](HERRADURAKEX_AT_REST_PLAN.md#binding-aware-v2-memory-codec-147-phase-27)
adds `cmeContextV2Seal`/`cmeContextV2Open` for trusted in-process callers with current,
authenticated stored-map bindings. It generates fresh salt/nonces, freezes the
draft parameters, and checks authority before and after crypto work.
Legacy readers, installed copy commands and live storage routes retain their
existing behavior; V2 container integration with registration and publication remains pending.

The [unpublished copy-target capability](HERRADURAKEX_AT_REST_PLAN.md#authenticated-copy-target-staging-147-phase-28)
uses the independently retained, committed allocation plan and an explicitly
advanced witness to authorize V2 memory operations before a destination map exists.
Separate target APIs preserve the existing stored-map-only boundary. This grants
identity-scoped staging crypto, not SQL transformation or file-publication approval;
current allocation version 1 remains restricted to format floor 1.

The [complete-source staging API](HERRADURAKEX_AT_REST_PLAN.md#complete-source-columnfile-staging-147-phase-29)
verifies an independently pinned homogeneous AES-GCM/CBC ColumnFile snapshot and
its complete approved identity inventory before generating private V2 candidate
cells. Every cell receives fresh entropy and passes target-context readback.
The candidate is held in memory; the container codec below provides serialization.
ResourcesDB registration integrity, acceptance and publication remain pending.

The [offline V2 container codec](HERRADURAKEX_AT_REST_PLAN.md#serialized-v2-columnfile-container-147-phase-30)
serializes those cells into a separate SQLite format and authenticates complete
readback against the retained target capability and an independently pinned image
hash. Cell identities come from the approved map, never serialized labels.
Container integrity combines cell AEAD, exact inventory and the external SHA-256
pin. ResourcesDB registration, acceptance and physical publication remain pending.

The [retained transformation receipt](HERRADURAKEX_AT_REST_PLAN.md#retained-columnfile-transformation-receipts-147-phase-31)
rechecks exact source-to-candidate plaintext equality and binds the allocation,
current registry/catalog/witness pins, destination map and an independently
approved registration-evidence hash. Verification always repeats the artifact
checks; a signature alone cannot approve altered content. The registration hash
is an external approval pin, not ResourcesDB verification or publication permission.

The [registered-copy verifier](HERRADURAKEX_AT_REST_PLAN.md#verified-v2-copy-registrations-147-phase-32)
checks pinned ResourcesDB snapshots, requires an exact clone plus one approved
V2 destination row, authenticates selectors/lookups and payload partMACs, and
then runs the full transformation checks. Its structured approval hash replaces
the opaque pin for this stronger API. The [complete supplied-export acceptance
API](HERRADURAKEX_AT_REST_PLAN.md#complete-supplied-export-acceptance-147-phase-33)
also verifies every companion payload and retained internal DB and issues a
distinct acceptance receipt. The [physical custody API](HERRADURAKEX_AT_REST_PLAN.md#physical-export-custody-147-phase-34)
checks actual files through approved directory descriptors and returns an opaque
handle for rechecking. The [publication API](HERRADURAKEX_AT_REST_PLAN.md#guarded-export-publication-and-recovery-147-phase-35)
persists a signed intent and promotes a verified complete export into an absent
sibling directory, with verified roll-forward recovery. This does not replace
active engine databases or publish maps; published-map integration and live V2
dispatch remain pending. The [blocked admission core](HERRADURAKEX_AT_REST_PLAN.md#blocked-map-admission-core-147-phase-36)
previews and commits the signed allocation into the catalog under a global block,
with separately approved witness advancement. It does not check physical files
or release that block. The [physical-proof admission adapter](HERRADURAKEX_AT_REST_PLAN.md#physical-proof-admission-and-recovery-147-phase-37)
verifies completed publication and fresh custody, returns a signed retained
journal, and rechecks original file identities/hashes while reconciling catalog
and witness after interruption. Successful admission is still globally blocked;
the [scoped read-release API](HERRADURAKEX_AT_REST_PLAN.md#scoped-witness-aware-read-release-147-phase-38)
can return verified cells under the independently retained witness acknowledgement.
It rechecks original physical proof and current authority around decryption;
generic reads/writers remain blocked at that phase. The explicit
[global catalog release](HERRADURAKEX_AT_REST_PLAN.md#global-catalog-release-and-witnessed-bindings-147-phase-39)
upgrades the admitted catalog to v5, which older readers reject, completes its
prepared job and requires separately acknowledged witness-aware bindings for
generic V2 memory crypto. The owner must durably retain the release envelope
and independently approve its hash before Run, then retain the new witness
acknowledgement. Interrupted commits recover only with the original approvals.
The [released-file read API](HERRADURAKEX_AT_REST_PLAN.md#v2-file-reads-after-global-release-147-phase-40)
opens the exact completed release using the original retained envelope/hash and
separately retained witness acknowledgement. It loads only the original
proof-selected published image, validates the entire V2 container, and rechecks
physical files and authority before returning a cell. Operators can run
`caumedse-admin context-column-read` against a completed offline release. The
command accepts a password from a private file and writes the verified cell as
raw bytes. See the [installed command and input formats](HERRADURAKEX_AT_REST_PLAN.md#installed-v2-file-read-command-147-phase-41).
Use the [publication command](HERRADURAKEX_AT_REST_PLAN.md#installed-v2-publication-command-147-phase-44)
to prepare, publish or recover a verified staged export. For the published
export, use the [admission command](HERRADURAKEX_AT_REST_PLAN.md#installed-v2-admission-command-147-phase-43)
to prepare its journal and complete or recover blocked admission.
Use `caumedse-admin context-column-release` to prepare the envelope and complete
or recover a release from retained approvals. The
[release command](HERRADURAKEX_AT_REST_PLAN.md#installed-v5-release-command-147-phase-42)
prints the witness token to retain before reading. An operator can then
[enable one live V2 read route](HERRADURAKEX_AT_REST_PLAN.md#live-witnessed-v2-read-147-phase-45)
for the released export. It requires mutual TLS and the existing content-row
read permission, and returns one verified cell as hexadecimal JSON. The
route defaults to disabled. The optional
[active catalog mode](HERRADURAKEX_AT_REST_PLAN.md#active-catalog-v2-reads-147-phase-46)
also requires the engine's active `ResourcesDB` to contain the exact published
registration for the requested document. Use the
[offline registration installer](HERRADURAKEX_AT_REST_PLAN.md#offline-v2-registration-installation-147-phase-47)
to provision that row from the completed release.
The offline retirement command removes the approved row from the active
catalog. See the [retirement procedure](HERRADURAKEX_AT_REST_PLAN.md#offline-v2-registration-retirement-147-phase-49).
Use [witnessed release revocation](HERRADURAKEX_AT_REST_PLAN.md#witnessed-v2-release-revocation-147-phase-50)
to disable the selected release for offline and HTTPS reads. Retain the
revocation approval digest and the successor witness token separately.
Use a [profiled export approval](HERRADURAKEX_AT_REST_PLAN.md#mixed-profile-export-acceptance-147-phase-48)
when the source export contains legacy documents protected with different
AES profiles. The approval pins each document's profile and preserves the
companion bytes during migration.

All other keys are assumed to be human generated passwords or passphrases
which require key expansion with a slow function, in order to limit
dictionary and brute force attacks.  Therefore, they are processed by the
`PBKDF2` function using the defined number of iterations each time, which
slows down all the encryption and decryption processes.

The default key generated for EngineAdmin when creating a new database is
now an hexadecimal representation of a binary key with the same langth as
the default cipher key (i.e.  cryptographic operations are much faster).
However, the example database included has a shorter key for the default
administrator account EngineAdmin; using the example database with the
EngineAdmin account is therefore much slower.

By default, hardening parameters are included as parto of compiler and
linker options.  If you need to disable them (e.g.  for testing) use:

    --disable-HARDENING
