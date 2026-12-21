#ifndef CME_CONTEXT_WITNESS_H
#define CME_CONTEXT_WITNESS_H

#include "context_manager.h"

typedef struct cmeContextWitness cmeContextWitness;
#define cmeContextWitnessCustodyMaxBytes 320
typedef struct cmeContextWitnessAnchor
{
    uint64_t revision;
    unsigned char digest[32];
} cmeContextWitnessAnchor;
typedef struct
{
    cmeContextWitnessAnchor anchor;
    cmeContextAnchor registry;
    cmeContextMapAnchor catalog;
} cmeContextWitnessState;

/* Exact lowercase hex token, or a private file with an optional trailing LF.
   Keep the retained token outside both canonical authority directories. */
int cmeContextWitnessDecodeToken(const char *text, cmeContextWitnessAnchor *token);
int cmeContextWitnessReadToken(const char *path, const char *registryDirectory,
    const char *witnessDirectory, cmeContextWitnessAnchor *token);
/* Compare a private, separately retained key ID with the configured witness key.
   Return 0 exact match, 2 mismatch, or 1 invalid/unavailable. */
int cmeContextWitnessCheckKeyId(const char *path, const char *registryDirectory,
    const char *witnessDirectory, const unsigned char key[32]);
int cmeContextWitnessKeyId(const unsigned char key[32], unsigned char id[32]);
/* Load the pins after validating the record format and its declared scope. */
int cmeContextWitnessLoadCustody(const char *path, const char *registryDirectory,
    const char *witnessDirectory, const unsigned char deployment[16], const unsigned char organization[16],
    cmeContextWitnessAnchor *token, unsigned char keyId[32]);
/* Read both pins from one independently retained, scoped record.
   Return 0 exact scope and key match, 2 mismatch, or 1 invalid/unavailable. */
int cmeContextWitnessReadCustody(const char *path, const char *registryDirectory,
    const char *witnessDirectory, const unsigned char deployment[16], const unsigned char organization[16],
    const unsigned char key[32], cmeContextWitnessAnchor *token);

/* Independently protected local checkpoint, outside manager/export backups.
   Separate random key and private canonical uid-owned 0700 directory required.
   Explicit create requires a new DB and independently approved current pins.
   This API does NOT authenticate manager state: the owner must check that pair
   against its manager before creation/advance. Never adopt candidate pins.
   Reopen never creates/repairs state. Whole-witness replay is NOT detectable by
   this file itself; independent retention/custody remains an owner precondition. */
int cmeContextWitnessOpen(const char *directory, int create, const unsigned char key[32],
                          const unsigned char deployment[16], const unsigned char organization[16],
                          const cmeContextAnchor *registry, const cmeContextMapAnchor *catalog,
                          cmeContextWitness **witness);
int cmeContextWitnessOpenReadOnly(const char *directory, const unsigned char key[32],
    const unsigned char deployment[16], const unsigned char organization[16], cmeContextWitness **witness);
/* Protect directory from rename; finish concurrent operations before close. */
void cmeContextWitnessClose(cmeContextWitness **witness);
int cmeContextWitnessFetch(cmeContextWitness *witness, cmeContextWitnessState *state);
typedef struct
{
    unsigned char currentKeyId[32],newKeyId[32],digest[32];
} cmeContextWitnessKeyRotation;
/* Read-only preview. Caller verifies the manager pair and obtains the retained
   token independently. 0 preview, 2 stale token, 1 invalid/unavailable. */
int cmeContextWitnessPreviewKeyRotation(cmeContextWitness *witness, const cmeContextWitnessAnchor *retained,
    const unsigned char newKey[32], cmeContextWitnessKeyRotation *preview);
/* OFFLINE. Require the independently approved preview and current manager pins.
   Publish a new private directory or confirm an exact retry. With verifyOnly,
   require an existing exact directory. Leaves the source and token unchanged.
   Return 0 exact stage, 2 checkpoint conflict, 1 invalid/unavailable. */
int cmeContextWitnessStageKeyRotation(cmeContextWitness *witness, const cmeContextWitnessAnchor *retained,
    const unsigned char newKey[32], const unsigned char approvedDigest[32], const char *destination, int verifyOnly);
/* 0 exact current pair, 2 mismatch, 1 invalid/unavailable. No lease. */
int cmeContextWitnessCheck(cmeContextWitness *witness, const cmeContextAnchor *registry,
                           const cmeContextMapAnchor *catalog);
typedef enum
{
    cmeWitnessRecoveryInvalid=0,
    cmeWitnessRecoveryCurrent=1,
    cmeWitnessRecoveryAdvanceRequired=2,
    cmeWitnessRecoveryAlreadyAdvanced=3
} cmeContextWitnessRecovery;
/* Read-only authenticated snapshot against an independently retained token and
   owner-approved manager pair. 0 classified, 2 conflict, 1 invalid/unavailable.
   No manager authentication or lease; caller must check manager pins separately.
   Never advances/adopts state. Outputs clear on failure; token/output may alias.
   Other inputs/outputs must not overlap. */
int cmeContextWitnessReconcile(cmeContextWitness *witness, const cmeContextWitnessAnchor *expected,
                               const cmeContextAnchor *registry, const cmeContextMapAnchor *catalog,
                               cmeContextWitnessRecovery *recovery, cmeContextWitnessAnchor *current);
/* Full witness-anchor CAS; exactly one manager counter advances by one, other
   pin stays exact. Same-counter digest changes/floor decreases fail closed.
   Last transition supports exact lost-ack retry with its previous token.
   Outputs clear on failure; expected/published may alias. Other inputs stable,
   nonoverlapping. No atomic transaction with the manager or external storage. */
int cmeContextWitnessAdvance(cmeContextWitness *witness, const cmeContextWitnessAnchor *expected,
                             const cmeContextAnchor *registry, const cmeContextMapAnchor *catalog,
                             cmeContextWitnessAnchor *published);

/* Trusted OFFLINE copy allocation guard; caller must durably retain/review the
   exact signed plan/digest BEFORE calling. Original plan pins remain required
   on retry. A ready plan needs the exact currently retained witness pair/token.
   Committed retries permit current, advance-required or exact lost-ack witness
   reconciliation. Never advances the witness: explicitly approve/retain its
   next token before any catalog change. No transaction/lease with witness or
   files; quiesce all authority readers/writers. No installed copy command,
   inventory proof or V2 encryption. Return/output rules match CopyPlanCommit. */
int cmeContextWitnessCopyCommit(cmeContextManager *manager, cmeContextWitness *witness,
    const cmeContextWitnessAnchor *witnessExpected, const unsigned char *plan, size_t length,
    const unsigned char digest[32], const cmeContextAnchor *expected, const cmeContextMapAnchor *catalog,
    cmeContextMap **copy, cmeContextAnchor *published);

typedef struct cmeContextCopyTarget cmeContextCopyTarget;
/* OFFLINE target capability derived from the retained committed allocation.
   Source/lookups and original plan pins are independently approved inputs.
   The witness must acknowledge the committed pair with the exact retained token;
   AdvanceRequired/AlreadyAdvanced are refused. No automatic advancement or reset.
   Deep-copies binding/context data; plan buffers may be freed after construction.
   Borrows witness until TargetFree: finish all calls before closing handles.
   Output clears on failure. Inputs stable/nonoverlapping; return 0/2/1.
   Version-1 copy allocations require floor 1; any later floor change expires
   the capability. Does not verify payloads, org keys, complete SQL inventory or
   future publication intent. Quiesce readers/writers and keep authority namespaces fixed. */
int cmeContextWitnessCopyTargetBind(cmeContextManager *manager, cmeContextWitness *witness,
    const cmeContextWitnessAnchor *retained, const unsigned char *plan, size_t length,
    const unsigned char digest[32], const cmeContextAnchor *original, const cmeContextMapAnchor *catalog,
    const char *sourceName, const char *const *lookups, size_t count, cmeContextCopyTarget **target);
/* Current registry/catalog and exact retained witness token/pair, rechecked around
   witness reconciliation. No joint transaction, lease or backup-replay defense.
   Lookup clears context/floor on failure; it alone is not a current-state check. */
int cmeContextCopyTargetCheck(cmeContextManager *manager, const cmeContextCopyTarget *target);
int cmeContextCopyTargetLookup(const cmeContextCopyTarget *target, const char *table,
    int64_t row, const char *field, cmeStorageContext *context, unsigned int *floor);
void cmeContextCopyTargetFree(cmeContextCopyTarget **target);
/* Owned source map and stored-map binding from this capability's approved plan,
   not a caller-selected substitute. Recheck the capability around construction.
   Outputs clear on failure; release with MapFree/BindingFree. Returns 0/2/1. */
int cmeContextCopyTargetSource(cmeContextManager *manager, const cmeContextCopyTarget *target,
    cmeContextMap **map, cmeContextBinding **binding);

typedef struct
{
    unsigned char allocationDigest[32];
    cmeContextAnchor registry;
    cmeContextMapAnchor catalog;
    cmeContextWitnessAnchor witness;
} cmeContextCopyEvidence;
/* Read-only retained evidence, checked against the current capability before
   and after copying. Output clears on failure; no adoption/advancement. */
int cmeContextCopyTargetEvidence(cmeContextManager *manager, const cmeContextCopyTarget *target,
    cmeContextCopyEvidence *evidence);

/* Trusted OFFLINE guarded admission of an already verified copy allocation.
   Retain the signed ticket/hash, original/next catalog and exact witness token
   durably BEFORE commit. Evidence remains caller-verified opaque metadata; no
   physical acceptance/custody/publication check or lease is supplied here.
   Ready admission requires the exact original witness pair/token. An admitted
   retry accepts only that original pair awaiting advancement, or its exact
   one-step acknowledged successor. Never advances witness or releases the
   global catalog block. Explicit witness advancement/retention remains required.
   Inputs stable/nonoverlapping. state clears on failure; return 0/1/2. */
int cmeContextWitnessColumnAdmissionCommit(cmeContextManager *manager, cmeContextWitness *witness,
    const cmeContextWitnessAnchor *retained, const cmeContextAnchor *registry,
    const cmeContextMapAnchor *original, const cmeContextMapAnchor *next,
    const char *name, const unsigned char evidence[32], const unsigned char *ticket, size_t length,
    const unsigned char digest[32], int *state);

#endif
