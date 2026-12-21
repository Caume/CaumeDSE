/* Explicit local owner approval for offline, byte-preserving ColumnFile moves. */
#include "admin.h"
#include "context_column.h"
#include "context_column_internal.h"
#include "context_manager.h"
#include "context_offline.h"
#include "context_witness.h"
#include <dirent.h>
#include <inttypes.h>
#include <signal.h>
#include <sys/file.h>

typedef struct
{
    char *values[28],*registration[4],*destinationRegistration[4];
    sqlite3_int64 documentRow,destinationRow;
    int schema;
    cmeContextSlot *slots;
    size_t count;
    unsigned char deployment[16],organization[16],source[32],target[32];
    unsigned char resourcesSource[32],resourcesTarget[32];
    cmeContextAnchor registry;
    cmeContextMapAnchor catalog;
} cmeOwnerApproval;

static int cmeOwnerSameSlot(const cmeContextSlot *a, const cmeContextSlot *b);
static int cmeOwnerOutside(const char *export, const char *path);
static int cmeOwnerSave(cmeOfflineArtifact *parent, const char *path, const unsigned char *bytes, size_t length);
static int cmeCopyOwnerPreflight(const cmeOwnerApproval *approval, const cmeContextMap *source,
    const cmeContextMap *destination, const char *key);
static int cmeCopyOwnerRegistration(sqlite3 *db, const cmeOwnerApproval *approval,
    const cmeOfflineArtifact *column, const char *key);
static int cmeCopyOwnerExport(sqlite3 *db, const cmeOwnerApproval *approval,
    const cmeOfflineArtifact *resources, const char *key);
static int cmeCopyOwnerDestination(sqlite3 *source, sqlite3 *destination,
    const cmeOwnerApproval *approval, const cmeOfflineArtifact *column, const char *key);

static void cmeOwnerWriteHex(FILE *output, const unsigned char *bytes, size_t length)
{
    size_t i;
    for (i=0;i<length;i++) fprintf(output,"%02x",bytes[i]);
}

static void cmeOwnerPrint(const unsigned char *bytes, size_t length)
{
    cmeOwnerWriteHex(stdout,bytes,length);
}

static void cmeOwnerFree(cmeOwnerApproval *approval)
{
    size_t i;
    for (i=0;i<28;i++) free(approval->values[i]);
    for (i=0;i<4;i++) { free(approval->registration[i]); free(approval->destinationRegistration[i]); }
    for (i=0;i<approval->count;i++)
    {
        free((char *)approval->slots[i].lookup); free((char *)approval->slots[i].table);
        free((char *)approval->slots[i].field);
    }
    free(approval->slots);
}

static char *cmeOwnerText(sqlite3_stmt *stmt, int column, size_t maximum)
{
    const char *value;
    size_t length;
    if (sqlite3_column_type(stmt,column)!=SQLITE_TEXT) return(NULL);
    value=(const char *)sqlite3_column_text(stmt,column);
    if (!value || !(length=strlen(value)) || length>maximum ||
        length!=(size_t)sqlite3_column_bytes(stmt,column)) return(NULL);
    return(strdup(value));
}

static int cmeOwnerParse(const char *body, cmeOwnerApproval *approval)
{
    static const char *names[]={"schema","manager","deployment","organization","map","registry",
        "catalog","active","staged","source","target","slots","witness","resources","stagedResources",
        "resourcesSource","resourcesTarget","registration","profile"};
    sqlite3 *db=NULL;
    sqlite3_stmt *stmt=NULL,*slot=NULL;
    unsigned char bytes[73];
    size_t i,seen=0;
    int result=1,step;
    if (sqlite3_open(":memory:",&db)!=SQLITE_OK || sqlite3_prepare_v2(db,
        "SELECT key,type,value FROM json_each(?1) WHERE json_valid(?1)=1 AND json_type(?1)='object'",-1,&stmt,NULL)!=SQLITE_OK ||
        sqlite3_bind_text(stmt,1,body,-1,SQLITE_STATIC)!=SQLITE_OK) goto done;
    while ((step=sqlite3_step(stmt))==SQLITE_ROW)
    {
        const char *key=(const char *)sqlite3_column_text(stmt,0),*type=(const char *)sqlite3_column_text(stmt,1);
        if (!key || !type || strlen(key)!=(size_t)sqlite3_column_bytes(stmt,0)) goto done;
        for (i=0;i<19;i++) if (!strcmp(key,names[i])) break;
        if (i==19 || approval->values[i] || strcmp(type,i==0 ? "integer" : ((i==11 || i==17) ? "array" : "text"))) goto done;
        if (!i)
        {
            if (sqlite3_column_type(stmt,2)!=SQLITE_INTEGER ||
                (sqlite3_column_int64(stmt,2)<1 || sqlite3_column_int64(stmt,2)>3)) goto done;
            approval->schema=(int)sqlite3_column_int64(stmt,2);
            approval->values[i]=strdup("1");
        }
        else approval->values[i]=cmeOwnerText(stmt,2,i==11 ? cmeContextRegistryMaxBytes : PATH_MAX-1);
        if (!approval->values[i]) goto done;
        seen++;
    }
    if (step!=SQLITE_DONE || seen!=(approval->schema==1 ? 12U : (approval->schema==2 ? 13U : 19U)) ||
        (approval->schema==1 ? approval->values[12]!=NULL : approval->values[12]==NULL) ||
        cmeOfflineDecodeHex(approval->values[2],approval->deployment,16) ||
        cmeOfflineDecodeHex(approval->values[3],approval->organization,16) || cmeOfflineDecodeHex(approval->values[5],bytes,73)) goto done;
    for (i=0;i<(approval->schema==1 ? 12U : (approval->schema==2 ? 13U : 19U));i++)
        if (!approval->values[i]) goto done;
    memcpy(approval->registry.deployment,bytes,16); memcpy(approval->registry.organization,bytes+16,16);
    for (i=0;i<8;i++) approval->registry.generation=(approval->registry.generation<<8)|bytes[32+i];
    approval->registry.minimumFormat=bytes[40]; memcpy(approval->registry.digest,bytes+41,32);
    if (memcmp(approval->deployment,bytes,16) || memcmp(approval->organization,bytes+16,16) ||
        cmeOfflineDecodeHex(approval->values[6],bytes,40) || cmeOfflineDecodeHex(approval->values[9],approval->source,32) ||
        cmeOfflineDecodeHex(approval->values[10],approval->target,32)) goto done;
    for (i=0;i<8;i++) approval->catalog.revision=(approval->catalog.revision<<8)|bytes[i];
    memcpy(approval->catalog.digest,bytes+8,32);
    sqlite3_finalize(stmt); stmt=NULL;
    if (approval->schema==3)
    {
        if (cmeOfflineDecodeHex(approval->values[15],approval->resourcesSource,32) ||
            cmeOfflineDecodeHex(approval->values[16],approval->resourcesTarget,32) || sqlite3_prepare_v2(db,
            "SELECT json_extract(?1,'$[0]'),json_extract(?1,'$[1]'),json_extract(?1,'$[2]'),"
            "json_extract(?1,'$[3]'),json_extract(?1,'$[4]') WHERE json_array_length(?1)=5 AND "
            "json_type(?1,'$[0]')='integer' AND json_type(?1,'$[1]')='text' AND json_type(?1,'$[2]')='text' "
            "AND json_type(?1,'$[3]')='text' AND json_type(?1,'$[4]')='text'",-1,&stmt,NULL)!=SQLITE_OK ||
            sqlite3_bind_text(stmt,1,approval->values[17],-1,SQLITE_STATIC)!=SQLITE_OK || sqlite3_step(stmt)!=SQLITE_ROW ||
            sqlite3_column_type(stmt,0)!=SQLITE_INTEGER || (approval->documentRow=sqlite3_column_int64(stmt,0))<1) goto done;
        for (i=0;i<4;i++) if (!(approval->registration[i]=cmeOwnerText(stmt,(int)i+1,128))) goto done;
        sqlite3_finalize(stmt); stmt=NULL;
    }
    approval->slots=calloc(cmeContextRegistryMaxEntries,sizeof(*approval->slots));
    if (!approval->slots || sqlite3_prepare_v2(db,"SELECT type,value FROM json_each(?1)",-1,&stmt,NULL)!=SQLITE_OK ||
        sqlite3_bind_text(stmt,1,approval->values[11],-1,SQLITE_STATIC)!=SQLITE_OK || sqlite3_prepare_v2(db,
        "SELECT json_array_length(?1),json_extract(?1,'$[0]'),json_extract(?1,'$[1]'),"
        "json_extract(?1,'$[2]'),json_extract(?1,'$[3]') WHERE json_type(?1,'$[0]')='text' "
        "AND json_type(?1,'$[1]')='text' AND json_type(?1,'$[2]')='integer' AND json_type(?1,'$[3]')='text'",
        -1,&slot,NULL)!=SQLITE_OK) goto done;
    while ((step=sqlite3_step(stmt))==SQLITE_ROW)
    {
        cmeContextSlot *entry;
        if (approval->count==cmeContextRegistryMaxEntries || strcmp((const char *)sqlite3_column_text(stmt,0),"array") ||
            sqlite3_bind_text(slot,1,(const char *)sqlite3_column_text(stmt,1),-1,SQLITE_TRANSIENT)!=SQLITE_OK ||
            sqlite3_step(slot)!=SQLITE_ROW || sqlite3_column_int(slot,0)!=4 ||
            sqlite3_column_type(slot,3)!=SQLITE_INTEGER) goto done;
        entry=&approval->slots[approval->count++];
        entry->lookup=cmeOwnerText(slot,1,128); entry->table=cmeOwnerText(slot,2,64);
        entry->row=sqlite3_column_int64(slot,3); entry->field=cmeOwnerText(slot,4,64);
        if (!entry->lookup || !entry->table || !entry->field || sqlite3_reset(slot)!=SQLITE_OK) goto done;
        for (i=0;i+1<approval->count;i++)
            if (cmeOwnerSameSlot(entry,&approval->slots[i]) ||
                (!strcmp(entry->table,approval->slots[i].table) && entry->row==approval->slots[i].row &&
                 !strcmp(entry->field,approval->slots[i].field))) goto done;
    }
    if (step==SQLITE_DONE && approval->count) result=0;
done:
    sqlite3_finalize(stmt); sqlite3_finalize(slot); sqlite3_close(db); return(result);
}

static int cmeOwnerFile(const char *path, size_t maximum, char **body)
{
    return(cmeOfflineReadPrivate(path,maximum,body,NULL,cmeOfflineTextFile));
}

typedef enum
{
    cmeColumnOwnerRead=1,
    cmeColumnOwnerPrepare=2,
    cmeColumnOwnerComplete=4,
    cmeColumnOwnerAdmissionPrepare=8,
    cmeColumnOwnerAdmissionComplete=16,
    cmeColumnOwnerPublicationPrepare=32,
    cmeColumnOwnerPublish=64,
    cmeColumnOwnerPublicationRecover=128,
    cmeColumnOwnerUpdateCatalog=256,
    cmeColumnOwnerRevokePrepare=512,
    cmeColumnOwnerRevokeComplete=1024
} cmeColumnOwnerAction;

#define CME_COLUMN_ADMISSION_APPROVAL_MAX (4U*1024U*1024U)

enum
{
    admissionSchema, admissionRegistry, admissionCatalog, admissionMap, admissionLookups,
    admissionAllocation, admissionAllocationDigest, admissionSourceProfile, admissionDestinationMap,
    admissionSourceDigest, admissionCandidateDigest, admissionRegistrationDigest, admissionMetadataProfile,
    admissionSourceFile, admissionDestinationFile, admissionSourceDocument, admissionDestinationDocument,
    admissionStorageId, admissionOrganizationResource, admissionColumnId, admissionStoragePath,
    admissionSourceRow, admissionDestinationRow, admissionSourceResources, admissionCandidateResources,
    admissionExportDigest, admissionRegistrationReceipt, admissionReceiptDigest, admissionCompanions,
    admissionAcceptance, admissionAcceptanceDigest, admissionPublicationDirectory, admissionPublicationJob,
    admissionPublicationDigest, admissionStaging, admissionFields
};

typedef struct
{
    char *value[admissionFields];
    const char **lookups;
    size_t lookupCount;
    cmeContextColumnExportArtifact *companions;
    size_t companionCount;
    int64_t sourceRow,destinationRow;
    int schema;
} cmeColumnAdmissionApproval;

static void cmeColumnAdmissionApprovalFree(cmeColumnAdmissionApproval *approval)
{
    size_t i;
    for (i=0;i<admissionFields;i++) free(approval->value[i]);
    for (i=0;i<approval->lookupCount;i++) free((char *)approval->lookups[i]);
    for (i=0;i<approval->companionCount;i++)
    {
        free((char *)approval->companions[i].name);
        free((char *)approval->companions[i].legacyProfile);
    }
    free(approval->lookups);
    free(approval->companions);
}

static int cmeColumnAdmissionParse(const char *body, cmeColumnAdmissionApproval *approval)
{
    static const char *const names[admissionFields]={
        "schema","originalRegistry","catalog","sourceMap","lookups","allocationPlan","allocationDigest",
        "sourceProfile","destinationMap","sourceDigest","candidateDigest","registrationEvidenceDigest",
        "metadataProfile","sourceFile","destinationFile","sourceDocument","destinationDocument",
        "storageId","organizationResource","columnId","storagePath","sourceRow","destinationRow",
        "sourceResourcesDigest","candidateResourcesDigest","exportDigest","registrationReceipt",
        "registrationReceiptDigest","companions","acceptanceReceipt","acceptanceDigest",
        "publicationDirectory","publicationJob","publicationDigest","staging"
    };
    sqlite3 *db=NULL;
    sqlite3_stmt *member=NULL,*tuple=NULL;
    unsigned char seen[admissionFields]={0};
    size_t i,count=0;
    int result=1,step;
    if (sqlite3_open(":memory:",&db)!=SQLITE_OK ||
        sqlite3_prepare_v2(db,"SELECT key,type,value FROM json_each(?1) WHERE json_valid(?1)=1 AND json_type(?1)='object'",
            -1,&member,NULL)!=SQLITE_OK ||
        sqlite3_bind_text(member,1,body,-1,SQLITE_STATIC)!=SQLITE_OK) goto done;
    while ((step=sqlite3_step(member))==SQLITE_ROW)
    {
        const char *key=(const char *)sqlite3_column_text(member,0);
        const char *type=(const char *)sqlite3_column_text(member,1);
        if (!key || !type || strlen(key)!=(size_t)sqlite3_column_bytes(member,0)) goto done;
        for (i=0;i<admissionFields;i++) if (!strcmp(key,names[i])) break;
        if (i==admissionFields || seen[i]) goto done;
        seen[i]=1;
        count++;
        if (i==admissionSchema || i==admissionSourceRow || i==admissionDestinationRow)
        {
            int64_t number=sqlite3_column_int64(member,2);
            if (strcmp(type,"integer") || sqlite3_column_type(member,2)!=SQLITE_INTEGER || number<1) goto done;
            if (i==admissionSchema)
            {
                if (number!=1 && number!=2) goto done;
                approval->schema=(int)number;
            }
            else if (i==admissionSourceRow) approval->sourceRow=number;
            else approval->destinationRow=number;
        }
        else
        {
            int array=i==admissionLookups || i==admissionCompanions;
            if (strcmp(type,array ? "array" : "text") ||
                !(approval->value[i]=cmeOwnerText(member,2,array ? CME_COLUMN_ADMISSION_APPROVAL_MAX : PATH_MAX-1))) goto done;
        }
    }
    if (step!=SQLITE_DONE || count+(seen[admissionPublicationDigest] ? 0U : 1U)!=admissionFields) goto done;
    sqlite3_finalize(member);
    member=NULL;

    approval->lookups=calloc(cmeContextRegistryMaxEntries,sizeof(*approval->lookups));
    approval->companions=calloc(cmeContextRegistryMaxEntries+2,sizeof(*approval->companions));
    if (!approval->lookups || !approval->companions ||
        sqlite3_prepare_v2(db,"SELECT type,value FROM json_each(?1) ORDER BY key",-1,&member,NULL)!=SQLITE_OK ||
        sqlite3_bind_text(member,1,approval->value[admissionLookups],-1,SQLITE_STATIC)!=SQLITE_OK) goto done;
    while ((step=sqlite3_step(member))==SQLITE_ROW)
    {
        if (approval->lookupCount==cmeContextRegistryMaxEntries ||
            strcmp((const char *)sqlite3_column_text(member,0),"text")) goto done;
        approval->lookups[approval->lookupCount]=cmeOwnerText(member,1,128);
        if (!approval->lookups[approval->lookupCount]) goto done;
        approval->lookupCount++;
    }
    if (step!=SQLITE_DONE || !approval->lookupCount || sqlite3_reset(member)!=SQLITE_OK ||
        sqlite3_bind_text(member,1,approval->value[admissionCompanions],-1,SQLITE_STATIC)!=SQLITE_OK ||
        sqlite3_prepare_v2(db,"SELECT json_extract(?1,'$[0]'),json_extract(?1,'$[1]'),json_extract(?1,'$[2]'),"
            "json_extract(?1,'$[3]') WHERE json_array_length(?1)=?2 AND json_type(?1,'$[0]')='text' "
            "AND json_type(?1,'$[1]')='integer' AND json_type(?1,'$[2]')='text' "
            "AND (?2=3 OR json_type(?1,'$[3]') IN ('text','null'))",-1,&tuple,NULL)!=SQLITE_OK ||
        sqlite3_bind_int(tuple,2,approval->schema+2)!=SQLITE_OK) goto done;
    while ((step=sqlite3_step(member))==SQLITE_ROW)
    {
        cmeContextColumnExportArtifact *entry;
        int64_t length;
        char *digest;
        int invalid;
        if (approval->companionCount==cmeContextRegistryMaxEntries+2 ||
            strcmp((const char *)sqlite3_column_text(member,0),"array") ||
            sqlite3_bind_value(tuple,1,sqlite3_column_value(member,1))!=SQLITE_OK ||
            sqlite3_step(tuple)!=SQLITE_ROW || sqlite3_column_type(tuple,1)!=SQLITE_INTEGER) goto done;
        length=sqlite3_column_int64(tuple,1);
        if (length<1 || length>cmeContextColumnMaxImageBytes) goto done;
        entry=&approval->companions[approval->companionCount++];
        entry->length=(size_t)length;
        entry->name=cmeOwnerText(tuple,0,NAME_MAX);
        digest=cmeOwnerText(tuple,2,64);
        invalid=cmeOfflineDecodeHex(digest,entry->digest,sizeof(entry->digest));
        free(digest);
        if (!entry->name || invalid) goto done;
        if (approval->schema==2)
        {
            if (!strcmp(entry->name,"LogsDB") || !strcmp(entry->name,"RolesDB"))
            {
                if (sqlite3_column_type(tuple,3)!=SQLITE_NULL) goto done;
            }
            else if (!(entry->legacyProfile=cmeOwnerText(tuple,3,16))) goto done;
        }
        if (sqlite3_reset(tuple)!=SQLITE_OK) goto done;
    }
    if (step==SQLITE_DONE && approval->companionCount) result=0;
done:
    sqlite3_finalize(tuple);
    sqlite3_finalize(member);
    sqlite3_close(db);
    return(result);
}

static int cmeColumnOwnerVerifyExport(cmeColumnOwnerAction action, cmeContextManager *manager, cmeContextWitness *witness,
    const cmeContextWitnessAnchor *retained, const cmeContextColumnCustodyRoot roots[2],
    const char *manifest, const char *manifestDigest, const char *sourceKeyPath, const char *registrationKeyPath,
    const char *passwordPath, const char *retainedPublication, cmeContextV2Buffer *journal, unsigned char digest[32])
{
    cmeColumnAdmissionApproval approval={0};
    cmeContextAnchor original={0};
    cmeContextMapAnchor catalog={0};
    cmeContextColumnTransformApproval transform={0};
    cmeContextColumnRegistrationApproval registration={0};
    cmeContextColumnRegistrationInputs credentials={0};
    cmeContextColumnExportInputs export={0};
    cmeContextColumnPublication publication={0};
    cmeContextColumnCustodyRoot stage;
    cmeOfflineArtifact control={.file=-1,.directory=-1};
    cmeContextCopyTarget *target=NULL;
    cmeContextColumnCustody *custody=NULL;
    char *body=NULL,*allocation=NULL,*receipt=NULL,*acceptance=NULL,*sourceKey=NULL,*registrationKey=NULL,*password=NULL;
    char controlPath[PATH_MAX];
    char *const *v=approval.value;
    size_t bodyLength=0,allocationLength=0,acceptanceLength=0,sourceKeyLength=0,registrationKeyLength=0,i;
    unsigned char bytes[73],expected[32],actual[32],allocationDigest[32],acceptanceDigest[32],publicationDigest[32];
    unsigned int written=0;
    int pathLength,result=1,state=0;

    if (cmeOfflineDecodeHex(manifestDigest,expected,sizeof(expected)) ||
        cmeOfflineReadPrivate(manifest,CME_COLUMN_ADMISSION_APPROVAL_MAX,&body,&bodyLength,cmeOfflineTextFile) ||
        !EVP_Digest(body,bodyLength,actual,&written,EVP_sha256(),NULL) || written!=sizeof(actual) ||
        CRYPTO_memcmp(actual,expected,sizeof(actual)) || cmeColumnAdmissionParse(body,&approval) ||
        cmeOfflineDecodeHex(v[admissionRegistry],bytes,73)) goto done;
    memcpy(original.deployment,bytes,16);
    memcpy(original.organization,bytes+16,16);
    for (i=0;i<8;i++) original.generation=(original.generation<<8)|bytes[32+i];
    original.minimumFormat=bytes[40];
    memcpy(original.digest,bytes+41,32);
    if (cmeOfflineDecodeHex(v[admissionCatalog],bytes,40)) goto done;
    for (i=0;i<8;i++) catalog.revision=(catalog.revision<<8)|bytes[i];
    memcpy(catalog.digest,bytes+8,32);

    if (action==cmeColumnOwnerAdmissionPrepare)
    {
        /* Existing approval files can carry the original publication pin. */
        if (!!v[admissionPublicationDigest]==!!retainedPublication) goto done;
        if (!retainedPublication) retainedPublication=v[admissionPublicationDigest];
    }
    else if (v[admissionPublicationDigest]) goto done;
    if (action!=cmeColumnOwnerPublicationPrepare && cmeOfflineDecodeHex(retainedPublication,publicationDigest,32)) goto done;

    if (cmeOfflineDecodeHex(v[admissionAllocationDigest],allocationDigest,32) ||
        cmeOfflineDecodeHex(v[admissionAcceptanceDigest],acceptanceDigest,32) ||
        cmeOfflineDecodeHex(v[admissionSourceDigest],transform.sourceDigest,32) ||
        cmeOfflineDecodeHex(v[admissionCandidateDigest],transform.candidateDigest,32) ||
        cmeOfflineDecodeHex(v[admissionRegistrationDigest],transform.registrationEvidenceDigest,32) ||
        cmeOfflineDecodeHex(v[admissionSourceResources],registration.sourceResourcesDigest,32) ||
        cmeOfflineDecodeHex(v[admissionCandidateResources],registration.candidateResourcesDigest,32) ||
        cmeOfflineDecodeHex(v[admissionExportDigest],export.approvalDigest,32) ||
        cmeOfflineDecodeHex(v[admissionReceiptDigest],export.registrationReceiptDigest,32)) goto done;
    if (strchr(v[admissionPublicationJob],'/')) goto done;
    pathLength=snprintf(controlPath,sizeof(controlPath),"%s/%s",v[admissionPublicationDirectory],v[admissionPublicationJob]);
    if (pathLength<0 || (size_t)pathLength>=sizeof(controlPath) || cmeOfflineOpen(controlPath,0,&control) ||
        cmeOfflineReadPrivate(v[admissionAllocation],cmeContextCopyPlanMaxBytes,&allocation,&allocationLength,cmeOfflineBinaryFile) ||
        cmeOfflineReadPrivate(v[admissionRegistrationReceipt],cmeContextColumnTransformMaxBytes,&receipt,
            &export.registrationReceiptLength,cmeOfflineBinaryFile) ||
        cmeOfflineReadPrivate(v[admissionAcceptance],cmeContextColumnAcceptanceMaxBytes,&acceptance,&acceptanceLength,cmeOfflineBinaryFile) ||
        cmeOfflineReadPrivate(sourceKeyPath,256,&sourceKey,&sourceKeyLength,cmeOfflineTextFile) ||
        cmeOfflineReadPrivate(registrationKeyPath,256,&registrationKey,&registrationKeyLength,cmeOfflineTextFile) ||
        cmeOfflineReadPrivate(passwordPath,256,&password,&credentials.passwordLength,cmeOfflineBinaryFile)) goto done;

    credentials.sourceKey=sourceKey;
    credentials.registrationKey=registrationKey;
    credentials.password=(const unsigned char *)password;
    transform.sourceProfile=v[admissionSourceProfile];
    transform.destinationMap=v[admissionDestinationMap];
    registration.metadataProfile=v[admissionMetadataProfile];
    registration.sourceFile=v[admissionSourceFile];
    registration.destinationFile=v[admissionDestinationFile];
    registration.sourceDocument=v[admissionSourceDocument];
    registration.destinationDocument=v[admissionDestinationDocument];
    registration.storageId=v[admissionStorageId];
    registration.organizationResource=v[admissionOrganizationResource];
    registration.columnId=v[admissionColumnId];
    registration.storagePath=v[admissionStoragePath];
    registration.sourceRow=approval.sourceRow;
    registration.destinationRow=approval.destinationRow;
    export.companions=approval.companions;
    export.count=approval.companionCount;
    export.registrationReceipt=(const unsigned char *)receipt;
    publication.directory=control.directory;
    publication.name=control.name;
    publication.destination=roots[1];
    stage=(cmeContextColumnCustodyRoot){.parent=roots[1].parent,.name=v[admissionStaging]};

    result=cmeContextWitnessCopyTargetBind(manager,witness,retained,(const unsigned char *)allocation,allocationLength,
        allocationDigest,&original,&catalog,v[admissionMap],approval.lookups,approval.lookupCount,&target);
    if (result) goto done;
    if (action==cmeColumnOwnerPublicationRecover)
    {
        result=cmeContextColumnPublicationRecover(manager,target,&transform,&registration,&credentials,&export,
            &roots[0],&stage,(const unsigned char *)acceptance,acceptanceLength,acceptanceDigest,
            &publication,publicationDigest,&state);
        if (!result && state!=2) result=1;
        goto done;
    }
    result=cmeContextColumnCustodyOpen(manager,target,&transform,&registration,&credentials,&export,
        &roots[0],action==cmeColumnOwnerAdmissionPrepare ? &roots[1] : &stage,
        (const unsigned char *)acceptance,acceptanceLength,acceptanceDigest,&custody);
    if (result) goto done;
    if (action==cmeColumnOwnerAdmissionPrepare)
        result=cmeContextColumnAdmissionPrepare(custody,&publication,stage.name,publicationDigest,
            (const unsigned char *)allocation,allocationLength,allocationDigest,&original,journal,digest);
    else if (action==cmeColumnOwnerPublicationPrepare)
        result=cmeContextColumnPublicationPrepare(custody,&publication,digest);
    else
    {
        result=cmeContextColumnPublicationPublish(custody,&publication,publicationDigest,&state);
        if (!result && state!=2) result=1;
    }

done:
    if (sourceKey) OPENSSL_cleanse(sourceKey,sourceKeyLength);
    if (registrationKey) OPENSSL_cleanse(registrationKey,registrationKeyLength);
    if (password) OPENSSL_cleanse(password,credentials.passwordLength);
    free(sourceKey);
    free(registrationKey);
    free(password);
    free(body);
    free(allocation);
    free(receipt);
    free(acceptance);
    cmeContextColumnCustodyFree(&custody);
    cmeContextCopyTargetFree(&target);
    cmeOfflineClose(&control);
    cmeColumnAdmissionApprovalFree(&approval);
    return(result);
}

static void cmeColumnOwnerAnchor(const char *label, uint64_t revision, const unsigned char digest[32])
{
    unsigned char number[8];
    size_t i;
    for (i=0;i<sizeof(number);i++) number[i]=(unsigned char)(revision>>(56-8*i));
    fputs(label,stdout);
    cmeOwnerPrint(number,sizeof(number));
    cmeOwnerPrint(digest,32);
    putchar('\n');
}

static int cmeColumnOwnerMain(int argc, char **argv)
{
    enum
    {
        registryDirectory, witnessDirectory, deploymentId, organizationId, sourceExport, publishedExport,
        envelopePath, registryKeyFile, witnessKeyFile, releaseDigest, witnessToken, admissionPath,
        admissionDigest, passwordFile, tableName, rowNumber, fieldName, approvalPath, approvalDigest,
        sourceKeyFile, registrationKeyFile, publicationPin,
        activeResources, catalogOrg, catalogStorage, catalogDocument, metadataProfile,
        revocationPath, revocationDigest, optionCount
    };
    enum
    {
        revocationActions=cmeColumnOwnerRevokePrepare|cmeColumnOwnerRevokeComplete,
        releaseActions=cmeColumnOwnerRead|cmeColumnOwnerPrepare|cmeColumnOwnerComplete|cmeColumnOwnerUpdateCatalog|revocationActions,
        publicationActions=cmeColumnOwnerPublicationPrepare|cmeColumnOwnerPublish|cmeColumnOwnerPublicationRecover,
        custodyActions=cmeColumnOwnerAdmissionPrepare|publicationActions,
        allActions=releaseActions|custodyActions|cmeColumnOwnerAdmissionComplete
    };
    static const struct { const char *name; unsigned int actions; } options[optionCount]={
        [registryDirectory]={"--registry-directory",allActions},
        [witnessDirectory]={"--witness-directory",allActions},
        [deploymentId]={"--deployment",allActions},
        [organizationId]={"--organization",allActions},
        [sourceExport]={"--source-export",allActions},
        [publishedExport]={"--published-export",allActions},
        [envelopePath]={"--release-envelope",releaseActions},
        [registryKeyFile]={"--registry-key-file",allActions},
        [witnessKeyFile]={"--witness-key-file",allActions},
        [releaseDigest]={"--release-digest",releaseActions&~cmeColumnOwnerPrepare},
        [witnessToken]={"--retained-witness-token",cmeColumnOwnerRead|cmeColumnOwnerPrepare|custodyActions|
            cmeColumnOwnerUpdateCatalog|cmeColumnOwnerRevokePrepare},
        [admissionPath]={"--admission-journal",cmeColumnOwnerPrepare|cmeColumnOwnerAdmissionPrepare|cmeColumnOwnerAdmissionComplete},
        [admissionDigest]={"--admission-digest",cmeColumnOwnerPrepare|cmeColumnOwnerAdmissionComplete},
        [passwordFile]={"--password-file",cmeColumnOwnerRead|custodyActions},
        [tableName]={"--table",cmeColumnOwnerRead},
        [rowNumber]={"--row",cmeColumnOwnerRead},
        [fieldName]={"--field",cmeColumnOwnerRead},
        [approvalPath]={"--approval",custodyActions},
        [approvalDigest]={"--approval-digest",custodyActions},
        [sourceKeyFile]={"--source-key-file",custodyActions},
        [registrationKeyFile]={"--registration-key-file",custodyActions|cmeColumnOwnerUpdateCatalog},
        [publicationPin]={"--publication-digest",cmeColumnOwnerPublish|cmeColumnOwnerPublicationRecover|cmeColumnOwnerAdmissionPrepare},
        [activeResources]={"--active-resources",cmeColumnOwnerUpdateCatalog},
        [catalogOrg]={"--org-resource-id",cmeColumnOwnerUpdateCatalog},
        [catalogStorage]={"--storage-id",cmeColumnOwnerUpdateCatalog},
        [catalogDocument]={"--document-id",cmeColumnOwnerUpdateCatalog},
        [metadataProfile]={"--metadata-profile",cmeColumnOwnerUpdateCatalog},
        [revocationPath]={"--revocation-envelope",revocationActions},
        [revocationDigest]={"--revocation-digest",cmeColumnOwnerRevokeComplete}
    };
    const char *values[optionCount]={0};
    const char *error="invalid input or unavailable state. Run --help for usage";
    cmeOfflineArtifact source={.file=-1,.directory=-1},published={.file=-1,.directory=-1};
    cmeOfflineArtifact destination={.file=-1,.directory=-1};
    cmeContextColumnCustodyRoot roots[2];
    cmeContextManager *manager=NULL;
    cmeContextWitness *witness=NULL;
    cmeContextColumnReadRelease *release=NULL;
    cmeContextWitnessAnchor acknowledged={0};
    cmeContextColumnAdmissionResult completed={0};
    cmeContextV2Buffer output={0};
    unsigned char deployment[16],organization[16],digest[32],token[40],preparedDigest[32];
    unsigned char revocationPin[32];
    unsigned char registryKey[32]={0},witnessKey[32]={0};
    char *evidence=NULL,*password=NULL,*revocation=NULL;
    FILE *outputStream=NULL,*diagnostics=NULL;
    const char *destinationPath=NULL;
    size_t evidenceLength=0,passwordLength=0,revocationLength=0,option;
    long long row=0;
    int i=2,result=1,savedOutput=-1,savedDiagnostics=-1;
    int reading=!strcmp(argv[1],"context-column-read"),admitting=!strcmp(argv[1],"context-column-admission");
    int publishing=!strcmp(argv[1],"context-column-publication"),preparing;
    int revoking=!strcmp(argv[1],"context-column-revoke");
    int unregistering=!strcmp(argv[1],"context-column-unregister");
    int updatingCatalog=unregistering || !strcmp(argv[1],"context-column-register");
    cmeColumnOwnerAction action=updatingCatalog ? cmeColumnOwnerUpdateCatalog : cmeColumnOwnerRead;

    if (argc==3 && !strcmp(argv[2],"--help"))
    {
        if (reading)
            puts("Usage: caumedse-admin context-column-read --registry-directory DIRECTORY --witness-directory DIRECTORY\n"
                 "  --deployment HEX32 --organization HEX32 --registry-key-file FILE --witness-key-file FILE\n"
                 "  --source-export DIRECTORY --published-export DIRECTORY\n"
                 "  --release-envelope FILE --release-digest SHA256 --retained-witness-token TOKEN\n"
                 "  --password-file FILE --table NAME --row POSITIVE_INTEGER --field NAME\n"
                 "Use absolute canonical paths and private owner files. Stop export writers before reading.\n"
                 "Use the original retained release digest and separately acknowledged witness token.\n"
                 "Password files hold 1-256 raw bytes. Stdout contains the verified cell bytes.");
        else if (updatingCatalog)
            printf("Usage: caumedse-admin %s --registry-directory DIRECTORY --witness-directory DIRECTORY\n"
                 "  --deployment HEX32 --organization HEX32 --registry-key-file FILE --witness-key-file FILE\n"
                 "  --source-export DIRECTORY --published-export DIRECTORY\n"
                 "  --release-envelope FILE --release-digest SHA256 --retained-witness-token TOKEN\n"
                 "  --active-resources PATH --registration-key-file FILE --metadata-profile AES_PROFILE\n"
                 "  --org-resource-id ORG --storage-id STORAGE --document-id DOCUMENT\n"
                 "Stop the engine and catalog writers. Use an existing private ResourcesDB at an absolute canonical path.\n"
                 "Use the original retained release digest and the separately acknowledged witness token.\n"
                 "Success prints registration=%s, including an exact retry.\n",argv[1],unregistering ? "absent" : "present");
        else if (publishing)
            puts("Usage: caumedse-admin context-column-publication (prepare | publish | recover)\n"
                 "  --registry-directory DIRECTORY --witness-directory DIRECTORY --deployment HEX32 --organization HEX32\n"
                 "  --registry-key-file FILE --witness-key-file FILE --source-export DIRECTORY --published-export DIRECTORY\n"
                 "  --approval FILE --approval-digest RETAINED_SHA256 --retained-witness-token W0\n"
                 "  --source-key-file FILE --registration-key-file FILE --password-file FILE\n"
                 "  Publish and recover: --publication-digest RETAINED_SHA256\n"
                 "Use absolute canonical paths and private owner files. Stop export writers.\n"
                 "Prepare prints the intent digest. Retain it independently before publish or recover.\n"
                 "Recover an interrupted publish using the original approval and retained intent digest.");
        else if (admitting)
            puts("Usage: caumedse-admin context-column-admission (prepare | complete)\n"
                 "  --registry-directory DIRECTORY --witness-directory DIRECTORY --deployment HEX32 --organization HEX32\n"
                 "  --registry-key-file FILE --witness-key-file FILE --source-export DIRECTORY --published-export DIRECTORY\n"
                 "  Prepare: --approval FILE --approval-digest RETAINED_SHA256 --retained-witness-token W0\n"
                 "    --source-key-file FILE --registration-key-file FILE --password-file FILE --admission-journal NEW_FILE\n"
                 "    Supply --publication-digest RETAINED_SHA256 when the approval omits publicationDigest.\n"
                 "  Complete or recover: --admission-journal FILE --admission-digest RETAINED_SHA256\n"
                 "Use absolute canonical paths and private owner files. Stop export writers.\n"
                 "Retain the prepared journal digest independently before completing.\n"
                 "Complete prints the blocked catalog and witness tokens.");
        else if (revoking)
            puts("Usage: caumedse-admin context-column-revoke (prepare | complete)\n"
                 "  --registry-directory DIRECTORY --witness-directory DIRECTORY --deployment HEX32 --organization HEX32\n"
                 "  --registry-key-file FILE --witness-key-file FILE --source-export DIRECTORY --published-export DIRECTORY\n"
                 "  --release-envelope FILE --release-digest RETAINED_SHA256\n"
                 "  Prepare: --retained-witness-token W2 --revocation-envelope NEW_FILE\n"
                 "  Complete or recover: --revocation-envelope FILE --revocation-digest RETAINED_SHA256\n"
                 "Stop the engine and authority/export writers. Use absolute canonical paths and private owner files.\n"
                 "Prepare prints the approval digest. Retain it separately before completion.\n"
                 "Complete prints the catalog and witness tokens. Retry with the original approvals after interruption.");
        else
            puts("Usage: caumedse-admin context-column-release (prepare | complete)\n"
                 "  --registry-directory DIRECTORY --witness-directory DIRECTORY --deployment HEX32 --organization HEX32\n"
                 "  --registry-key-file FILE --witness-key-file FILE --source-export DIRECTORY --published-export DIRECTORY\n"
                 "  Prepare: --admission-journal FILE --admission-digest SHA256 --retained-witness-token W1 --release-envelope NEW_FILE\n"
                 "  Complete or recover: --release-envelope FILE --release-digest RETAINED_SHA256\n"
                 "Use absolute canonical paths and private owner files. Stop export writers.\n"
                 "Prepare saves an envelope and prints its digest. Retain the digest separately before completion.\n"
                 "Complete prints the catalog and witness tokens. Retain the witness token separately before reading.");
        return(0);
    }
    if (!reading && !updatingCatalog)
    {
        if (argc<3) goto done;
        if (revoking)
        {
            if (!strcmp(argv[2],"prepare")) action=cmeColumnOwnerRevokePrepare;
            else if (!strcmp(argv[2],"complete")) action=cmeColumnOwnerRevokeComplete;
            else goto done;
        }
        else if (!strcmp(argv[2],"prepare"))
            action=publishing ? cmeColumnOwnerPublicationPrepare : (admitting ? cmeColumnOwnerAdmissionPrepare : cmeColumnOwnerPrepare);
        else if (publishing && !strcmp(argv[2],"publish")) action=cmeColumnOwnerPublish;
        else if (publishing && !strcmp(argv[2],"recover")) action=cmeColumnOwnerPublicationRecover;
        else if (!publishing && !strcmp(argv[2],"complete"))
            action=admitting ? cmeColumnOwnerAdmissionComplete : cmeColumnOwnerComplete;
        else goto done;
        i++;
    }
    preparing=action==cmeColumnOwnerPrepare || action==cmeColumnOwnerAdmissionPrepare || action==cmeColumnOwnerRevokePrepare;
    for (;i<argc;i++)
    {
        for (option=0;option<optionCount;option++)
            if (!strcmp(argv[i],options[option].name)) break;
        if (option==optionCount || !(options[option].actions&action) || values[option] ||
            ++i>=argc || !*argv[i]) goto done;
        values[option]=argv[i];
    }
    for (option=0;option<optionCount;option++)
    {
        if (option==publicationPin && action==cmeColumnOwnerAdmissionPrepare) continue;
        if ((options[option].actions&action) && !values[option]) goto done;
    }

    if (reading)
    {
        if (strspn(values[rowNumber],"0123456789")!=strlen(values[rowNumber])) goto done;
        errno=0;
        row=strtoll(values[rowNumber],NULL,10);
        if (errno || row<1 || row>INT64_MAX) goto done;
    }
    if (options[witnessToken].actions&action)
    {
        if (cmeOfflineDecodeHex(values[witnessToken],token,sizeof(token))) goto done;
        for (i=0;i<8;i++) acknowledged.revision=(acknowledged.revision<<8)|token[i];
        memcpy(acknowledged.digest,token+8,sizeof(acknowledged.digest));
        if (!acknowledged.revision) goto done;
    }
    if (cmeOfflineDecodeHex(values[deploymentId],deployment,sizeof(deployment)) ||
        cmeOfflineDecodeHex(values[organizationId],organization,sizeof(organization)) ||
        cmeOfflineOpen(values[sourceExport],0,&source) || cmeOfflineOpen(values[publishedExport],0,&published)) goto done;
    if (updatingCatalog && (!cmeOwnerOutside(values[sourceExport],values[activeResources]) ||
        !cmeOwnerOutside(values[publishedExport],values[activeResources]) ||
        !cmeOwnerOutside(values[registryDirectory],values[activeResources]) ||
        !cmeOwnerOutside(values[witnessDirectory],values[activeResources]))) goto done;

    if (preparing)
    {
        destinationPath=values[revoking ? revocationPath : (admitting ? admissionPath : envelopePath)];
        if (!cmeOwnerOutside(values[sourceExport],destinationPath) || !cmeOwnerOutside(values[publishedExport],destinationPath) ||
            !cmeOwnerOutside(values[registryDirectory],destinationPath) || !cmeOwnerOutside(values[witnessDirectory],destinationPath) ||
            cmeOfflineOpen(destinationPath,0,&destination) || cmeOfflineAbsent(&destination)) goto done;
    }
    if (action==cmeColumnOwnerPrepare || action==cmeColumnOwnerAdmissionComplete)
    {
        if (cmeOfflineDecodeHex(values[admissionDigest],digest,sizeof(digest)) ||
            cmeOfflineReadPrivate(values[admissionPath],cmeContextColumnAdmissionMaxBytes,&evidence,&evidenceLength,
                preparing ? cmeOfflineBinaryFile : cmeOfflineDurableBinaryFile)) goto done;
    }
    else if ((options[releaseDigest].actions&action) && (cmeOfflineDecodeHex(values[releaseDigest],digest,sizeof(digest)) ||
        cmeOfflineReadPrivate(values[envelopePath],cmeContextColumnGlobalMaxBytes,&evidence,&evidenceLength,
            reading || updatingCatalog ? cmeOfflineBinaryFile : cmeOfflineDurableBinaryFile))) goto done;
    if (action==cmeColumnOwnerRevokeComplete &&
        (cmeOfflineDecodeHex(values[revocationDigest],revocationPin,sizeof(revocationPin)) ||
         cmeOfflineReadPrivate(values[revocationPath],cmeContextColumnRevocationMaxBytes,&revocation,&revocationLength,
            cmeOfflineDurableBinaryFile))) goto done;

    if (cmeOfflineReadKey(values[registryKeyFile],registryKey) ||
        cmeOfflineReadKey(values[witnessKeyFile],witnessKey) ||
        !CRYPTO_memcmp(registryKey,witnessKey,sizeof(registryKey)) ||
        cmeContextManagerOpen(values[registryDirectory],0,registryKey,deployment,organization,&manager) ||
        cmeContextWitnessOpen(values[witnessDirectory],0,witnessKey,deployment,organization,NULL,NULL,&witness) ||
        signal(SIGPIPE,SIG_IGN)==SIG_ERR) goto done;

    roots[0]=(cmeContextColumnCustodyRoot){.parent=source.directory,.name=source.name};
    roots[1]=(cmeContextColumnCustodyRoot){.parent=published.directory,.name=published.name};
    if ((action&custodyActions) || updatingCatalog)
    {
        /* Keep legacy crypto diagnostics away from the operator output streams. */
        savedOutput=dup(STDOUT_FILENO);
        savedDiagnostics=dup(STDERR_FILENO);
        if (savedOutput<0 || savedDiagnostics<0 || !(outputStream=fdopen(savedOutput,"w"))) goto done;
        savedOutput=-1;
        if (!(diagnostics=fdopen(savedDiagnostics,"w"))) goto done;
        savedDiagnostics=-1;
        if (fflush(NULL) || !freopen("/dev/null","w",stdout) || !freopen("/dev/null","w",stderr)) goto done;
    }
    if (action&custodyActions)
    {
        result=cmeColumnOwnerVerifyExport(action,manager,witness,&acknowledged,roots,values[approvalPath],
            values[approvalDigest],values[sourceKeyFile],values[registrationKeyFile],values[passwordFile],
            values[publicationPin],&output,preparedDigest);
        if (result) goto done;
    }
    if (publishing)
    {
        if (action==cmeColumnOwnerPublicationPrepare)
        {
            fputs("publication-digest=",outputStream);
            cmeOwnerWriteHex(outputStream,preparedDigest,sizeof(preparedDigest));
            fputc('\n',outputStream);
        }
        else fputs("publication-complete\n",outputStream);
    }
    else if (preparing)
    {
        if (revoking)
        {
            result=cmeContextColumnRevocationPrepare(manager,witness,&roots[0],&roots[1],(const unsigned char *)evidence,
                evidenceLength,digest,&acknowledged,&output,preparedDigest);
            if (result) goto done;
        }
        else if (!admitting)
        {
            result=cmeContextColumnGlobalReleasePrepare(manager,witness,&roots[0],&roots[1],(const unsigned char *)evidence,
                evidenceLength,digest,&acknowledged,&output,preparedDigest);
            if (result) goto done;
        }
        result=cmeOwnerSave(&destination,destinationPath,output.bytes,output.length);
        if (result)
        {
            error=revoking ? "could not save the revocation envelope. Preserve any partial file" :
                admitting ? "could not save the admission journal. Preserve any partial file" :
                "could not save the release envelope. Preserve any partial file";
            goto done;
        }
        FILE *out=outputStream ? outputStream : stdout;
        fputs(revoking ? "revocation-digest=" : (admitting ? "admission-digest=" : "release-digest="),out);
        cmeOwnerWriteHex(out,preparedDigest,sizeof(preparedDigest));
        fputc('\n',out);
    }
    else if (!reading && !updatingCatalog)
    {
        if (revoking) result=cmeContextColumnRevocationRun(manager,witness,&roots[0],&roots[1],(const unsigned char *)evidence,
            evidenceLength,digest,(const unsigned char *)revocation,revocationLength,revocationPin,&completed);
        else if (admitting) result=cmeContextColumnAdmissionRun(manager,witness,&roots[0],&roots[1],(const unsigned char *)evidence,
            evidenceLength,digest,&completed);
        else result=cmeContextColumnGlobalReleaseRun(manager,witness,&roots[0],&roots[1],(const unsigned char *)evidence,
            evidenceLength,digest,&completed);
        if (result) goto done;
        cmeColumnOwnerAnchor("catalog=",completed.catalog.revision,completed.catalog.digest);
        cmeColumnOwnerAnchor("witness-token=",completed.witness.revision,completed.witness.digest);
    }
    else
    {
        result=cmeContextColumnGlobalReadOpen(manager,witness,&roots[0],&roots[1],(const unsigned char *)evidence,
            evidenceLength,digest,&acknowledged,&release);
        if (result) goto done;
        if (updatingCatalog)
        {
            if (cmeOfflineReadPrivate(values[registrationKeyFile],256,&password,&passwordLength,cmeOfflineTextFile))
            {
                result=1;
                goto done;
            }
            cmeColumnCatalogQuery query={values[activeResources],values[catalogOrg],values[catalogStorage],
                values[catalogDocument],password,values[metadataProfile]};
            result=cmeColumnUpdateRegistration(release,&query,
                unregistering ? cmeColumnCatalogUnregister : cmeColumnCatalogRegister);
            if (result) goto done;
            fputs(unregistering ? "registration=absent\n" : "registration=present\n",outputStream);
        }
        else
        {
            result=cmeOfflineReadPrivate(values[passwordFile],256,&password,&passwordLength,cmeOfflineBinaryFile);
            if (result) goto done;
            result=cmeContextColumnRead(release,values[tableName],(int64_t)row,values[fieldName],
                (const unsigned char *)password,passwordLength,&output);
            if (result) goto done;
            if (fwrite(output.bytes,1,output.length,stdout)!=output.length)
            {
                result=1;
                error="could not write cell to stdout";
                goto done;
            }
        }
    }
    FILE *out=outputStream ? outputStream : stdout;
    if (fflush(out)==EOF || ferror(out))
    {
        result=1;
        if (publishing) error="could not write publication results. Preserve the intent and retained approvals";
        else if (updatingCatalog) error="could not report registration status. Retry with the original approvals";
        else if (reading) error="could not write cell to stdout";
        else if (revoking) error="could not write revocation results. Retry with the original approvals";
        else if (admitting) error="could not write admission results. Preserve the journal and retained approvals";
        else error="could not write release results. Preserve the envelope and retained approvals";
    }

done:
    if (result)
    {
        if (publishing && result==2) error="publication or witness approval is stale";
        else if (publishing && result==3) error="V2 publication is unavailable";
        else if (updatingCatalog && result==3) error="V2 catalog registration is unavailable";
        else if (result==2) error=revoking ? "revocation or witness approval is stale" :
            (admitting ? "admission or witness approval is stale" : "release or witness approval is stale");
        else if (result==3) error=admitting ? "V2 admission is unavailable" : "V2 reader is unavailable";
        fprintf(diagnostics ? diagnostics : stderr,"%s: %s\n",argv[1],error);
    }
    if (password) OPENSSL_cleanse(password,passwordLength);
    free(password);
    free(evidence);
    free(revocation);
    OPENSSL_cleanse(registryKey,sizeof(registryKey));
    OPENSSL_cleanse(witnessKey,sizeof(witnessKey));
    cmeContextV2BufferFree(&output);
    cmeContextColumnReadReleaseFree(&release);
    cmeContextWitnessClose(&witness);
    cmeContextManagerClose(&manager);
    cmeOfflineClose(&source);
    cmeOfflineClose(&published);
    cmeOfflineClose(&destination);
    if (outputStream) fclose(outputStream);
    if (diagnostics) fclose(diagnostics);
    if (savedOutput>=0) close(savedOutput);
    if (savedDiagnostics>=0) close(savedDiagnostics);
    return(result);
}

static int cmeCopyOwnerParse(const char *body, cmeOwnerApproval *approval)
{
    static const char *names[]={"schema","manager","deployment","organization","map","registry",
        "catalog","witness","export","plan","lookups","source","candidate","sourceDigest","candidateDigest","profile",
        "resources","resourcesDigest","registration","storageAccessPath",
        "destinationResources","destinationResourcesDigest","destinationRegistration","destinationStorageAccessPath",
        "publicationPlan","destinationMap"};
    static const int columns[]={0,1,2,3,4,5,6,12,7,8,11,13,14,15,16,18,19,20,17,21,22,23,24,25,26,27};
    sqlite3 *db=NULL;
    sqlite3_stmt *stmt=NULL;
    unsigned char bytes[73];
    size_t i,seen=0,required;
    int result=1,step;
    if (sqlite3_open(":memory:",&db)!=SQLITE_OK || sqlite3_prepare_v2(db,
        "SELECT key,type,value FROM json_each(?1) WHERE json_valid(?1) AND json_type(?1)='object'",
        -1,&stmt,NULL)!=SQLITE_OK || sqlite3_bind_text(stmt,1,body,-1,SQLITE_STATIC)!=SQLITE_OK) goto done;
    while ((step=sqlite3_step(stmt))==SQLITE_ROW)
    {
        const char *key=(const char *)sqlite3_column_text(stmt,0),*type=(const char *)sqlite3_column_text(stmt,1);
        int column;
        if (!key || !type || strlen(key)!=(size_t)sqlite3_column_bytes(stmt,0)) goto done;
        for (i=0;i<26;i++) if (!strcmp(key,names[i])) break;
        if (i==26) goto done;
        column=columns[i];
        if (approval->values[column] || strcmp(type,!i ? "integer" : ((i==10 || i==18 || i==22) ? "array" : "text"))) goto done;
        if (!i)
        {
            if (sqlite3_column_type(stmt,2)!=SQLITE_INTEGER ||
                (sqlite3_column_int64(stmt,2)<1 || sqlite3_column_int64(stmt,2)>7)) goto done;
            approval->schema=(int)sqlite3_column_int64(stmt,2);
            approval->values[column]=strdup("1");
        }
        else approval->values[column]=cmeOwnerText(stmt,2,i==10 ? cmeContextRegistryMaxBytes : PATH_MAX-1);
        if (!approval->values[column]) goto done;
        seen++;
    }
    required=approval->schema==1 || approval->schema==7 ? 11U :
        (approval->schema==2 ? 16U : (approval->schema>=5 ? (approval->schema==6 ? 26U : 24U) : 20U));
    if (step!=SQLITE_DONE || seen!=required+(approval->schema==7 ? 2U : 0U)) goto done;
    for (i=0;i<required;i++) if (!approval->values[columns[i]]) goto done;
    if (cmeOfflineDecodeHex(approval->values[2],approval->deployment,16) ||
        cmeOfflineDecodeHex(approval->values[3],approval->organization,16) || cmeOfflineDecodeHex(approval->values[5],bytes,73)) goto done;
    memcpy(approval->registry.deployment,bytes,16); memcpy(approval->registry.organization,bytes+16,16);
    for (i=0;i<8;i++) approval->registry.generation=(approval->registry.generation<<8)|bytes[32+i];
    approval->registry.minimumFormat=bytes[40]; memcpy(approval->registry.digest,bytes+41,32);
    if (memcmp(approval->deployment,bytes,16) || memcmp(approval->organization,bytes+16,16) ||
        approval->registry.minimumFormat!=(approval->schema==7 ? 2U : 1U) ||
        cmeOfflineDecodeHex(approval->values[6],bytes,40)) goto done;
    for (i=0;i<8;i++) approval->catalog.revision=(approval->catalog.revision<<8)|bytes[i];
    memcpy(approval->catalog.digest,bytes+8,32);
    if (approval->schema>=2 && cmeOfflineDecodeHex(approval->values[15],approval->source,32)) goto done;
    if (approval->schema==7 && !approval->values[13]) goto done;
    if (approval->schema>=2 && approval->schema<=6 && cmeOfflineDecodeHex(approval->values[16],approval->target,32)) goto done;
    sqlite3_finalize(stmt); stmt=NULL;
    if (approval->schema>=5 && approval->schema<=6 && (cmeOfflineDecodeHex(approval->values[23],approval->resourcesTarget,32) ||
        *approval->values[25]!='/' || strcmp(approval->values[21],approval->values[25]))) goto done;
    if (approval->schema>=3 && approval->schema<=6)
    {
        size_t registration;
        for (registration=0;registration<(approval->schema>=5 ? 2U : 1U);registration++)
        {
            if (cmeOfflineDecodeHex(approval->values[20],approval->resourcesSource,32) || *approval->values[21]!='/' ||
                sqlite3_prepare_v2(db,"SELECT json_extract(?1,'$[0]'),json_extract(?1,'$[1]'),json_extract(?1,'$[2]'),"
                "json_extract(?1,'$[3]'),json_extract(?1,'$[4]') WHERE json_array_length(?1)=5 AND "
                "json_type(?1,'$[0]')='integer' AND json_type(?1,'$[1]')='text' AND json_type(?1,'$[2]')='text' "
                "AND json_type(?1,'$[3]')='text' AND json_type(?1,'$[4]')='text'",-1,&stmt,NULL)!=SQLITE_OK ||
                sqlite3_bind_text(stmt,1,approval->values[registration ? 24 : 17],-1,SQLITE_STATIC)!=SQLITE_OK ||
                sqlite3_step(stmt)!=SQLITE_ROW || sqlite3_column_type(stmt,0)!=SQLITE_INTEGER ||
                sqlite3_column_int64(stmt,0)<1) goto done;
            if (registration) approval->destinationRow=sqlite3_column_int64(stmt,0);
            else approval->documentRow=sqlite3_column_int64(stmt,0);
            for (i=0;i<4;i++)
            {
                char **field=registration ? &approval->destinationRegistration[i] : &approval->registration[i];
                if (!(*field=cmeOwnerText(stmt,(int)i+1,128))) goto done;
            }
            sqlite3_finalize(stmt); stmt=NULL;
        }
        if (approval->schema>=5)
        {
            if (approval->documentRow==approval->destinationRow ||
                !strcmp(approval->registration[0],approval->destinationRegistration[0])) goto done;
            for (i=1;i<4;i++) if (strcmp(approval->registration[i],approval->destinationRegistration[i])) goto done;
        }
    }
    approval->slots=calloc(cmeContextRegistryMaxEntries,sizeof(*approval->slots));
    if (!approval->slots || sqlite3_prepare_v2(db,"SELECT type,value FROM json_each(?1)",-1,&stmt,NULL)!=SQLITE_OK ||
        sqlite3_bind_text(stmt,1,approval->values[11],-1,SQLITE_STATIC)!=SQLITE_OK) goto done;
    while ((step=sqlite3_step(stmt))==SQLITE_ROW)
    {
        if (approval->count==cmeContextRegistryMaxEntries || strcmp((const char *)sqlite3_column_text(stmt,0),"text")) goto done;
        approval->slots[approval->count].lookup=cmeOwnerText(stmt,1,128);
        if (!approval->slots[approval->count++].lookup) goto done;
    }
    if (step==SQLITE_DONE && approval->count) result=0;
done:
    sqlite3_finalize(stmt); sqlite3_close(db); return(result);
}

static int cmeCopyOwnerPaths(const cmeOwnerApproval *approval, const char *manifest,
    const char *key, const char *witnessKey, cmeOfflineArtifact *plan)
{
    const char *directories[]={approval->values[1],approval->values[12],approval->values[7]};
    const char *files[]={manifest,key,witnessKey};
    char parent[PATH_MAX],canonical[PATH_MAX],*slash;
    struct stat status,seen[3];
    size_t i,j;
    if (strlen(approval->values[8])>=sizeof(parent) || cmeOfflineOpen(approval->values[8],0,plan)) return(1);
    strcpy(parent,approval->values[8]); slash=strrchr(parent,'/');
    if (!slash || slash==parent) return(1);
    *slash=0;
    for (i=0;i<3;i++)
    {
        if (!realpath(directories[i],canonical) || strcmp(directories[i],canonical) ||
            lstat(directories[i],&status) || !S_ISDIR(status.st_mode) || status.st_uid!=geteuid() ||
            (status.st_mode&07777)!=0700 || !status.st_nlink ||
            !cmeOwnerOutside(directories[i],parent) || !cmeOwnerOutside(parent,directories[i])) return(1);
        if (status.st_dev==plan->parent.st_dev && status.st_ino==plan->parent.st_ino) return(1);
        for (j=0;j<i;j++) if (status.st_dev==seen[j].st_dev && status.st_ino==seen[j].st_ino) return(1);
        seen[i]=status;
        for (j=0;j<3;j++)
        {
            if (!files[j] || !cmeOwnerOutside(directories[i],files[j])) return(1);
            if (i!=j && !cmeOwnerOutside(directories[i],directories[j])) return(1);
        }
    }
    for (i=0;i<3;i++) if (!strcmp(files[i],approval->values[8])) return(1);
    return(0);
}

/* Keep partial files for inspection and preserve any existing owner receipt. */
static int cmeOwnerSave(cmeOfflineArtifact *parent, const char *path, const unsigned char *bytes, size_t length)
{
    struct stat file,entry,directory;
    char directoryPath[PATH_MAX],*slash;
    size_t offset=0;
    int fd=-1,result=1;
    fd=openat(parent->directory,parent->name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_NONBLOCK,0600);
    if (fd<0 || fchmod(fd,0600)) goto done;
    while (offset<length)
    {
        ssize_t written=write(fd,bytes+offset,length-offset);
        if (written<0 && errno==EINTR) continue;
        if (written<=0) goto done;
        offset+=(size_t)written;
    }
    strcpy(directoryPath,path); slash=strrchr(directoryPath,'/');
    if (!slash) goto done;
    *slash=0;
    if (fsync(fd) || fstat(fd,&file) || !S_ISREG(file.st_mode) || file.st_uid!=geteuid() ||
        (file.st_mode&07777)!=0600 || file.st_nlink!=1 || file.st_size!=(off_t)length ||
        fstatat(parent->directory,parent->name,&entry,AT_SYMLINK_NOFOLLOW) ||
        file.st_dev!=entry.st_dev || file.st_ino!=entry.st_ino || file.st_size!=entry.st_size ||
        fstat(parent->directory,&directory) || directory.st_uid!=geteuid() ||
        (directory.st_mode&07777)!=0700 || !directory.st_nlink || fsync(parent->directory) ||
        lstat(directoryPath,&entry) || entry.st_dev!=directory.st_dev || entry.st_ino!=directory.st_ino) goto done;
    result=0;
done:
    if (fd>=0 && close(fd)) result=1;
    return(result);
}

static void cmeCopyOwnerRegistry(const cmeContextAnchor *anchor, unsigned char bytes[73])
{
    size_t i;
    memcpy(bytes,anchor->deployment,16); memcpy(bytes+16,anchor->organization,16);
    for (i=0;i<8;i++) bytes[32+i]=(unsigned char)(anchor->generation>>(56-8*i));
    bytes[40]=(unsigned char)anchor->minimumFormat; memcpy(bytes+41,anchor->digest,32);
}

static int cmeCopyOwnerCandidatePaths(const cmeOwnerApproval *approval, const cmeOfflineArtifact *plan,
    const char *manifest, const char *key, const char *witnessKey, const char *orgKey)
{
    const char *directories[]={approval->values[1],approval->values[12],approval->values[7]};
    const char *controls[]={manifest,key,witnessKey,orgKey};
    cmeOfflineArtifact source={.file=-1,.directory=-1},candidate={.file=-1,.directory=-1};
    char parent[PATH_MAX],*slash;
    struct stat status;
    size_t i;
    int result=1;
    if (!orgKey || !strcmp(orgKey,key) || !strcmp(orgKey,witnessKey) || !strcmp(orgKey,approval->values[8]) ||
        cmeOfflineOpen(approval->values[13],0,&source) || cmeOfflineOpen(approval->values[14],0,&candidate)) goto done;
    strcpy(parent,approval->values[13]); slash=strrchr(parent,'/'); if (!slash) goto done; *slash=0;
    if (strcmp(parent,approval->values[7])) goto done;
    if (approval->schema>=3)
    {
        char expected[PATH_MAX];
        if (snprintf(expected,sizeof(expected),"%s/ResourcesDB",approval->values[7])>=(int)sizeof(expected) ||
            strcmp(expected,approval->values[19])) goto done;
    }
    strcpy(parent,approval->values[14]); slash=strrchr(parent,'/'); if (!slash) goto done; *slash=0;
    if (approval->schema>=5)
    {
        char expected[PATH_MAX];
        const char *name=strrchr(approval->values[14],'/')+1;
        if (!strcmp(name,strrchr(approval->values[13],'/')+1) || !strcmp(name,"ResourcesDB") ||
            !strcmp(name,"RolesDB") || !strcmp(name,"LogsDB") ||
            snprintf(expected,sizeof(expected),"%s/ResourcesDB",parent)>=(int)sizeof(expected) ||
            strcmp(expected,approval->values[22])) goto done;
    }
    if (candidate.parent.st_dev==plan->parent.st_dev && candidate.parent.st_ino==plan->parent.st_ino) goto done;
    {
        char custody[PATH_MAX];
        strcpy(custody,approval->values[8]); slash=strrchr(custody,'/'); if (!slash) goto done; *slash=0;
        if (!cmeOwnerOutside(custody,parent) || !cmeOwnerOutside(parent,custody)) goto done;
    }
    for (i=0;i<3;i++)
        if (!cmeOwnerOutside(directories[i],parent) || !cmeOwnerOutside(parent,directories[i]) ||
            !cmeOwnerOutside(directories[i],orgKey) || lstat(directories[i],&status) ||
            (status.st_dev==candidate.parent.st_dev && status.st_ino==candidate.parent.st_ino)) goto done;
    for (i=0;i<4;i++) if (!cmeOwnerOutside(parent,controls[i])) goto done;
    result=0;
done:
    cmeOfflineClose(&source); cmeOfflineClose(&candidate); return(result);
}

static int cmeCopyOwnerHashPart(EVP_MD_CTX *hash, const void *bytes, size_t length)
{
    unsigned char encoded[8];
    size_t i;
    for (i=0;i<8;i++) encoded[i]=(unsigned char)((uint64_t)length>>(56-8*i));
    return(!EVP_DigestUpdate(hash,encoded,8) || (length && !EVP_DigestUpdate(hash,bytes,length)));
}

/* Canonical typed request: JSON spelling/key order are not identity. Paths,
   selectors, digests and lookup order remain independently approved evidence. */
static int cmeCopyOwnerRequestDigest(const cmeOwnerApproval *approval, unsigned char digest[32])
{
    static const unsigned char domain[]="CDSE-HKX-COPY-REQUEST-v1";
    EVP_MD_CTX *hash=EVP_MD_CTX_new();
    unsigned char number[8],schema=6;
    size_t i,j;
    unsigned int written;
    int result=1;
    if (!hash || !EVP_DigestInit_ex(hash,EVP_sha256(),NULL) || !EVP_DigestUpdate(hash,domain,sizeof(domain)) ||
        !EVP_DigestUpdate(hash,&schema,1)) goto done;
    for (i=1;i<28;i++)
        if (i!=11 && i!=17 && i!=24 && cmeCopyOwnerHashPart(hash,approval->values[i],
            approval->values[i] ? strlen(approval->values[i]) : 0)) goto done;
    for (i=0;i<8;i++) number[i]=(unsigned char)((uint64_t)approval->count>>(56-8*i));
    if (cmeCopyOwnerHashPart(hash,number,8)) goto done;
    for (i=0;i<approval->count;i++)
        if (cmeCopyOwnerHashPart(hash,approval->slots[i].lookup,strlen(approval->slots[i].lookup))) goto done;
    for (j=0;j<2;j++)
    {
        uint64_t row=(uint64_t)(j ? approval->destinationRow : approval->documentRow);
        for (i=0;i<8;i++) number[i]=(unsigned char)(row>>(56-8*i));
        if (cmeCopyOwnerHashPart(hash,number,8)) goto done;
        for (i=0;i<4;i++)
        {
            const char *text=j ? approval->destinationRegistration[i] : approval->registration[i];
            if (cmeCopyOwnerHashPart(hash,text,strlen(text))) goto done;
        }
    }
    if (EVP_DigestFinal_ex(hash,digest,&written) && written==32) result=0;
done:
    EVP_MD_CTX_free(hash); return(result);
}

static int cmeCopyOwnerPublicationPaths(const cmeOwnerApproval *approval, const cmeOfflineArtifact *allocation,
    const char *manifest, const char *key, const char *witnessKey, const char *orgKey, cmeOfflineArtifact *intent)
{
    const char *controls[]={manifest,key,witnessKey,orgKey,approval->values[8]};
    size_t i;
    if (cmeOfflineOpen(approval->values[26],0,intent) || intent->parent.st_dev!=allocation->parent.st_dev ||
        intent->parent.st_ino!=allocation->parent.st_ino || !strcmp(intent->name,allocation->name)) return(1);
    for (i=0;i<5;i++) if (!strcmp(controls[i],approval->values[26])) return(1);
    return(0);
}

/* Recovery authenticates retained evidence against the signed job, rather than
   rerunning preflight on staging files that a prior installation consumed. */
static int cmeCopyOwnerInstall(cmeContextManager *manager, cmeContextWitness *witness,
    const cmeContextWitnessAnchor *retained, const cmeOwnerApproval *approval,
    const char *action, const char *registryText, const char *catalogText,
    const unsigned char allocationDigest[32], const unsigned char intentDigest[32],
    const unsigned char *allocation, size_t allocationLength,
    const unsigned char *intent, size_t intentLength, const char *const *lookups)
{
    cmeContextAnchor registry={0};
    cmeContextMapAnchor catalog={0},published={0};
    cmeContextWitnessAnchor current={0};
    cmeContextWitnessRecovery recovery=cmeWitnessRecoveryInvalid;
    cmeContextCopyInstall *job=NULL;
    unsigned char bytes[73],actual[32],request[32];
    unsigned int written;
    size_t i;
    int result=1,advance=!strcmp(action,"--advance-install-witness");
    int status=!strcmp(action,"--install-status");
    if (cmeOfflineDecodeHex(registryText,bytes,73)) goto done;
    memcpy(registry.deployment,bytes,16); memcpy(registry.organization,bytes+16,16);
    for (i=0;i<8;i++) registry.generation=(registry.generation<<8)|bytes[32+i];
    registry.minimumFormat=bytes[40]; memcpy(registry.digest,bytes+41,32);
    if (cmeOfflineDecodeHex(catalogText,bytes,40)) goto done;
    for (i=0;i<8;i++) catalog.revision=(catalog.revision<<8)|bytes[i];
    memcpy(catalog.digest,bytes+8,32);
    if (cmeContextManagerCopyPlanMatch(manager,allocation,allocationLength,allocationDigest,
        &approval->registry,&approval->catalog,approval->values[4],lookups,approval->count) ||
        !EVP_Digest(intent,intentLength,actual,&written,EVP_sha256(),NULL) || written!=32 ||
        CRYPTO_memcmp(actual,intentDigest,32) || cmeCopyOwnerRequestDigest(approval,request)) goto done;
    result=cmeContextManagerCopyInstallRead(manager,approval->values[27],&registry,&catalog,&job);
    if (result) goto done;
    result=1;
    if (CRYPTO_memcmp(job->job,intentDigest,32) || CRYPTO_memcmp(job->allocationDigest,allocationDigest,32) ||
        CRYPTO_memcmp(job->requestDigest,request,32) || job->originalCatalog.revision!=approval->catalog.revision ||
        CRYPTO_memcmp(job->originalCatalog.digest,approval->catalog.digest,32) ||
        catalog.revision!=(job->state==1 ? job->originalCatalog.revision+1 : job->finishedRevision)) goto done;
    result=cmeContextWitnessReconcile(witness,retained,&registry,&catalog,&recovery,&current);
    if (result) goto done;
    if (advance)
    {
        result=cmeContextManagerCheckAnchors(manager,&registry,&catalog); if (result) goto done;
        if (recovery!=cmeWitnessRecoveryCurrent)
        { result=cmeContextWitnessAdvance(witness,retained,&registry,&catalog,&current); if (result) goto done; }
        recovery=cmeWitnessRecoveryCurrent;
    }
    else if (!status)
    {
        /* A pending job requires an advanced, independently retained witness.
           Finished retries can reconcile their exact lost acknowledgement. */
        if (job->state==1 && recovery!=cmeWitnessRecoveryCurrent) { result=2; goto done; }
        result=cmeContextManagerCopyInstallRecover(manager,approval->values[27],intentDigest,
            !strcmp(action,"--complete-install"),&registry,&catalog,&published);
        if (result) goto done;
        catalog=published;
        job->state=!strcmp(action,"--complete-install") ? 2 : 3;
        result=cmeContextWitnessReconcile(witness,retained,&registry,&catalog,&recovery,&current);
        if (result) goto done;
    }
    printf("state=%s\ncontext-authentication=absent\ncatalog=",advance ? "witness-advanced" :
        (job->state==1 ? "install-prepared" : (job->state==2 ? "install-completed" : "install-aborted")));
    for (i=0;i<8;i++) bytes[i]=(unsigned char)(catalog.revision>>(56-8*i));
    memcpy(bytes+8,catalog.digest,32); cmeOwnerPrint(bytes,40);
    printf("\nwitness-state=%s\n",recovery==cmeWitnessRecoveryAdvanceRequired ? "advance-required" :
        (recovery==cmeWitnessRecoveryAlreadyAdvanced ? "already-advanced" : "current"));
    if (advance)
    {
        for (i=0;i<8;i++) bytes[i]=(unsigned char)(current.revision>>(56-8*i));
        memcpy(bytes+8,current.digest,32); printf("witness-token="); cmeOwnerPrint(bytes,40); putchar('\n');
    }
    result=0;
done:
    cmeContextCopyInstallFree(&job); return(result);
}

static int cmeCopyOwnerCheckV2Source(const cmeOwnerApproval *approval, const cmeOfflineArtifact *source)
{
    struct stat directory;
    return(cmeOfflineVerify(source) || lstat(approval->values[7],&directory) ||
        directory.st_dev!=source->parent.st_dev || directory.st_ino!=source->parent.st_ino ||
        directory.st_uid!=geteuid() || (directory.st_mode&07777)!=0700);
}

static int cmeCopyOwnerOpenV2Source(const cmeOwnerApproval *approval, cmeOfflineArtifact *source)
{
    const char *path=approval->values[13],*export=approval->values[7],*slash=strrchr(path,'/');
    return(!slash || (size_t)(slash-path)!=strlen(export) || strncmp(path,export,(size_t)(slash-path)) ||
        cmeOfflineOpen(path,1,source) || source->status.st_size>cmeContextColumnMaxImageBytes ||
        CRYPTO_memcmp(source->digest,approval->source,32) || cmeCopyOwnerCheckV2Source(approval,source));
}

static int cmeCopyOwnerOutsideV2(const cmeOwnerApproval *approval, const char *path)
{
    return(cmeOwnerOutside(approval->values[1],path) && cmeOwnerOutside(approval->values[12],path) &&
        cmeOwnerOutside(approval->values[7],path));
}

static int cmeCopyOwnerPreviewV2(cmeContextManager *manager, cmeContextWitness *witness,
    const cmeContextWitnessAnchor *retained, const cmeOwnerApproval *approval, const char *const *lookups,
    const char *passwordFile, cmeOfflineArtifact *destination)
{
    cmeOfflineArtifact source={.file=-1,.directory=-1};
    cmeContextBinding *binding=NULL;
    cmeContextMap *map=NULL;
    cmeContextColumnStage *stage=NULL;
    unsigned char *plan=NULL,digest[32];
    char *image=NULL,*password=NULL;
    size_t imageLength=0,passwordLength=0,planLength=0;
    int result=1;

    if (!cmeCopyOwnerOutsideV2(approval,passwordFile) || cmeOfflineAbsent(destination) || signal(SIGPIPE,SIG_IGN)==SIG_ERR) goto done;
    result=cmeContextManagerMapBindWitness(manager,witness,retained,approval->values[4],&approval->registry,
        &approval->catalog,&binding);
    if (result) goto done;
    result=cmeContextManagerMapRead(manager,approval->values[4],&approval->registry,&approval->catalog,&map);
    if (result) goto done;
    result=1;
    if (map->count!=approval->count || cmeCopyOwnerOpenV2Source(approval,&source) ||
        cmeOfflineReadPrivate(approval->values[13],cmeContextColumnMaxImageBytes,&image,&imageLength,cmeOfflineBinaryFile) ||
        cmeOfflineReadPrivate(passwordFile,256,&password,&passwordLength,cmeOfflineBinaryFile)) goto done;
    result=cmeColumnStageDeserializeMapped(manager,binding,map,(const unsigned char *)image,imageLength,approval->source,
        (const unsigned char *)password,passwordLength,&stage);
    if (result) goto done;
    cmeContextColumnStageFree(&stage);
    result=cmeContextManagerCopyPreviewV2(manager,approval->values[4],lookups,approval->count,&approval->registry,
        &approval->catalog,witness,retained,approval->source,&plan,&planLength,digest);
    if (result) goto done;
    result=cmeContextBindingCheckMapped(manager,binding);
    if (result) goto done;
    result=1;
    if (cmeCopyOwnerCheckV2Source(approval,&source) ||
        cmeOwnerSave(destination,approval->values[8],plan,planLength)) goto done;
    fputs("state=previewed-v2\npreview-digest=",stdout);
    cmeOwnerPrint(digest,32); putchar('\n');
    if (!fflush(stdout) && !ferror(stdout)) result=0;
done:
    if (password) OPENSSL_cleanse(password,passwordLength);
    free(password); free(image); free(plan);
    cmeContextColumnStageFree(&stage); cmeContextMapFree(&map); cmeContextBindingFree(&binding);
    cmeOfflineClose(&source);
    return(result);
}

static int cmeCopyOwnerSaveV2Image(cmeContextManager *manager, const cmeContextBinding *target,
    const cmeOwnerApproval *approval, const cmeOfflineArtifact *source, cmeOfflineArtifact *destination,
    const char *path, const cmeContextV2Buffer *image, const unsigned char digest[32])
{
    cmeOfflineArtifact temporary={.file=-1,.directory=-1},staged={.file=-1,.directory=-1};
    cmeOfflineArtifact saved={.file=-1,.directory=-1};
    char directory[PATH_MAX],stagedPath[PATH_MAX];
    const char *slash=strrchr(path,'/');
    int used,result=1;

    used=snprintf(directory,sizeof(directory),"%.*s/.cdse-image-XXXXXX",(int)(slash-path),path);
    if (used<0 || (size_t)used+sizeof("/ColumnFile")>sizeof(stagedPath) || !mkdtemp(directory)) return(1);
    memcpy(stagedPath,directory,(size_t)used);
    memcpy(stagedPath+used,"/ColumnFile",sizeof("/ColumnFile"));
    if (cmeOfflineOpen(stagedPath,0,&temporary) || cmeOwnerSave(&temporary,stagedPath,image->bytes,image->length) ||
        cmeOfflineOpen(stagedPath,1,&staged) || CRYPTO_memcmp(staged.digest,digest,32) ||
        cmeCopyOwnerCheckV2Source(approval,source)) goto done;
    result=cmeContextBindingCheckCopyTargetV2(manager,target);
    if (result) goto done;
    result=1;
    if (cmeOfflineCreate(destination,&staged) || cmeOfflineOpen(path,1,&saved) ||
        saved.parent.st_dev!=destination->parent.st_dev || saved.parent.st_ino!=destination->parent.st_ino ||
        saved.status.st_dev!=staged.status.st_dev || saved.status.st_ino!=staged.status.st_ino ||
        CRYPTO_memcmp(saved.digest,digest,32)) goto done;
    result=cmeContextBindingCheckCopyTargetV2(manager,target);
done:
    if (temporary.directory>=0 && unlinkat(temporary.directory,temporary.name,0) && errno!=ENOENT) result=1;
    cmeOfflineClose(&temporary); cmeOfflineClose(&staged); cmeOfflineClose(&saved);
    if (rmdir(directory) || fsync(destination->directory)) result=1;
    return(result);
}

static int cmeCopyOwnerBindV2(cmeContextManager *manager, cmeContextWitness *witness,
    const cmeContextWitnessAnchor *retained, const cmeContextWitnessAnchor *current, const cmeOwnerApproval *approval,
    const char *const *lookups, const unsigned char digest[32], cmeContextBinding **target, cmeContextAnchor *committed)
{
    cmeContextCopyPreviewPins pins={approval->values[4],lookups,approval->count,approval->source,retained};
    char *plan=NULL;
    size_t length=0;
    int result=1;
    if (!cmeOfflineReadPrivate(approval->values[8],cmeContextCopyPlanMaxBytes,&plan,&length,cmeOfflineDurableBinaryFile))
        result=cmeContextManagerCopyPreviewV2Bind(manager,witness,current,(const unsigned char *)plan,length,digest,
            &approval->registry,&approval->catalog,&pins,target,committed);
    free(plan);
    return(result);
}

static int cmeCopyOwnerStageV2(cmeContextManager *manager, cmeContextWitness *witness,
    const cmeContextWitnessAnchor *retained, const cmeContextWitnessAnchor *current, const cmeOwnerApproval *approval,
    const char *const *lookups, const unsigned char planDigest[32], const char *passwordFile,
    const char *targetPasswordFile, const char *outputPath)
{
    cmeOfflineArtifact source={.file=-1,.directory=-1},destination={.file=-1,.directory=-1};
    cmeContextBinding *target=NULL;
    cmeContextAnchor committed={0};
    cmeContextV2Buffer image={0};
    char *bytes=NULL,*password=NULL,*targetPassword=NULL;
    size_t length=0,passwordLength=0,targetPasswordLength=0;
    unsigned char digest[32];
    int result=1;

    if (signal(SIGPIPE,SIG_IGN)==SIG_ERR || !cmeCopyOwnerOutsideV2(approval,passwordFile) ||
        !cmeCopyOwnerOutsideV2(approval,targetPasswordFile) || !cmeCopyOwnerOutsideV2(approval,outputPath) ||
        cmeOfflineOpen(outputPath,0,&destination) || cmeOfflineAbsent(&destination)) goto done;
    result=cmeCopyOwnerBindV2(manager,witness,retained,current,approval,lookups,planDigest,&target,&committed);
    if (result) goto done;
    result=1;
    if (cmeCopyOwnerOpenV2Source(approval,&source) ||
        cmeOfflineReadPrivate(approval->values[13],cmeContextColumnMaxImageBytes,&bytes,&length,cmeOfflineBinaryFile) ||
        cmeOfflineReadPrivate(passwordFile,256,&password,&passwordLength,cmeOfflineBinaryFile) ||
        cmeOfflineReadPrivate(targetPasswordFile,256,&targetPassword,&targetPasswordLength,cmeOfflineBinaryFile)) goto done;
    result=cmeContextColumnCopyV2Image(manager,target,(const unsigned char *)bytes,length,
        (const unsigned char *)password,passwordLength,(const unsigned char *)targetPassword,targetPasswordLength,&image,digest);
    if (result) goto done;
    result=cmeCopyOwnerSaveV2Image(manager,target,approval,&source,&destination,outputPath,&image,digest);
    if (result) goto done;
    fputs("state=staged-v2\nimage-digest=",stdout); cmeOwnerPrint(digest,32); putchar('\n');
    if (fflush(stdout) || ferror(stdout)) result=1;
done:
    if (password) OPENSSL_cleanse(password,passwordLength);
    if (targetPassword) OPENSSL_cleanse(targetPassword,targetPasswordLength);
    free(password); free(targetPassword); free(bytes);
    cmeContextV2BufferFree(&image); cmeContextBindingFree(&target);
    cmeOfflineClose(&source); cmeOfflineClose(&destination);
    return(result);
}

typedef struct
{
    const char *image,*receipt,*passwordFile,*targetPasswordFile;
    const unsigned char *imageDigest,*receiptDigest;
} cmeCopyOwnerV2ReceiptRequest;

static int cmeCopyOwnerCheckV2ImagePath(const char *path, const cmeOfflineArtifact *image)
{
    return(cmeOfflineVerifyParent(path,image) || cmeOfflineVerify(image));
}

static int cmeCopyOwnerOpenV2Evidence(const char *path, size_t length, const unsigned char digest[32],
    cmeOfflineArtifact *artifact)
{
    return(cmeOfflineOpenPayload(path,artifact) || artifact->status.st_size!=(off_t)length ||
        CRYPTO_memcmp(artifact->digest,digest,32));
}

static int cmeCopyOwnerReceiptV2(cmeContextManager *manager, cmeContextWitness *witness,
    const cmeContextWitnessAnchor *retained, const cmeContextWitnessAnchor *current, const cmeOwnerApproval *approval,
    const char *const *lookups, const unsigned char planDigest[32], const cmeCopyOwnerV2ReceiptRequest *request)
{
    cmeOfflineArtifact source={.file=-1,.directory=-1},candidate={.file=-1,.directory=-1};
    cmeOfflineArtifact receipt={.file=-1,.directory=-1},retainedReceipt={.file=-1,.directory=-1};
    cmeContextBinding *target=NULL;
    cmeContextAnchor committed={0};
    cmeContextColumnV2ImageInput sourceInput,candidateInput;
    char *sourceBytes=NULL,*imageBytes=NULL,*password=NULL,*targetPassword=NULL;
    size_t sourceLength=0,imageLength=0,passwordLength=0,targetPasswordLength=0,length=0;
    unsigned char encoded[cmeContextCopyV2ImageReceiptMaxBytes],digest[32];
    unsigned int written=0;
    int result=1,exists;

    if (signal(SIGPIPE,SIG_IGN)==SIG_ERR || !cmeCopyOwnerOutsideV2(approval,request->image) ||
        !cmeCopyOwnerOutsideV2(approval,request->receipt) || !cmeCopyOwnerOutsideV2(approval,request->passwordFile) ||
        !cmeCopyOwnerOutsideV2(approval,request->targetPasswordFile) || !strcmp(request->image,request->receipt) ||
        cmeOfflineOpen(request->receipt,0,&receipt)) goto done;
    exists=cmeOfflineAbsent(&receipt);
    if (request->receiptDigest && !exists) goto done;
    result=cmeCopyOwnerBindV2(manager,witness,retained,current,approval,lookups,planDigest,&target,&committed);
    if (result) goto done;
    result=cmeContextManagerCopyV2ImageReceipt(manager,target,request->imageDigest,encoded,&length);
    if (result) goto done;
    result=1;
    if (!EVP_Digest(encoded,length,digest,&written,EVP_sha256(),NULL) || written!=32 ||
        (request->receiptDigest && CRYPTO_memcmp(request->receiptDigest,digest,32)) ||
        (exists && cmeCopyOwnerOpenV2Evidence(request->receipt,length,digest,&retainedReceipt))) goto done;
    if (cmeCopyOwnerOpenV2Source(approval,&source) || cmeOfflineOpen(request->image,1,&candidate) ||
        candidate.status.st_size>cmeContextColumnMaxImageBytes || CRYPTO_memcmp(candidate.digest,request->imageDigest,32) ||
        cmeOfflineReadPrivate(approval->values[13],cmeContextColumnMaxImageBytes,&sourceBytes,&sourceLength,cmeOfflineBinaryFile) ||
        cmeOfflineReadPrivate(request->image,cmeContextColumnMaxImageBytes,&imageBytes,&imageLength,cmeOfflineBinaryFile) ||
        cmeOfflineReadPrivate(request->passwordFile,256,&password,&passwordLength,cmeOfflineBinaryFile) ||
        cmeOfflineReadPrivate(request->targetPasswordFile,256,&targetPassword,&targetPasswordLength,cmeOfflineBinaryFile)) goto done;
    sourceInput=(cmeContextColumnV2ImageInput){(const unsigned char *)sourceBytes,(const unsigned char *)password,
        sourceLength,passwordLength};
    candidateInput=(cmeContextColumnV2ImageInput){(const unsigned char *)imageBytes,(const unsigned char *)targetPassword,
        imageLength,targetPasswordLength};
    result=cmeContextColumnCheckV2Copy(manager,target,&sourceInput,&candidateInput,request->imageDigest);
    if (result) goto done;
    result=1;
    if (cmeCopyOwnerCheckV2Source(approval,&source) || cmeCopyOwnerCheckV2ImagePath(request->image,&candidate) ||
        (exists && cmeCopyOwnerCheckV2ImagePath(request->receipt,&retainedReceipt))) goto done;
    result=cmeContextBindingCheckCopyTargetV2(manager,target);
    if (result) goto done;
    if ((!exists && cmeOwnerSave(&receipt,request->receipt,encoded,length)) ||
        (exists && !request->receiptDigest && fsync(retainedReceipt.directory))) { result=1; goto done; }
    result=cmeContextBindingCheckCopyTargetV2(manager,target);
    if (result) goto done;
    printf("state=%s\nreceipt-digest=",request->receiptDigest ? "verified-v2-image" : "approved-v2-image");
    cmeOwnerPrint(digest,32); putchar('\n');
    if (fflush(stdout) || ferror(stdout)) result=1;
done:
    if (password) OPENSSL_cleanse(password,passwordLength);
    if (targetPassword) OPENSSL_cleanse(targetPassword,targetPasswordLength);
    free(password); free(targetPassword); free(sourceBytes); free(imageBytes);
    cmeContextBindingFree(&target);
    cmeOfflineClose(&source); cmeOfflineClose(&candidate); cmeOfflineClose(&receipt); cmeOfflineClose(&retainedReceipt);
    return(result);
}

typedef struct
{
    const char *staged,*destination,*receipt,*intent;
    const unsigned char *imageDigest,*receiptDigest,*intentDigest;
    const char *destinationMap,*catalogPreview;
} cmeCopyOwnerV2PromotionRequest;

static int cmeCopyOwnerV2PromotionPaths(const cmeOwnerApproval *approval, const cmeCopyOwnerV2PromotionRequest *request)
{
    const char *paths[]={request->staged,request->destination,request->receipt,request->intent,request->catalogPreview};
    size_t i,j,length,count=sizeof(paths)/sizeof(paths[0]);
    if (!request->catalogPreview) count--;
    for (i=0;i<count;i++)
    {
        if (!cmeCopyOwnerOutsideV2(approval,paths[i])) return(1);
        length=strlen(paths[i]);
        for (j=0;j<count;j++)
        {
            if (i==j || strncmp(paths[i],paths[j],length)) continue;
            if (!paths[j][length] || !strcmp(paths[j]+length,"-journal") ||
                !strcmp(paths[j]+length,"-wal") || !strcmp(paths[j]+length,"-shm")) return(1);
        }
    }
    return(0);
}

static int cmeCopyOwnerV2PromotionDigest(const cmeCopyOwnerV2PromotionRequest *request,
    const cmeOfflineArtifact *staged, const cmeOfflineArtifact *destination,
    const cmeOfflineArtifact *image, unsigned char digest[32])
{
    static const unsigned char domain[]="CDSE-HKX-FLOOR2-PROMOTION-REQUEST-v1";
    const struct stat *file=&image->status;
    /* Rename changes ctime. Each open verifies ctime while the name is held. */
    const uint64_t identity[]={
        staged->parent.st_dev,staged->parent.st_ino,destination->parent.st_dev,destination->parent.st_ino,
        file->st_dev,file->st_ino,file->st_uid,file->st_gid,file->st_mode,file->st_nlink,file->st_size,
        file->st_mtim.tv_sec,file->st_mtim.tv_nsec
    };
    unsigned char encoded[sizeof(identity)];
    EVP_MD_CTX *hash=NULL;
    unsigned int written=0;
    size_t i,j;
    int result=1;

    if (file->st_dev!=staged->parent.st_dev || file->st_dev!=destination->parent.st_dev ||
        file->st_size>cmeContextColumnMaxImageBytes || CRYPTO_memcmp(image->digest,request->imageDigest,32)) return(1);
    for (i=0;i<sizeof(identity)/sizeof(identity[0]);i++)
        for (j=0;j<8;j++) encoded[i*8+j]=(unsigned char)(identity[i]>>(56-8*j));
    hash=EVP_MD_CTX_new();
    if (hash && EVP_DigestInit_ex(hash,EVP_sha256(),NULL) &&
        EVP_DigestUpdate(hash,domain,sizeof(domain)) &&
        EVP_DigestUpdate(hash,request->receiptDigest,32) && EVP_DigestUpdate(hash,image->digest,32) &&
        EVP_DigestUpdate(hash,request->staged,strlen(request->staged)+1) &&
        EVP_DigestUpdate(hash,request->destination,strlen(request->destination)+1) &&
        EVP_DigestUpdate(hash,encoded,sizeof(encoded)) &&
        EVP_DigestFinal_ex(hash,digest,&written) && written==32) result=0;
    EVP_MD_CTX_free(hash);
    return(result);
}

static int cmeCopyOwnerSaveV2Evidence(const char *path, const unsigned char *bytes, size_t length,
    unsigned char digest[32])
{
    cmeOfflineArtifact parent={.file=-1,.directory=-1},saved={.file=-1,.directory=-1};
    unsigned int written=0;
    int result=1;
    if (!EVP_Digest(bytes,length,digest,&written,EVP_sha256(),NULL) || written!=32 ||
        cmeOfflineOpen(path,0,&parent)) goto done;
    if (!cmeOfflineAbsent(&parent) && cmeOwnerSave(&parent,path,bytes,length)) goto done;
    if (cmeCopyOwnerOpenV2Evidence(path,length,digest,&saved) || fsync(saved.directory) ||
        cmeCopyOwnerCheckV2ImagePath(path,&saved)) goto done;
    result=0;
done:
    cmeOfflineClose(&parent); cmeOfflineClose(&saved);
    return(result);
}

static int cmeCopyOwnerPromotionV2(cmeContextManager *manager, cmeContextWitness *witness,
    const cmeContextWitnessAnchor *retained, const cmeContextWitnessAnchor *current, const cmeOwnerApproval *approval,
    const char *const *lookups, const unsigned char planDigest[32], const cmeCopyOwnerV2PromotionRequest *request)
{
    cmeOfflineArtifact staged={.file=-1,.directory=-1},destination={.file=-1,.directory=-1};
    cmeOfflineArtifact source={.file=-1,.directory=-1},image={.file=-1,.directory=-1};
    cmeOfflineArtifact receipt={.file=-1,.directory=-1},intentParent={.file=-1,.directory=-1};
    cmeOfflineArtifact intent={.file=-1,.directory=-1};
    cmeContextBinding *target=NULL;
    cmeContextAnchor committed={0};
    cmeContextMapAnchor nextCatalog={0};
    unsigned char receiptBytes[cmeContextCopyV2ImageReceiptMaxBytes],receiptDigest[32];
    unsigned char intentBytes[cmeContextCopyV2PromotionIntentMaxBytes],intentDigest[32],binding[32],readback[32];
    unsigned char catalogBytes[cmeContextCopyV2CatalogMaxBytes],catalogDigest[32];
    unsigned int written=0;
    size_t receiptLength=0,intentLength=0,catalogLength=0;
    const char *imagePath;
    const cmeOfflineArtifact *absent;
    int result=1,moved,hasIntent;

    if (signal(SIGPIPE,SIG_IGN)==SIG_ERR || cmeCopyOwnerV2PromotionPaths(approval,request) ||
        cmeOfflineOpen(request->staged,0,&staged) || cmeOfflineOpen(request->destination,0,&destination) ||
        cmeOfflineOpen(request->intent,0,&intentParent)) goto done;
    hasIntent=cmeOfflineAbsent(&intentParent);
    if (request->intentDigest && !hasIntent) goto done;
    moved=!cmeOfflineAbsent(&staged);
    if ((moved && !request->intentDigest) || (!moved && request->catalogPreview)) goto done;
    imagePath=moved ? request->destination : request->staged;
    absent=moved ? &staged : &destination;
    if (cmeOfflineAbsent(absent)) goto done;

    result=cmeCopyOwnerBindV2(manager,witness,retained,current,approval,lookups,planDigest,&target,&committed);
    if (result) goto done;
    result=cmeContextManagerCopyV2ImageReceipt(manager,target,request->imageDigest,receiptBytes,&receiptLength);
    if (result) goto done;
    result=1;
    if (!EVP_Digest(receiptBytes,receiptLength,receiptDigest,&written,EVP_sha256(),NULL) || written!=32 ||
        CRYPTO_memcmp(receiptDigest,request->receiptDigest,32) ||
        cmeCopyOwnerOpenV2Evidence(request->receipt,receiptLength,receiptDigest,&receipt) ||
        cmeCopyOwnerOpenV2Source(approval,&source) || cmeOfflineOpen(imagePath,1,&image) ||
        cmeCopyOwnerV2PromotionDigest(request,&staged,&destination,&image,binding)) goto done;
    result=cmeContextManagerCopyV2PromotionIntent(manager,target,binding,intentBytes,&intentLength);
    if (result) goto done;
    result=1;
    if (!EVP_Digest(intentBytes,intentLength,intentDigest,&written,EVP_sha256(),NULL) || written!=32 ||
        (request->intentDigest && CRYPTO_memcmp(request->intentDigest,intentDigest,32)) ||
        (hasIntent && (cmeCopyOwnerOpenV2Evidence(request->intent,intentLength,intentDigest,&intent) ||
            fsync(intent.directory) || cmeCopyOwnerCheckV2ImagePath(request->intent,&intent))) ||
        fsync(receipt.directory) ||
        cmeCopyOwnerCheckV2Source(approval,&source) || cmeCopyOwnerCheckV2ImagePath(request->receipt,&receipt) ||
        cmeOfflineVerifyParent(request->staged,&staged) || cmeOfflineVerifyParent(request->destination,&destination) ||
        cmeCopyOwnerCheckV2ImagePath(imagePath,&image) || cmeOfflineAbsent(absent)) goto done;
    result=cmeContextBindingCheckCopyTargetV2(manager,target);
    if (result) goto done;
    result=1;
    if (!request->intentDigest)
    {
        if (cmeOfflineSync(&destination,&staged) ||
            (!hasIntent && (cmeOwnerSave(&intentParent,request->intent,intentBytes,intentLength) ||
                cmeCopyOwnerOpenV2Evidence(request->intent,intentLength,intentDigest,&intent)))) goto done;
    }
    else
    {
        if (!moved)
        {
            if (cmeOfflineCreate(&destination,&image)) goto done;
            cmeOfflineClose(&image);
            if (cmeOfflineOpen(request->destination,1,&image) ||
                cmeCopyOwnerV2PromotionDigest(request,&staged,&destination,&image,readback) ||
                CRYPTO_memcmp(binding,readback,32)) goto done;
        }
        else if (cmeOfflineSync(&destination,&staged)) goto done;
        imagePath=request->destination;
        absent=&staged;
    }
    if (request->catalogPreview)
    {
        result=cmeContextManagerCopyV2CatalogPreview(manager,target,request->destinationMap,intentDigest,
            catalogBytes,&catalogLength,&nextCatalog);
        if (result) goto done;
        result=1;
        if (cmeCopyOwnerSaveV2Evidence(request->catalogPreview,catalogBytes,catalogLength,catalogDigest)) goto done;
    }
    if (cmeCopyOwnerCheckV2Source(approval,&source) || cmeCopyOwnerCheckV2ImagePath(request->receipt,&receipt) ||
        cmeCopyOwnerCheckV2ImagePath(request->intent,&intent) || cmeCopyOwnerCheckV2ImagePath(imagePath,&image) ||
        cmeOfflineVerifyParent(request->staged,&staged) || cmeOfflineVerifyParent(request->destination,&destination) ||
        cmeOfflineAbsent(absent)) goto done;
    result=cmeContextBindingCheckCopyTargetV2(manager,target);
    if (result) goto done;
    if (request->catalogPreview)
    {
        printf("state=catalog-preview-v2\ncatalog-preview-digest=");
        cmeOwnerPrint(catalogDigest,32); putchar('\n');
        cmeColumnOwnerAnchor("next-catalog=",nextCatalog.revision,nextCatalog.digest);
    }
    else
    {
        printf("state=%s\nintent-digest=",request->intentDigest ? "promoted-v2" : "promotion-prepared-v2");
        cmeOwnerPrint(intentDigest,32); putchar('\n');
    }
    if (fflush(stdout) || ferror(stdout)) result=1;
done:
    cmeContextBindingFree(&target);
    cmeOfflineClose(&staged); cmeOfflineClose(&destination); cmeOfflineClose(&source); cmeOfflineClose(&image);
    cmeOfflineClose(&receipt); cmeOfflineClose(&intentParent); cmeOfflineClose(&intent);
    return(result);
}

typedef struct
{
    const char *passwordFile,*table,*field;
    int64_t row;
} cmeCopyOwnerV2ReadRequest;

typedef enum
{
    cmeCopyOwnerV2RegistrationPreview,
    cmeCopyOwnerV2RegistrationApply,
    cmeCopyOwnerV2RegistrationPrepareLive,
    cmeCopyOwnerV2RegistrationRetire,
    cmeCopyOwnerV2RegistrationDeletePreview,
    cmeCopyOwnerV2RegistrationDeleteApply,
    cmeCopyOwnerV2RegistrationRenamedDeleteApply,
    cmeCopyOwnerV2RegistrationDeleteQuarantine,
    cmeCopyOwnerV2RegistrationRenamedDeleteQuarantine,
    cmeCopyOwnerV2RegistrationDeleteFinalize,
    cmeCopyOwnerV2RegistrationRenamedDeleteFinalize,
    cmeCopyOwnerV2RegistrationRenamePreflight,
    cmeCopyOwnerV2RegistrationRenameApply
} cmeCopyOwnerV2RegistrationAction;

static int cmeCopyOwnerRenamedDelete(cmeCopyOwnerV2RegistrationAction action)
{
    return(action==cmeCopyOwnerV2RegistrationRenamedDeleteApply ||
        action==cmeCopyOwnerV2RegistrationRenamedDeleteQuarantine ||
        action==cmeCopyOwnerV2RegistrationRenamedDeleteFinalize);
}

static int cmeCopyOwnerFinalizingDelete(cmeCopyOwnerV2RegistrationAction action)
{
    return(action==cmeCopyOwnerV2RegistrationDeleteFinalize ||
        action==cmeCopyOwnerV2RegistrationRenamedDeleteFinalize);
}

typedef struct
{
    const char *snapshot,*snapshotDigest,*keyFile;
    const unsigned char *approvedDigest;
    cmeCopyOwnerV2RegistrationAction action;
    cmeColumnCatalogQuery query;
    const char *newDocument,*renamePreflight,*renameSelector,*renameIntent;
    const char *deleteIntent,*deleteQuarantine;
    const char *deleteAuthorization,*deleteCompletion;
    const unsigned char *registryKey,*approvedPreflight,*approvedSelector,*approvedIntent,*approvedDeleteIntent;
    cmeContextMapAnchor renameSuccessor;
    cmeContextMapAnchor deleteSuccessor;
    cmeContextWitnessAnchor deleteWitness;
    int advanceRenameWitness;
    const cmeCopyOwnerV2ReadRequest *renamedRead;
    const char *renamedRegistration;
    cmeContextWitnessAnchor renamedWitness;
} cmeCopyOwnerV2Registration;

typedef struct
{
    const unsigned char *token;
    cmeContextMapAnchor successor;
} cmeCopyOwnerV2Revocation;

typedef struct
{
    const char *path;
    const unsigned char *digest;
    size_t maximum;
    cmeOfflineArtifact file;
} cmeCopyOwnerV2CatalogProof;

typedef struct
{
    cmeContextManager *manager;
    const cmeContextBinding *binding;
    const cmeOwnerApproval *approval;
    const cmeCopyOwnerV2PromotionRequest *request;
    const cmeOfflineArtifact *staged,*image,*source;
    const char *imagePath;
    const cmeCopyOwnerV2CatalogProof *proof;
    size_t proofCount;
    const cmeCopyOwnerV2Registration *registration;
    const cmeOfflineArtifact *resources;
    cmeContextWitness *witness;
    const cmeContextAnchor *registry;
    const cmeContextMapAnchor *catalog;
    const cmeContextCopyV2CatalogPins *pins;
} cmeCopyOwnerV2CatalogGuard;

static int cmeCopyOwnerCheckV2Catalog(void *context);
static int cmeCopyOwnerReadV2Cell(cmeContextManager *manager, const cmeContextBinding *binding,
    const cmeContextMap *map, const cmeCopyOwnerV2PromotionRequest *image, const cmeCopyOwnerV2ReadRequest *read,
    cmeContextV2Buffer *value);
static int cmeCopyOwnerRevokeV2Catalog(cmeCopyOwnerV2CatalogGuard *guard, cmeContextWitness *witness,
    const cmeContextAnchor *registry, const cmeContextCopyV2CatalogPins *pins,
    const cmeContextWitnessAnchor *acknowledged, const cmeCopyOwnerV2Revocation *revocation,
    cmeContextWitnessAnchor *published);
static const unsigned char cmeRenameIntentDomain[]="CDSE-FLOOR2-RENAME-INTENT-v1";
static const unsigned char cmeRenamePreflightDomain[]="CDSE-HKX-FLOOR2-RENAME-PREFLIGHT-v1";

static int cmeCopyOwnerRenameSelector(const cmeCopyOwnerV2Registration *registration,
    const char *key, const cmeColumnRenamePreflight *proof, unsigned char digest[32],
    char selector[cmeColumnRenameSelectorMax+1], cmeOfflineArtifact *held)
{
    static const unsigned char domain[]="CDSE-FLOOR2-RENAME-SELECTOR-REVIEW-v1";
    enum { prefix=sizeof(domain)+32+64 };
    unsigned char bytes[prefix+cmeColumnRenameSelectorMax+32],tag[32];
    char document[129],*stored=NULL;
    cmeOfflineArtifact output={.file=-1,.directory=-1};
    size_t length=0,selectorLength;
    unsigned int written;
    int result=1;

    memcpy(bytes,domain,sizeof(domain));
    memcpy(bytes+sizeof(domain),registration->approvedPreflight,32);
    memcpy(bytes+sizeof(domain)+32,proof->lookup,64);
    if (cmeOfflineOpen(registration->renameSelector,0,&output)) goto done;
    if (!cmeOfflineAbsent(&output))
    {
        if (registration->approvedSelector ||
            cmeColumnRenameSelectorSeal(registration->newDocument,key,proof->selectorBinding,selector)) goto done;
        selectorLength=strlen(selector);
        memcpy(bytes+prefix,selector,selectorLength);
        length=prefix+selectorLength+32;
        if (!HMAC(EVP_sha256(),registration->registryKey,32,bytes,length-32,bytes+length-32,&written) ||
            written!=32 || cmeOwnerSave(&output,registration->renameSelector,bytes,length)) goto done;
    }
    if (cmeOfflineReadPrivate(registration->renameSelector,sizeof(bytes),&stored,&length,cmeOfflineDurableBinaryFile) ||
        length<=prefix+32 || CRYPTO_memcmp(stored,bytes,prefix) ||
        !HMAC(EVP_sha256(),registration->registryKey,32,(unsigned char *)stored,length-32,tag,&written) ||
        written!=32 || CRYPTO_memcmp(tag,stored+length-32,32)) goto done;
    selectorLength=length-prefix-32;
    if (memchr(stored+prefix,0,selectorLength)) goto done;
    memcpy(selector,stored+prefix,selectorLength); selector[selectorLength]=0;
    if (cmeColumnRenameSelectorOpen(selector,key,proof->selectorBinding,document) ||
        strcmp(document,registration->newDocument)) goto done;
    cmeOfflineClose(&output);
    result=(!EVP_Digest(stored,length,digest,&written,EVP_sha256(),NULL) || written!=32 ||
        (registration->approvedSelector && CRYPTO_memcmp(digest,registration->approvedSelector,32)) ||
        cmeCopyOwnerOpenV2Evidence(registration->renameSelector,length,digest,&output) ||
        fsync(output.directory) || cmeCopyOwnerCheckV2ImagePath(registration->renameSelector,&output));
    if (!result) { *held=output; output.file=output.directory=-1; }
done:
    OPENSSL_cleanse(document,sizeof(document));
    free(stored); cmeOfflineClose(&output);
    return(result);
}

static void cmeCopyOwnerEncodeNumber(unsigned char *out, uint64_t number)
{
    size_t i;
    for (i=0;i<8;i++) out[i]=(unsigned char)(number>>(56-8*i));
}

static size_t cmeCopyOwnerEncodePins(unsigned char bytes[153], const cmeContextAnchor *registry,
    const cmeContextMapAnchor *catalog, const cmeContextWitnessAnchor *witness)
{
    memcpy(bytes,registry->deployment,16);
    memcpy(bytes+16,registry->organization,16);
    cmeCopyOwnerEncodeNumber(bytes+32,registry->generation);
    bytes[40]=(unsigned char)registry->minimumFormat;
    memcpy(bytes+41,registry->digest,32);
    cmeCopyOwnerEncodeNumber(bytes+73,catalog->revision);
    memcpy(bytes+81,catalog->digest,32);
    cmeCopyOwnerEncodeNumber(bytes+113,witness->revision);
    memcpy(bytes+121,witness->digest,32);
    return(153);
}

static int cmeCopyOwnerRenameIntent(const cmeCopyOwnerV2CatalogGuard *guard, const cmeColumnCatalogQuery *query,
    const cmeContextWitnessAnchor *witness, const cmeColumnCatalogSnapshot *snapshot,
    const cmeColumnRenamePreflight *proof, const unsigned char *preflight, size_t preflightLength, const char *selector,
    cmeContextRenameEvidence *evidence, cmeContextMapAnchor *next)
{
    const cmeCopyOwnerV2Registration *registration=guard->registration;
    const cmeContextAnchor *registry=guard->registry;
    const cmeContextMapAnchor *catalog=guard->catalog;
    unsigned char bytes[sizeof(cmeRenameIntentDomain)+153+8+128+2+2048+64+cmeColumnRenameSelectorMax+32],*end=bytes;
    size_t selectorLength=strlen(selector),length;
    unsigned int written=0;
    int result;

    if (preflightLength>2048 || selectorLength>cmeColumnRenameSelectorMax ||
        cmeColumnCatalogRenameReplacement(snapshot,query,proof,registration->newDocument,selector,evidence->newRow))
        return(1);
    memcpy(evidence->oldRow,proof->oldRow,32);
    memcpy(end,cmeRenameIntentDomain,sizeof(cmeRenameIntentDomain)); end+=sizeof(cmeRenameIntentDomain);
    end+=cmeCopyOwnerEncodePins(end,registry,catalog,witness);
    cmeCopyOwnerEncodeNumber(end,(uint64_t)proof->rowId); end+=8;
    memcpy(end,registration->approvedPreflight,32); end+=32;
    memcpy(end,registration->approvedSelector,32); end+=32;
    memcpy(end,evidence->oldRow,32); end+=32;
    memcpy(end,evidence->newRow,32); end+=32;
    *end++=(unsigned char)(preflightLength>>8);
    *end++=(unsigned char)preflightLength;
    memcpy(end,preflight,preflightLength); end+=preflightLength;
    memcpy(end,proof->lookup,64); end+=64;
    memcpy(end,selector,selectorLength); end+=selectorLength;
    length=(size_t)(end-bytes)+32;
    if (!HMAC(EVP_sha256(),registration->registryKey,32,bytes,length-32,end,&written) || written!=32 ||
        !EVP_Digest(bytes,length,evidence->intent,&written,EVP_sha256(),NULL) || written!=32) return(1);
    result=cmeContextManagerRenameCatalog(guard->manager,guard->witness,witness,guard->request->destinationMap,
        registry,catalog,evidence,NULL,next);
    if (result) return(result);
    return(cmeCopyOwnerSaveV2Evidence(registration->renameIntent,bytes,length,evidence->intent));
}

static int cmeCopyOwnerRenamePreflight(cmeCopyOwnerV2CatalogGuard *guard, const cmeColumnCatalogQuery *query,
    const cmeContextWitnessAnchor *witness, const unsigned char previewDigest[32],
    const cmeColumnCatalogSnapshot *snapshot, const cmeColumnRenamePreflight *proof, const char *resource, FILE *output)
{
    const cmeCopyOwnerV2Registration *registration=guard->registration;
    const cmeOfflineArtifact *active=&guard->resources[1];
    const uint64_t identity[]={active->parent.st_dev,active->parent.st_ino,active->status.st_dev,active->status.st_ino};
    const char *text[]={query->organization,query->storage,query->document,registration->newDocument,
        query->profile,guard->request->destinationMap,resource};
    unsigned char bytes[2048],liveDigest[32],digest[32],*end=bytes;
    char parent[PATH_MAX],*leaf;
    unsigned int written=0;
    size_t i,j;
    int result;

    if (strlen(query->path)>=sizeof(parent)) return(1);
    strcpy(parent,query->path);
    leaf=strrchr(parent,'/');
    if (!leaf) return(1);
    *leaf=0;
    if (!cmeCopyOwnerOutsideV2(guard->approval,registration->renamePreflight) ||
        !cmeOwnerOutside(parent,registration->renamePreflight) ||
        cmeContextLiveFloorTwoDigest(query,guard->request->destinationMap,guard->request->destination,guard->image,
            registration->snapshot,guard->resources[0].digest,witness,liveDigest)) return(1);
    memcpy(end,cmeRenamePreflightDomain,sizeof(cmeRenamePreflightDomain)); end+=sizeof(cmeRenamePreflightDomain);
    memcpy(end,previewDigest,32); end+=32;
    memcpy(end,liveDigest,32); end+=32;
    memcpy(end,active->digest,32); end+=32;
    memcpy(end,proof->oldRow,32); end+=32;
    for (i=0;i<sizeof(identity)/sizeof(*identity);i++)
        for (j=0;j<8;j++) *end++=(unsigned char)(identity[i]>>(56-8*j));
    for (i=0;i<sizeof(text)/sizeof(*text);i++)
    {
        size_t count=strlen(text[i])+1;
        if (count>sizeof(bytes)-(size_t)(end-bytes)-32) return(1);
        memcpy(end,text[i],count); end+=count;
    }
    if (!HMAC(EVP_sha256(),registration->registryKey,32,bytes,(size_t)(end-bytes),end,&written) || written!=32) return(1);
    result=cmeCopyOwnerCheckV2Catalog(guard);
    if (result) return(result);
    if (cmeOfflineVerify(active)) return(1);
    if (registration->renameSelector)
    {
        cmeOfflineArtifact preflight={.file=-1,.directory=-1},selectorFile={.file=-1,.directory=-1};
        cmeContextRenameEvidence intent={0};
        cmeContextMapAnchor next={0};
        unsigned char selectorDigest[32],revision[8];
        char selector[cmeColumnRenameSelectorMax+1];
        size_t length=(size_t)(end-bytes)+32;
        if (!cmeCopyOwnerOutsideV2(guard->approval,registration->renameSelector) ||
            !cmeOwnerOutside(parent,registration->renameSelector) ||
            !strcmp(registration->renameSelector,registration->renamePreflight) ||
            !EVP_Digest(bytes,length,digest,&written,EVP_sha256(),NULL) || written!=32 ||
            CRYPTO_memcmp(digest,registration->approvedPreflight,32)) return(1);
        if (registration->renameIntent && (!cmeCopyOwnerOutsideV2(guard->approval,registration->renameIntent) ||
            !cmeOwnerOutside(parent,registration->renameIntent) ||
            !strcmp(registration->renameIntent,registration->renamePreflight) ||
            !strcmp(registration->renameIntent,registration->renameSelector))) return(1);
        result=cmeCopyOwnerOpenV2Evidence(registration->renamePreflight,length,digest,&preflight) ||
            fsync(preflight.directory) || cmeCopyOwnerCheckV2ImagePath(registration->renamePreflight,&preflight) ||
            cmeCopyOwnerRenameSelector(registration,query->key,proof,selectorDigest,selector,&selectorFile) ||
            cmeOfflineVerify(active);
        if (!result && registration->renameIntent)
            result=cmeCopyOwnerRenameIntent(guard,query,witness,snapshot,proof,bytes,length,selector,&intent,&next);
        if (!result && (cmeCopyOwnerCheckV2ImagePath(registration->renamePreflight,&preflight) ||
            cmeCopyOwnerCheckV2ImagePath(registration->renameSelector,&selectorFile) || cmeOfflineVerify(active))) result=1;
        cmeOfflineClose(&preflight);
        cmeOfflineClose(&selectorFile);
        if (result) return(result);
        result=cmeCopyOwnerCheckV2Catalog(guard);
        if (result) return(result);
        if (registration->renameIntent)
        {
            cmeCopyOwnerEncodeNumber(revision,next.revision);
            fputs("state=rename-intent-prepared-v2\nrename-intent-digest=",output);
            cmeOwnerWriteHex(output,intent.intent,32);
            fputs("\nnew-row-digest=",output);
            cmeOwnerWriteHex(output,intent.newRow,32);
            fputs("\nnext-catalog=",output);
            cmeOwnerWriteHex(output,revision,sizeof(revision));
            cmeOwnerWriteHex(output,next.digest,32); fputc('\n',output);
            return(fflush(output) || ferror(output));
        }
        fputs("state=rename-selector-prepared-v2\nrename-selector-digest=",output);
        cmeOwnerWriteHex(output,selectorDigest,32); fputc('\n',output);
        return(fflush(output) || ferror(output));
    }
    if (cmeCopyOwnerSaveV2Evidence(registration->renamePreflight,bytes,(size_t)(end-bytes)+32,digest) ||
        cmeOfflineVerify(active)) return(1);
    result=cmeCopyOwnerCheckV2Catalog(guard);
    if (result) return(result);
    fputs("state=rename-preflight-v2\nrename-preflight-digest=",output);
    cmeOwnerWriteHex(output,digest,32);
    fputs("\nold-row-digest=",output);
    cmeOwnerWriteHex(output,proof->oldRow,32); fputc('\n',output);
    return(fflush(output) || ferror(output));
}

static int cmeCopyOwnerCheckV2Catalog(void *context)
{
    const cmeCopyOwnerV2CatalogGuard *guard=context;
    size_t i;

    if (cmeOfflineAbsent(guard->staged) || cmeOfflineVerifyParent(guard->request->staged,guard->staged) ||
        (guard->image->file>=0 ? cmeCopyOwnerCheckV2ImagePath(guard->imagePath,guard->image) :
            (cmeOfflineVerifyParent(guard->imagePath,guard->image) || cmeOfflineAbsent(guard->image))) ||
        cmeCopyOwnerCheckV2Source(guard->approval,guard->source)) return(1);
    for (i=0;i<guard->proofCount;i++)
        if (cmeCopyOwnerCheckV2ImagePath(guard->proof[i].path,&guard->proof[i].file)) return(1);
    if (guard->registration &&
        (cmeCopyOwnerCheckV2ImagePath(guard->registration->snapshot,&guard->resources[0]) ||
         cmeOfflineVerifyParent(guard->registration->query.path,&guard->resources[1]))) return(1);
    return(guard->binding ? cmeContextBindingCheckMapped(guard->manager,guard->binding) : 0);
}

typedef struct
{
    cmeCopyOwnerV2CatalogGuard *guard;
    const cmeContextWitnessAnchor *retained;
    const cmeOfflineArtifact *file;
    const cmeContextRenameEvidence *evidence;
    cmeContextWitnessRecovery recovery;
    cmeContextWitnessAnchor published;
} cmeCopyOwnerRenameApply;

static int cmeCopyOwnerRenameCatalogStep(void *opaque, int replaced)
{
    cmeCopyOwnerRenameApply *apply=opaque;
    cmeCopyOwnerV2CatalogGuard *guard=apply->guard;
    const cmeCopyOwnerV2Registration *registration=guard->registration;
    const cmeContextMapAnchor *next=&registration->renameSuccessor;
    cmeContextMapAnchor committed={0};
    cmeContextWitnessAnchor observed={0};
    int result;

    if ((registration->advanceRenameWitness || registration->renamedWitness.revision || registration->deleteIntent) &&
        !replaced) return(2);
    if (cmeCopyOwnerCheckV2ImagePath(registration->renameIntent,apply->file)) return(1);
    result=cmeCopyOwnerCheckV2Catalog(guard);
    if (result) return(result);
    if (replaced)
    {
        result=cmeContextManagerCheckAnchors(guard->manager,guard->registry,next);
        if (result) return(result);
    }
    result=cmeContextWitnessReconcile(guard->witness,apply->retained,guard->registry,next,&apply->recovery,&observed);
    if (result) return(result);
    if (registration->renamedWitness.revision &&
        (apply->recovery!=cmeWitnessRecoveryAlreadyAdvanced ||
         registration->renamedWitness.revision!=observed.revision ||
         CRYPTO_memcmp(registration->renamedWitness.digest,observed.digest,32))) return(2);
    if (apply->recovery!=cmeWitnessRecoveryAdvanceRequired &&
        !(replaced && apply->recovery==cmeWitnessRecoveryAlreadyAdvanced)) return(2);
    result=cmeContextManagerRenameCatalog(guard->manager,guard->witness,apply->retained,guard->request->destinationMap,
        guard->registry,guard->catalog,apply->evidence,next,&committed);
    if (!result && registration->advanceRenameWitness)
        result=cmeContextWitnessAdvance(guard->witness,apply->retained,guard->registry,next,&apply->published);
#if defined(DEBUG)
    if (!result && !replaced)
    {
        const char *point=getenv("CDSE_DEBUG_RENAME_INTERRUPT");
        if (point && !strcmp(point,"after-catalog")) _exit(86);
    }
#endif
    return(result);
}

static int cmeCopyOwnerParseRenameIntent(const cmeCopyOwnerV2CatalogGuard *guard, const cmeColumnCatalogQuery *query,
    const cmeContextWitnessAnchor *witness, const unsigned char previewDigest[32], const char *resource,
    const unsigned char *bytes, size_t length, int checkLiveRead, cmeColumnRenameApply *rename)
{
    const cmeCopyOwnerV2Registration *registration=guard->registration;
    const cmeOfflineArtifact *active=&guard->resources[1];
    const uint64_t identity[]={active->parent.st_dev,active->parent.st_ino,active->status.st_dev,active->status.st_ino};
    const char *text[]={query->organization,query->storage,query->document,registration->newDocument,
        query->profile,guard->request->destinationMap,resource};
    unsigned char pins[153],tag[32],digest[32],number[8];
    const unsigned char *p=bytes,*end,*preflight,*textEnd;
    size_t i,preflightLength,selectorLength;
    uint64_t rowId=0;
    unsigned int written=0;

    if (length<=sizeof(cmeRenameIntentDomain)+sizeof(pins)+8+128+2+64+32 ||
        memcmp(p,cmeRenameIntentDomain,sizeof(cmeRenameIntentDomain)) ||
        !EVP_Digest(bytes,length,rename->evidence.intent,&written,EVP_sha256(),NULL) || written!=32 ||
        CRYPTO_memcmp(rename->evidence.intent,registration->approvedIntent,32) ||
        !HMAC(EVP_sha256(),registration->registryKey,32,bytes,length-32,tag,&written) || written!=32 ||
        CRYPTO_memcmp(tag,bytes+length-32,32)) return(1);
    end=bytes+length-32;
    p+=sizeof(cmeRenameIntentDomain);
    cmeCopyOwnerEncodePins(pins,guard->registry,guard->catalog,witness);
    if (CRYPTO_memcmp(p,pins,sizeof(pins))) return(1);
    p+=sizeof(pins);
    for (i=0;i<8;i++) rowId=(rowId<<8)|*p++;
    if (!rowId || rowId>INT64_MAX) return(1);
    rename->rowId=(sqlite3_int64)rowId;
    preflight=p; p+=64;
    memcpy(rename->evidence.oldRow,p,32); p+=32;
    memcpy(rename->evidence.newRow,p,32); p+=32;
    preflightLength=((size_t)p[0]<<8)|p[1]; p+=2;
    if (preflightLength<sizeof(cmeRenamePreflightDomain)+128+32+32 || preflightLength>2048 ||
        preflightLength>(size_t)(end-p)-64 ||
        !EVP_Digest(p,preflightLength,digest,&written,EVP_sha256(),NULL) || written!=32 ||
        CRYPTO_memcmp(preflight,digest,32) || memcmp(p,cmeRenamePreflightDomain,sizeof(cmeRenamePreflightDomain))) return(1);
    textEnd=p+preflightLength-32;
    p+=sizeof(cmeRenamePreflightDomain);
    if (CRYPTO_memcmp(p,previewDigest,32) ||
        (checkLiveRead && (cmeContextLiveFloorTwoDigest(query,guard->request->destinationMap,guard->request->destination,guard->image,
            registration->snapshot,guard->resources[0].digest,witness,digest) ||
        CRYPTO_memcmp(p+32,digest,32))) || CRYPTO_memcmp(p+96,rename->evidence.oldRow,32)) return(1);
    memcpy(rename->oldDatabase,p+64,32); p+=128;
    for (i=0;i<sizeof(identity)/sizeof(*identity);i++,p+=8)
    {
        cmeCopyOwnerEncodeNumber(number,identity[i]);
        if (CRYPTO_memcmp(p,number,8)) return(1);
    }
    for (i=0;i<sizeof(text)/sizeof(*text);i++)
    {
        size_t count=strlen(text[i])+1;
        if (count>(size_t)(textEnd-p) || memcmp(p,text[i],count)) return(1);
        p+=count;
    }
    if (p!=textEnd) return(1);
    p+=32;
    if ((size_t)(end-p)<=64 || memchr(p,0,(size_t)(end-p))) return(1);
    memcpy(rename->lookup,p,64); p+=64;
    selectorLength=(size_t)(end-p);
    if (selectorLength>cmeColumnRenameSelectorMax) return(1);
    memcpy(rename->selector,p,selectorLength);
    return(0);
}

static int cmeCopyOwnerRenameReadback(cmeCopyOwnerV2CatalogGuard *guard, const cmeColumnCatalogQuery *query,
    const cmeColumnCatalogSnapshot *active, const cmeOfflineArtifact *intent, FILE *output)
{
    const cmeCopyOwnerV2Registration *registration=guard->registration;
    const cmeContextWitnessAnchor *token=&registration->renamedWitness;
    const cmeContextMapAnchor *catalog=&registration->renameSuccessor;
    const char *name=guard->request->destinationMap;
    cmeColumnCatalogQuery renamed=*query;
    cmeContextBinding *binding=NULL;
    cmeContextMap *map=NULL;
    cmeContextV2Buffer cell={0};
    unsigned char digest[32],snapshotDigest[32];
    unsigned int written=0;
    int result;

    result=cmeContextManagerMapBindWitness(guard->manager,guard->witness,token,name,guard->registry,catalog,&binding);
    if (result) goto done;
    guard->binding=binding;
    if (registration->renamedRead)
    {
        result=cmeContextManagerMapRead(guard->manager,name,guard->registry,catalog,&map);
        if (result) goto done;
        result=cmeCopyOwnerReadV2Cell(guard->manager,binding,map,guard->request,registration->renamedRead,&cell);
        if (result) goto done;
    }
    else
    {
        renamed.document=registration->newDocument;
        result=1;
        if (cmeOfflineVerify(&guard->resources[1]) ||
            !EVP_Digest(active->resources,active->length,snapshotDigest,&written,EVP_sha256(),NULL) || written!=32 ||
            CRYPTO_memcmp(snapshotDigest,active->digest,32) ||
            cmeContextLiveFloorTwoDigest(&renamed,name,guard->request->destination,guard->image,
                registration->renamedRegistration,snapshotDigest,token,digest) ||
            cmeCopyOwnerSaveV2Evidence(registration->renamedRegistration,active->resources,active->length,snapshotDigest)) goto done;
    }
    result=1;
    if (cmeOfflineVerify(&guard->resources[1]) ||
        cmeCopyOwnerCheckV2ImagePath(registration->renameIntent,intent)) goto done;
    result=cmeCopyOwnerCheckV2Catalog(guard);
    if (result) goto done;
    if (registration->renamedRead)
        result=(fwrite(cell.bytes,1,cell.length,output)!=cell.length || fflush(output) || ferror(output));
    else
    {
        fputs("state=renamed-live-read-prepared-v2\nlive-read-digest=",output);
        cmeOwnerWriteHex(output,digest,32); fputc('\n',output);
        result=(fflush(output) || ferror(output));
    }
done:
    guard->binding=NULL;
    cmeContextV2BufferFree(&cell);
    cmeContextMapFree(&map);
    cmeContextBindingFree(&binding);
    return(result);
}

static int cmeCopyOwnerPreviewRenamedDelete(cmeCopyOwnerV2CatalogGuard *guard, const cmeColumnCatalogQuery *query,
    const unsigned char previewDigest[32], const cmeColumnRenameApply *rename, const cmeOfflineArtifact *intent,
    const char *resource, FILE *output);

static int cmeCopyOwnerApplyRename(cmeCopyOwnerV2CatalogGuard *guard, const cmeColumnCatalogQuery *query,
    const cmeContextWitnessAnchor *witness, const unsigned char previewDigest[32],
    const cmeColumnCatalogSnapshot snapshots[2], const cmeContextV2Buffer *payload, const char *resource, FILE *output)
{
    const cmeCopyOwnerV2Registration *registration=guard->registration;
    cmeOfflineArtifact file={.file=-1,.directory=-1};
    cmeColumnRenameApply rename={0};
    cmeCopyOwnerRenameApply apply={.guard=guard,.retained=witness,.file=&file,.evidence=&rename.evidence};
    char parent[PATH_MAX],*leaf,*bytes=NULL;
    unsigned char revision[8];
    size_t length=0;
    int result=1;

    if (strlen(query->path)>=sizeof(parent)) return(1);
    strcpy(parent,query->path);
    leaf=strrchr(parent,'/');
    if (!leaf) return(1);
    *leaf=0;
    if (!cmeCopyOwnerOutsideV2(guard->approval,registration->renameIntent) ||
        !cmeOwnerOutside(parent,registration->renameIntent) ||
        (registration->renamedRead && !cmeCopyOwnerOutsideV2(guard->approval,registration->renamedRead->passwordFile)) ||
        (registration->renamedRegistration &&
            (!cmeCopyOwnerOutsideV2(guard->approval,registration->renamedRegistration) ||
             !cmeOwnerOutside(parent,registration->renamedRegistration))) ||
        cmeOfflineReadPrivate(registration->renameIntent,4096,&bytes,&length,cmeOfflineDurableBinaryFile) ||
        cmeCopyOwnerParseRenameIntent(guard,query,witness,previewDigest,resource,(unsigned char *)bytes,length,1,&rename) ||
        cmeCopyOwnerOpenV2Evidence(registration->renameIntent,length,registration->approvedIntent,&file)) goto done;
    result=cmeColumnCatalogRenameApply(&snapshots[0],query,&guard->resources[1],registration->newDocument,
        &rename,registration->deleteIntent ? payload : NULL,cmeCopyOwnerRenameCatalogStep,&apply);
    if (result) goto done;
    if (registration->deleteIntent)
    {
        result=cmeCopyOwnerPreviewRenamedDelete(guard,query,previewDigest,&rename,&file,resource,output);
        goto done;
    }
    if (registration->renamedWitness.revision)
    {
        result=cmeCopyOwnerRenameReadback(guard,query,&snapshots[1],&file,output);
        goto done;
    }
#if defined(DEBUG)
    {
        const char *point=getenv("CDSE_DEBUG_RENAME_INTERRUPT");
        if (point && !registration->advanceRenameWitness && !strcmp(point,"after-row")) _exit(86);
        if (point && registration->advanceRenameWitness && !strcmp(point,"after-witness")) _exit(86);
    }
#endif
    cmeCopyOwnerEncodeNumber(revision,registration->renameSuccessor.revision);
    fputs(registration->advanceRenameWitness ? "state=rename-witness-advanced-v2\ncatalog=" :
        "state=rename-applied-v2\ncatalog=",output);
    cmeOwnerWriteHex(output,revision,sizeof(revision));
    cmeOwnerWriteHex(output,registration->renameSuccessor.digest,32);
    if (registration->advanceRenameWitness)
    {
        cmeCopyOwnerEncodeNumber(revision,apply.published.revision);
        fputs("\nwitness-token=",output);
        cmeOwnerWriteHex(output,revision,sizeof(revision));
        cmeOwnerWriteHex(output,apply.published.digest,32); fputc('\n',output);
    }
    else fprintf(output,"\nwitness-state=%s\n",apply.recovery==cmeWitnessRecoveryAlreadyAdvanced ? "already-advanced" : "advance-required");
    result=(fflush(output) || ferror(output));
done:
    free(bytes); cmeOfflineClose(&file);
    return(result);
}

static int cmeCopyOwnerV2RegistrationDigest(const cmeCopyOwnerV2Registration *registration,
    const cmeOfflineArtifact evidence[2], const unsigned char previewDigest[32],
    const cmeContextWitnessAnchor *witness, int present, unsigned char digest[32])
{
    static const unsigned char domain[]="CDSE-HKX-FLOOR2-REGISTRATION-PREVIEW-v1";
    const cmeColumnCatalogQuery *query=&registration->query;
    const char *text[]={registration->snapshot,query->path,query->organization,query->storage,query->document,query->profile};
    EVP_MD_CTX *hash=EVP_MD_CTX_new();
    unsigned char revision[8],effect=(unsigned char)present;
    unsigned int written=0;
    size_t i;
    int result=1;

    for (i=0;i<sizeof(revision);i++) revision[i]=(unsigned char)(witness->revision>>(56-8*i));
    if (!hash || !EVP_DigestInit_ex(hash,EVP_sha256(),NULL) || !EVP_DigestUpdate(hash,domain,sizeof(domain)) ||
        !EVP_DigestUpdate(hash,previewDigest,32) || !EVP_DigestUpdate(hash,revision,sizeof(revision)) ||
        !EVP_DigestUpdate(hash,witness->digest,32) || !EVP_DigestUpdate(hash,evidence[0].digest,32) ||
        !EVP_DigestUpdate(hash,evidence[1].digest,32) || !EVP_DigestUpdate(hash,&effect,1)) goto done;
    for (i=0;i<sizeof(text)/sizeof(*text);i++)
        if (!EVP_DigestUpdate(hash,text[i],strlen(text[i])+1)) goto done;
    result=(!EVP_DigestFinal_ex(hash,digest,&written) || written!=32);
done:
    EVP_MD_CTX_free(hash);
    return(result);
}

static const unsigned char cmeDeleteIntentDomain[]="CDSE-FLOOR2-DELETE-INTENT-v1";
static const unsigned char cmeRenamedDeleteIntentDomain[]="CDSE-FLOOR2-RENAMED-DELETE-INTENT-v1";
#define cmeCopyOwnerDeleteIntentMax (4*PATH_MAX+2048)

static void cmeCopyOwnerDeleteIdentity(const cmeCopyOwnerV2CatalogGuard *guard, unsigned char encoded[104])
{
    const cmeOfflineArtifact *active=&guard->resources[1],*image=guard->image;
    const uint64_t identity[]={active->parent.st_dev,active->parent.st_ino,active->status.st_dev,active->status.st_ino,
        image->parent.st_dev,image->parent.st_ino,image->status.st_dev,image->status.st_ino,image->status.st_size,
        image->status.st_uid,image->status.st_gid,image->status.st_mode,image->status.st_nlink};
    size_t i;

    for (i=0;i<sizeof(identity)/sizeof(*identity);i++) cmeCopyOwnerEncodeNumber(encoded+8*i,identity[i]);
}

static int cmeCopyOwnerDeleteEvidencePath(const cmeCopyOwnerV2CatalogGuard *guard, const char *path)
{
    const cmeCopyOwnerV2Registration *registration=guard->registration;
    const char *paths[]={registration->query.path,guard->request->destination};
    char parent[PATH_MAX],*leaf;
    size_t i;

    for (i=0;i<sizeof(paths)/sizeof(*paths);i++)
    {
        if (strlen(paths[i])>=sizeof(parent)) return(1);
        strcpy(parent,paths[i]); leaf=strrchr(parent,'/');
        if (!leaf) return(1);
        *leaf=0;
        if (!cmeOwnerOutside(parent,path)) return(1);
    }
    return(!cmeCopyOwnerOutsideV2(guard->approval,path));
}

static int cmeCopyOwnerDeletePaths(const cmeCopyOwnerV2CatalogGuard *guard, cmeOfflineArtifact *quarantine)
{
    const cmeCopyOwnerV2Registration *registration=guard->registration;
    return(cmeCopyOwnerDeleteEvidencePath(guard,registration->deleteIntent) ||
        !strcmp(guard->request->staged,registration->deleteQuarantine) ||
        !strcmp(guard->request->destination,registration->deleteQuarantine) ||
        cmeOfflineOpen(registration->deleteQuarantine,0,quarantine) || cmeCustodyLeaf(quarantine->name) ||
        !cmeCustodyIdentity(&guard->image->parent,&quarantine->parent));
}

static int cmeCopyOwnerDeletePreview(cmeCopyOwnerV2CatalogGuard *guard, const cmeColumnCatalogQuery *query,
    const cmeContextWitnessAnchor *witness, const unsigned char previewDigest[32], sqlite3_int64 rowId,
    const unsigned char rowDigest[32], const cmeOfflineArtifact *renameIntent, const char *resource, FILE *output)
{
    const cmeCopyOwnerV2Registration *registration=guard->registration;
    const cmeOfflineArtifact *active=&guard->resources[1],*image=guard->image;
    const char *text[]={query->path,registration->snapshot,guard->request->destination,registration->deleteQuarantine,
        query->organization,query->storage,query->document,query->profile,guard->request->destinationMap,resource,
        renameIntent ? registration->query.document : NULL};
    cmeOfflineArtifact quarantine={.file=-1,.directory=-1};
    cmeContextMapAnchor tombstone={0};
    unsigned char bytes[cmeCopyOwnerDeleteIntentMax],digest[32],revocation[32],revision[8],*end=bytes;
    unsigned int written=0;
    size_t i;
    int result=1;

    if (cmeCopyOwnerDeletePaths(guard,&quarantine) || cmeOfflineAbsent(&quarantine) || cmeOfflineVerify(active) ||
        (renameIntent && (!strcmp(registration->deleteIntent,registration->renameIntent) ||
            cmeCopyOwnerCheckV2ImagePath(registration->renameIntent,renameIntent)))) goto done;
    result=cmeCopyOwnerCheckV2Catalog(guard);
    if (result) goto done;
    result=cmeContextManagerMapRemovePlan(guard->manager,guard->request->destinationMap,guard->registry,
        guard->catalog,&tombstone);
    if (result) goto done;
    result=cmeContextManagerCopyV2RevocationToken(guard->manager,previewDigest,witness,&tombstone,revocation);
    if (result) goto done;

    result=1;
    if (renameIntent)
    {
        memcpy(end,cmeRenamedDeleteIntentDomain,sizeof(cmeRenamedDeleteIntentDomain)); end+=sizeof(cmeRenamedDeleteIntentDomain);
        memcpy(end,renameIntent->digest,32); end+=32;
    }
    else
    {
        memcpy(end,cmeDeleteIntentDomain,sizeof(cmeDeleteIntentDomain)); end+=sizeof(cmeDeleteIntentDomain);
    }
    end+=cmeCopyOwnerEncodePins(end,guard->registry,guard->catalog,witness);
    cmeCopyOwnerEncodeNumber(end,tombstone.revision); end+=8;
    memcpy(end,tombstone.digest,32); end+=32;
    memcpy(end,revocation,32); end+=32;
    memcpy(end,previewDigest,32); end+=32;
    memcpy(end,guard->resources[0].digest,32); end+=32;
    memcpy(end,active->digest,32); end+=32;
    memcpy(end,image->digest,32); end+=32;
    cmeCopyOwnerEncodeNumber(end,(uint64_t)rowId); end+=8;
    memcpy(end,rowDigest,32); end+=32;
    cmeCopyOwnerDeleteIdentity(guard,end); end+=104;
    for (i=0;i<sizeof(text)/sizeof(*text) && text[i];i++)
    {
        size_t count=strlen(text[i])+1;
        if (count>sizeof(bytes)-(size_t)(end-bytes)-32) goto done;
        memcpy(end,text[i],count); end+=count;
    }
    if (!HMAC(EVP_sha256(),registration->registryKey,32,bytes,(size_t)(end-bytes),end,&written) || written!=32 ||
        cmeOfflineVerifyParent(registration->deleteQuarantine,&quarantine) || cmeOfflineAbsent(&quarantine) ||
        cmeCopyOwnerSaveV2Evidence(registration->deleteIntent,bytes,(size_t)(end-bytes)+32,digest) ||
        cmeOfflineVerifyParent(registration->deleteQuarantine,&quarantine) || cmeOfflineAbsent(&quarantine) ||
        (renameIntent && cmeCopyOwnerCheckV2ImagePath(registration->renameIntent,renameIntent)) ||
        cmeOfflineVerify(active)) goto done;
    result=cmeCopyOwnerCheckV2Catalog(guard);
    if (result) goto done;
    cmeCopyOwnerEncodeNumber(revision,tombstone.revision);
    fputs(renameIntent ? "state=renamed-delete-intent-prepared-v2\ndelete-intent-digest=" :
        "state=delete-intent-prepared-v2\ndelete-intent-digest=",output);
    cmeOwnerWriteHex(output,digest,32);
    fputs("\nnext-catalog=",output);
    cmeOwnerWriteHex(output,revision,sizeof(revision));
    cmeOwnerWriteHex(output,tombstone.digest,32); fputc('\n',output);
    result=(fflush(output) || ferror(output));
done:
    cmeOfflineClose(&quarantine);
    return(result);
}

static int cmeCopyOwnerPreviewRenamedDelete(cmeCopyOwnerV2CatalogGuard *guard, const cmeColumnCatalogQuery *query,
    const unsigned char previewDigest[32], const cmeColumnRenameApply *rename, const cmeOfflineArtifact *intent,
    const char *resource, FILE *output)
{
    const cmeCopyOwnerV2Registration *registration=guard->registration;
    cmeCopyOwnerV2CatalogGuard current=*guard;
    cmeColumnCatalogQuery renamed=*query;
    cmeContextBinding *binding=NULL;
    int result;

    current.catalog=&registration->renameSuccessor;
    renamed.document=registration->newDocument;
    result=cmeContextManagerMapBindWitness(current.manager,current.witness,&registration->renamedWitness,
        current.request->destinationMap,current.registry,current.catalog,&binding);
    if (!result)
    {
        current.binding=binding;
        result=cmeCopyOwnerDeletePreview(&current,&renamed,&registration->renamedWitness,previewDigest,
            rename->rowId,rename->evidence.newRow,intent,resource,output);
    }
    cmeContextBindingFree(&binding);
    return(result);
}

static int cmeCopyOwnerParseDeleteIntent(const cmeCopyOwnerV2CatalogGuard *guard,
    const cmeContextWitnessAnchor *witness, const char *resource, const unsigned char *bytes, size_t length,
    const cmeColumnRenameApply *rename, cmeColumnDeleteRow *row, unsigned char revocation[32])
{
    const cmeCopyOwnerV2Registration *registration=guard->registration;
    const cmeColumnCatalogQuery *query=&registration->query;
    const unsigned char *domain=rename ? cmeRenamedDeleteIntentDomain : cmeDeleteIntentDomain;
    size_t domainLength=rename ? sizeof(cmeRenamedDeleteIntentDomain) : sizeof(cmeDeleteIntentDomain);
    size_t prefixLength=domainLength+(rename ? 32 : 0);
    const char *text[]={query->path,registration->snapshot,guard->request->destination,registration->deleteQuarantine,
        query->organization,query->storage,rename ? registration->newDocument : query->document,
        query->profile,guard->request->destinationMap,resource,rename ? query->document : NULL};
    unsigned char pins[153],tombstone[40],identity[104],digest[32];
    const unsigned char *next=bytes,*end;
    unsigned int written=0;
    uint64_t id=0;
    size_t i;

    if (length<prefixLength+sizeof(pins)+sizeof(tombstone)+6*32+8+sizeof(identity)+32 ||
        memcmp(bytes,domain,domainLength) ||
        (rename && CRYPTO_memcmp(bytes+domainLength,rename->evidence.intent,32)) ||
        !EVP_Digest(bytes,length,digest,&written,EVP_sha256(),NULL) || written!=32 ||
        CRYPTO_memcmp(digest,registration->approvedDeleteIntent,32) ||
        !HMAC(EVP_sha256(),registration->registryKey,32,bytes,length-32,digest,&written) ||
        written!=32 || CRYPTO_memcmp(digest,bytes+length-32,32)) return(1);
    end=bytes+length-32;
    next+=prefixLength;
    cmeCopyOwnerEncodePins(pins,guard->registry,guard->catalog,witness);
    cmeCopyOwnerEncodeNumber(tombstone,registration->deleteSuccessor.revision);
    memcpy(tombstone+8,registration->deleteSuccessor.digest,32);
    if (CRYPTO_memcmp(next,pins,sizeof(pins)) || CRYPTO_memcmp(next+sizeof(pins),tombstone,sizeof(tombstone)) ||
        guard->catalog->revision==UINT64_MAX || registration->deleteSuccessor.revision!=guard->catalog->revision+1 ||
        witness->revision==UINT64_MAX) return(1);
    next+=sizeof(pins)+sizeof(tombstone);
    memcpy(revocation,next,32); next+=32;
    if (cmeContextManagerCopyV2RevocationToken(guard->manager,guard->pins->previewDigest,witness,
            &registration->deleteSuccessor,digest) || CRYPTO_memcmp(revocation,digest,32) ||
        CRYPTO_memcmp(next,guard->pins->previewDigest,32) || CRYPTO_memcmp(next+32,guard->resources[0].digest,32) ||
        CRYPTO_memcmp(next+96,guard->request->imageDigest,32)) return(1);
    memcpy(row->oldDatabase,next+64,32); next+=128;
    for (i=0;i<8;i++) id=(id<<8)|*next++;
    if (!id || id>INT64_MAX) return(1);
    row->rowId=(sqlite3_int64)id;
    memcpy(row->rowDigest,next,32); next+=32;
    if (rename && (row->rowId!=rename->rowId || CRYPTO_memcmp(row->rowDigest,rename->evidence.newRow,32))) return(1);
    cmeCopyOwnerDeleteIdentity(guard,identity);
    /* After unlink, the signed authorization proves the former file identity. */
    if (CRYPTO_memcmp(next,identity,guard->image->file>=0 ? sizeof(identity) : 48)) return(1);
    next+=sizeof(identity);
    for (i=0;i<sizeof(text)/sizeof(*text) && text[i];i++)
    {
        size_t count=strlen(text[i])+1;
        if (count>(size_t)(end-next) || memcmp(next,text[i],count)) return(1);
        next+=count;
    }
    return(next!=end);
}

typedef struct
{
    cmeCopyOwnerV2CatalogGuard *guard;
    const cmeContextWitnessAnchor *retained;
    const cmeOfflineArtifact *intent,*quarantine,*renameIntent;
    cmeCopyOwnerV2Revocation revocation;
    cmeContextWitnessAnchor published;
    unsigned char authorizationDigest[32],completionDigest[32];
} cmeCopyOwnerDeleteApply;

static int cmeCopyOwnerCheckDeleteIntents(const cmeCopyOwnerDeleteApply *apply)
{
    const cmeCopyOwnerV2Registration *registration=apply->guard->registration;
    return(cmeCopyOwnerCheckV2ImagePath(registration->deleteIntent,apply->intent) ||
        (apply->renameIntent && cmeCopyOwnerCheckV2ImagePath(registration->renameIntent,apply->renameIntent)));
}

static int cmeCopyOwnerDeleteCheck(const cmeCopyOwnerDeleteApply *apply)
{
    const cmeCopyOwnerV2Registration *registration=apply->guard->registration;
    if (cmeCopyOwnerCheckDeleteIntents(apply) || cmeOfflineVerifyParent(registration->deleteQuarantine,apply->quarantine) ||
        cmeOfflineAbsent(apply->quarantine)) return(1);
    return(cmeCopyOwnerCheckV2Catalog(apply->guard));
}

static int cmeCopyOwnerDeleteBeforeRetire(void *context)
{
    cmeCopyOwnerDeleteApply *apply=context;
    cmeCopyOwnerV2CatalogGuard *guard=apply->guard;
    cmeContextBinding *binding=NULL;
    cmeContextMapAnchor planned={0};
    int result;

    result=cmeContextManagerMapBindWitness(guard->manager,guard->witness,apply->retained,
        guard->pins->name,guard->registry,guard->catalog,&binding);
    if (!result)
        result=cmeContextManagerMapRemovePlan(guard->manager,guard->pins->name,guard->registry,guard->catalog,&planned);
    if (!result && (planned.revision!=apply->revocation.successor.revision ||
        CRYPTO_memcmp(planned.digest,apply->revocation.successor.digest,32))) result=2;
    if (!result)
    {
        guard->binding=binding;
        result=cmeCopyOwnerDeleteCheck(apply);
        guard->binding=NULL;
    }
    cmeContextBindingFree(&binding);
    return(result);
}

static int cmeCopyOwnerDeleteRevoke(void *context)
{
    cmeCopyOwnerDeleteApply *apply=context;
    cmeCopyOwnerV2CatalogGuard *guard=apply->guard;
    int result=cmeCopyOwnerDeleteCheck(apply);

    if (!result) result=cmeCopyOwnerRevokeV2Catalog(guard,guard->witness,guard->registry,guard->pins,
        apply->retained,&apply->revocation,&apply->published);
    if (!result) result=cmeCopyOwnerDeleteCheck(apply);
    return(result);
}

static void cmeCopyOwnerDeleteCheckpoint(const char *boundary)
{
#if defined(DEBUG)
    const char *point=getenv("CDSE_DEBUG_DELETE_INTERRUPT");
    if (point && !strcmp(point,boundary)) _exit(86);
#else
    (void)boundary;
#endif
}

static int cmeCopyOwnerDeleteWitnessed(const cmeCopyOwnerDeleteApply *apply)
{
    const cmeCopyOwnerV2CatalogGuard *guard=apply->guard;
    const cmeCopyOwnerV2Registration *registration=guard->registration;
    cmeContextWitnessAnchor current={0};
    cmeContextWitnessRecovery recovery=cmeWitnessRecoveryInvalid;
    cmeContextMap *map=NULL;
    int result=cmeContextManagerMapRead(guard->manager,guard->pins->name,guard->registry,
        &registration->deleteSuccessor,&map);

    if (!result && (map->active || map->blocked || map->count)) result=2;
    cmeContextMapFree(&map);
    if (result) return(result);
    result=cmeContextWitnessReconcile(guard->witness,apply->retained,guard->registry,
        &registration->deleteSuccessor,&recovery,&current);
    if (result) return(result);
    if (recovery!=cmeWitnessRecoveryAlreadyAdvanced || current.revision!=registration->deleteWitness.revision ||
        CRYPTO_memcmp(current.digest,registration->deleteWitness.digest,32)) return(2);
    return(cmeContextManagerCheckAnchors(guard->manager,guard->registry,&registration->deleteSuccessor));
}

static int cmeCopyOwnerQuarantineDelete(void *context)
{
    const cmeCopyOwnerDeleteApply *apply=context;
    cmeCopyOwnerV2CatalogGuard *guard=apply->guard;
    const cmeCopyOwnerV2Registration *registration=guard->registration;
    const cmeOfflineArtifact *image=guard->image,*quarantine=apply->quarantine;
    const char *originalPath=guard->request->destination,*heldPath=guard->imagePath;
    const char *quarantinePath=registration->deleteQuarantine;
    cmeOfflineArtifact original={.file=-1,.directory=-1},moved={.file=-1,.directory=-1};
    unsigned char custody[32];
    int move=!strcmp(heldPath,originalPath),result=1;

    if (cmeCopyOwnerCheckDeleteIntents(apply) ||
        cmeOfflineOpen(originalPath,0,&original) || !cmeCustodyIdentity(&original.parent,&image->parent) ||
        cmeOfflineVerifyParent(quarantinePath,quarantine) ||
        (move ? cmeOfflineAbsent(quarantine) : cmeOfflineAbsent(&original))) goto done;
    result=cmeCopyOwnerCheckV2Catalog(guard);
    if (!result) result=cmeCopyOwnerDeleteWitnessed(apply);
    if (result) goto done;

    result=1;
    if (move)
    {
        if (cmeCopyOwnerCheckV2ImagePath(originalPath,image) ||
            cmeOfflineRenameNoReplace(image->directory,image->name,quarantine->directory,quarantine->name)) goto done;
        cmeCopyOwnerDeleteCheckpoint("after-quarantine-move");
    }
    if (fsync(quarantine->directory) || cmeOfflineAbsent(&original) ||
        cmeOfflineOpen(quarantinePath,1,&moved) || !cmeCustodyIdentity(&image->status,&moved.status) ||
        cmeCopyOwnerV2PromotionDigest(guard->request,guard->staged,&moved,&moved,custody) ||
        cmeContextManagerCopyV2PromotionMatch(guard->manager,custody,guard->pins->intentDigest) ||
        cmeCopyOwnerCheckDeleteIntents(apply) ||
        cmeOfflineVerifyParent(originalPath,&original)) goto done;
    guard->image=&moved;
    guard->imagePath=quarantinePath;
    result=cmeCopyOwnerCheckV2Catalog(guard);
    if (!result) result=cmeCopyOwnerDeleteWitnessed(apply);
    guard->image=image;
    guard->imagePath=heldPath;
done:
    cmeOfflineClose(&original); cmeOfflineClose(&moved);
    return(result);
}

static int cmeCopyOwnerCheckDeleteAbsence(const cmeCopyOwnerDeleteApply *apply, const cmeOfflineArtifact *original)
{
    const cmeCopyOwnerV2CatalogGuard *guard=apply->guard;
    const cmeCopyOwnerV2Registration *registration=guard->registration;
    return(cmeOfflineVerifyParent(guard->request->destination,original) || cmeOfflineAbsent(original) ||
        cmeOfflineVerifyParent(registration->deleteQuarantine,apply->quarantine) ||
        cmeCopyOwnerCheckDeleteIntents(apply));
}

#define cmeCopyOwnerDeleteRecordMax (3*PATH_MAX+256)
static int cmeCopyOwnerDeleteRecord(const cmeCopyOwnerV2CatalogGuard *guard, int complete,
    unsigned char bytes[cmeCopyOwnerDeleteRecordMax], size_t *length, unsigned char digest[32])
{
    static const unsigned char domain[]="CDSE-FLOOR2-DELETE-REMOVAL-v1";
    const cmeCopyOwnerV2Registration *registration=guard->registration;
    const char *paths[]={guard->request->staged,registration->deleteAuthorization,registration->deleteCompletion};
    unsigned char *next=bytes;
    unsigned int written;
    size_t i;

    memcpy(next,domain,sizeof(domain)); next+=sizeof(domain);
    *next++=complete ? 2 : 1;
    memcpy(next,registration->approvedDeleteIntent,32); next+=32;
    cmeCopyOwnerEncodeNumber(next,registration->deleteSuccessor.revision); next+=8;
    memcpy(next,registration->deleteSuccessor.digest,32); next+=32;
    cmeCopyOwnerEncodeNumber(next,registration->deleteWitness.revision); next+=8;
    memcpy(next,registration->deleteWitness.digest,32); next+=32;
    for (i=0;i<sizeof(paths)/sizeof(*paths);i++)
    {
        size_t count=strlen(paths[i])+1;
        if (count>cmeCopyOwnerDeleteRecordMax-(size_t)(next-bytes)-32) return(1);
        memcpy(next,paths[i],count); next+=count;
    }
    *length=(size_t)(next-bytes)+32;
    return(!HMAC(EVP_sha256(),registration->registryKey,32,bytes,*length-32,next,&written) ||
        written!=32 || !EVP_Digest(bytes,*length,digest,&written,EVP_sha256(),NULL) || written!=32);
}

static int cmeCopyOwnerFinalizeDelete(void *context)
{
    cmeCopyOwnerDeleteApply *apply=context;
    cmeCopyOwnerV2CatalogGuard *guard=apply->guard;
    const cmeCopyOwnerV2Registration *registration=guard->registration;
    const char *authorizationPath=registration->deleteAuthorization,*completionPath=registration->deleteCompletion;
    const cmeOfflineArtifact *image=guard->image;
    cmeOfflineArtifact authorization={.file=-1,.directory=-1},completion={.file=-1,.directory=-1};
    cmeOfflineArtifact original={.file=-1,.directory=-1};
    unsigned char record[cmeCopyOwnerDeleteRecordMax];
    size_t length=0;
    int present=image->file>=0,result=1;

    if (cmeOfflineOpen(guard->request->destination,0,&original) ||
        !cmeCustodyIdentity(&original.parent,&apply->quarantine->parent) ||
        cmeCopyOwnerCheckDeleteAbsence(apply,&original) ||
        cmeCopyOwnerDeleteEvidencePath(guard,authorizationPath) || cmeCopyOwnerDeleteEvidencePath(guard,completionPath) ||
        !strcmp(authorizationPath,completionPath) || !strcmp(authorizationPath,registration->deleteIntent) ||
        !strcmp(completionPath,registration->deleteIntent) ||
        (apply->renameIntent && (!strcmp(authorizationPath,registration->renameIntent) ||
            !strcmp(completionPath,registration->renameIntent))) ||
        cmeOfflineOpen(completionPath,0,&completion) || cmeCustodyLeaf(completion.name) ||
        cmeOfflineOpen(authorizationPath,0,&authorization) || cmeCustodyLeaf(authorization.name) ||
        (present && cmeOfflineAbsent(&completion))) goto done;
    result=cmeCopyOwnerCheckV2Catalog(guard);
    if (!result) result=cmeCopyOwnerDeleteWitnessed(apply);
    if (result) goto done;

    result=1;
    if (cmeCopyOwnerDeleteRecord(guard,0,record,&length,apply->authorizationDigest)) goto done;
    if (present && !cmeOfflineAbsent(&authorization) &&
        cmeCopyOwnerSaveV2Evidence(authorizationPath,record,length,apply->authorizationDigest)) goto done;
    cmeOfflineClose(&authorization);
    if (cmeCopyOwnerOpenV2Evidence(authorizationPath,length,apply->authorizationDigest,&authorization) ||
        fsync(authorization.directory) || cmeCopyOwnerCheckV2ImagePath(authorizationPath,&authorization)) goto done;
    cmeCopyOwnerDeleteCheckpoint("after-removal-authorization");

    result=cmeCopyOwnerDeleteWitnessed(apply);
    if (result) goto done;
    result=1;
    if (cmeCopyOwnerCheckDeleteAbsence(apply,&original)) goto done;
    if (present)
    {
        if (cmeOfflineVerifyParent(completionPath,&completion) || cmeOfflineAbsent(&completion) ||
            cmeCopyOwnerCheckV2ImagePath(authorizationPath,&authorization) ||
            cmeCopyOwnerCheckV2ImagePath(registration->deleteQuarantine,image) ||
            unlinkat(image->directory,image->name,0)) goto done;
        cmeCopyOwnerDeleteCheckpoint("after-removal-unlink");
    }
    if (fsync(apply->quarantine->directory) || cmeOfflineAbsent(apply->quarantine)) goto done;
    guard->image=apply->quarantine;
    result=cmeCopyOwnerCheckV2Catalog(guard);
    guard->image=image;
    if (!result) result=cmeCopyOwnerDeleteWitnessed(apply);
    if (result) goto done;
    result=1;
    if (cmeCopyOwnerCheckDeleteAbsence(apply,&original) ||
        cmeCopyOwnerCheckV2ImagePath(authorizationPath,&authorization) ||
        cmeCopyOwnerDeleteRecord(guard,1,record,&length,apply->completionDigest) ||
        cmeCopyOwnerSaveV2Evidence(completionPath,record,length,apply->completionDigest)) goto done;
    cmeCopyOwnerDeleteCheckpoint("after-removal-completion");
    result=0;
done:
    cmeOfflineClose(&original); cmeOfflineClose(&authorization); cmeOfflineClose(&completion);
    return(result);
}

static int cmeCopyOwnerApplyDelete(cmeCopyOwnerV2CatalogGuard *guard, const cmeColumnCatalogQuery *query,
    const cmeContextWitnessAnchor *witness, const cmeColumnCatalogSnapshot *snapshot,
    const cmeColumnRenameApply *rename, const cmeOfflineArtifact *renameIntent, const char *resource, int present,
    FILE *output)
{
    const cmeCopyOwnerV2Registration *registration=guard->registration;
    cmeOfflineArtifact intent={.file=-1,.directory=-1},quarantine={.file=-1,.directory=-1};
    cmeOfflineArtifact retired[2]={{0},{.file=-1,.directory=-1}};
    const cmeOfflineArtifact *original=guard->resources;
    cmeColumnDeleteRow row={0};
    unsigned char token[32],revision[8];
    cmeCopyOwnerDeleteApply apply={.guard=guard,.retained=witness,.intent=&intent,.quarantine=&quarantine,.renameIntent=renameIntent,
        .revocation={.token=token,.successor=registration->deleteSuccessor}};
    const char *destination=rename ? registration->newDocument : NULL;
    char *bytes=NULL;
    size_t length=0;
    int finalizing=cmeCopyOwnerFinalizingDelete(registration->action);
    int quarantineOnly=registration->action==cmeCopyOwnerV2RegistrationDeleteQuarantine ||
        registration->action==cmeCopyOwnerV2RegistrationRenamedDeleteQuarantine;
    int result=1;

    if (cmeCopyOwnerDeletePaths(guard,&quarantine) || (!quarantineOnly && !finalizing && cmeOfflineAbsent(&quarantine)) ||
        cmeOfflineReadPrivate(registration->deleteIntent,cmeCopyOwnerDeleteIntentMax,&bytes,&length,
            cmeOfflineDurableBinaryFile) ||
        cmeCopyOwnerParseDeleteIntent(guard,witness,resource,(const unsigned char *)bytes,length,rename,&row,token) ||
        cmeCopyOwnerOpenV2Evidence(registration->deleteIntent,length,registration->approvedDeleteIntent,&intent)) goto done;
    if (quarantineOnly || finalizing)
    {
        if (present) { result=2; goto done; }
        result=cmeColumnCatalogDeleteRow(snapshot,query,&original[1],&row,0,&guard->image->parent,
            destination,rename,finalizing ? cmeCopyOwnerFinalizeDelete : cmeCopyOwnerQuarantineDelete,&apply);
        if (!result)
        {
            if (finalizing)
            {
                fputs(rename ? "state=renamed-delete-completed-v2\nremoval-authorization-digest=" :
                    "state=delete-completed-v2\nremoval-authorization-digest=",output);
                cmeOwnerWriteHex(output,apply.authorizationDigest,32);
                fputs("\ncompletion-digest=",output);
                cmeOwnerWriteHex(output,apply.completionDigest,32); fputc('\n',output);
            }
            else fputs(rename ? "state=renamed-delete-quarantined-v2\n" : "state=delete-quarantined-v2\n",output);
            result=(fflush(output) || ferror(output));
        }
        goto done;
    }
    if (present)
    {
        result=cmeColumnCatalogDeleteRow(snapshot,query,&original[1],&row,1,NULL,
            destination,rename,cmeCopyOwnerDeleteBeforeRetire,&apply);
        if (result) goto done;
        cmeCopyOwnerDeleteCheckpoint("after-row");
    }

    /* Hold a fresh write lock to verify absence throughout catalog and witness publication. */
    result=1;
    retired[0]=original[0];
    if (cmeOfflineOpen(query->path,1,&retired[1]) ||
        !cmeCustodyIdentity(&original[1].parent,&retired[1].parent) ||
        !cmeCustodyIdentity(&original[1].status,&retired[1].status)) goto done;
    guard->resources=retired;
    result=cmeColumnCatalogDeleteRow(snapshot,query,&retired[1],&row,0,NULL,
        destination,rename,cmeCopyOwnerDeleteRevoke,&apply);
    if (result) goto done;
    cmeCopyOwnerDeleteCheckpoint("after-witness");
    cmeCopyOwnerEncodeNumber(revision,registration->deleteSuccessor.revision);
    fputs(rename ? "state=renamed-delete-revoked-v2\ncatalog=" : "state=delete-revoked-v2\ncatalog=",output);
    cmeOwnerWriteHex(output,revision,8); cmeOwnerWriteHex(output,registration->deleteSuccessor.digest,32);
    cmeCopyOwnerEncodeNumber(revision,apply.published.revision);
    fputs("\nwitness-token=",output);
    cmeOwnerWriteHex(output,revision,8); cmeOwnerWriteHex(output,apply.published.digest,32); fputc('\n',output);
    result=(fflush(output) || ferror(output));
done:
    guard->resources=original;
    free(bytes); cmeOfflineClose(&intent); cmeOfflineClose(&quarantine); cmeOfflineClose(&retired[1]);
    return(result);
}

static int cmeCopyOwnerApplyRenamedDelete(cmeCopyOwnerV2CatalogGuard *guard, const cmeColumnCatalogQuery *query,
    const cmeContextWitnessAnchor *witness, const cmeColumnCatalogSnapshot snapshots[2],
    const cmeContextV2Buffer *payload, const char *resource, FILE *output)
{
    const cmeCopyOwnerV2Registration *registration=guard->registration;
    cmeCopyOwnerV2CatalogGuard current=*guard;
    cmeContextCopyV2CatalogPins pins=*guard->pins;
    cmeOfflineArtifact intent={.file=-1,.directory=-1};
    cmeColumnRenameApply rename={0};
    char *bytes=NULL;
    size_t length=0;
    int result=1,present=0;

    /* After retirement, custody follows the signed delete intent and promotion
       proof. Moving the file changes the historical live-read ctime. */
    if (!cmeCopyOwnerOutsideV2(guard->approval,registration->renameIntent) ||
        cmeOfflineReadPrivate(registration->renameIntent,4096,&bytes,&length,cmeOfflineDurableBinaryFile) ||
        cmeCopyOwnerParseRenameIntent(guard,query,witness,pins.previewDigest,resource,
            (const unsigned char *)bytes,length,registration->action==cmeCopyOwnerV2RegistrationRenamedDeleteApply,&rename) ||
        cmeCopyOwnerOpenV2Evidence(registration->renameIntent,length,registration->approvedIntent,&intent)) goto done;
    if (payload)
    {
        result=cmeColumnCatalogRenamedDeleteInspect(&snapshots[0],&snapshots[1],query,payload,
            registration->newDocument,&rename,&present);
        if (result) goto done;
    }
    /* Without a payload, the locked delete check still verifies the signed
       row and its absence. The finalizer requires existing authorization. */
    pins.approved=&registration->renameSuccessor;
    pins.acknowledged=witness;
    current.catalog=pins.approved;
    current.pins=&pins;
    result=cmeCopyOwnerApplyDelete(&current,query,&registration->renamedWitness,&snapshots[0],
        &rename,&intent,resource,present,output);
done:
    free(bytes); cmeOfflineClose(&intent);
    return(result);
}

static int cmeCopyOwnerRegisterV2(cmeCopyOwnerV2CatalogGuard *guard, const unsigned char previewDigest[32],
    const cmeContextWitnessAnchor *witness, const char *resource, FILE *output)
{
    const cmeCopyOwnerV2Registration *registration=guard->registration;
    const cmeCopyOwnerV2PromotionRequest *image=guard->request;
    const char *state="registration-preview-v2",*effect;
    cmeColumnCatalogQuery query=registration->query;
    const char *paths[]={registration->snapshot,query.path};
    cmeOfflineArtifact evidence[2]={{.file=-1,.directory=-1},{.file=-1,.directory=-1}};
    cmeColumnCatalogSnapshot snapshots[2]={0};
    char *resources[2]={0},*bytes=NULL,*key=NULL;
    unsigned char expected[32],actual[32],digest[32];
    unsigned int written=0;
    size_t length=0,keyLength=0,i;
    int result=1,present=0,retire=registration->action==cmeCopyOwnerV2RegistrationRetire;

    if (!strcmp(paths[0],paths[1]) || !strcmp(query.path,image->destination) ||
        !cmeCopyOwnerOutsideV2(guard->approval,registration->keyFile) ||
        cmeOfflineDecodeHex(registration->snapshotDigest,expected,32)) goto done;
    for (i=0;i<2;i++)
    {
        if (!cmeCopyOwnerOutsideV2(guard->approval,paths[i]) || cmeOfflineOpen(paths[i],1,&evidence[i]) ||
            (i==0 ? CRYPTO_memcmp(expected,evidence[i].digest,32) : strcmp(evidence[i].name,cmeDefaultResourcesDBName)) ||
            cmeOfflineReadPrivate(paths[i],cmeContextColumnMaxBytes,&resources[i],&snapshots[i].length,cmeOfflineBinaryFile)) goto done;
        snapshots[i].resources=(unsigned char *)resources[i];
        memcpy(snapshots[i].digest,evidence[i].digest,32);
    }
    if (cmeOfflineReadPrivate(registration->keyFile,256,&key,&keyLength,cmeOfflineTextFile) ||
        (guard->image->file>=0 && (cmeOfflineReadPrivate(guard->imagePath,cmeContextColumnMaxImageBytes,&bytes,&length,cmeOfflineBinaryFile) ||
        !EVP_Digest(bytes,length,actual,&written,EVP_sha256(),NULL) || written!=32 ||
        CRYPTO_memcmp(actual,image->imageDigest,32)))) goto done;
    /* The registration names the promoted leaf, including after quarantine. */
    strcpy(snapshots[0].payload,strrchr(image->destination,'/')+1);
    query.key=key;
    if (cmeCopyOwnerRenamedDelete(registration->action))
    {
        const cmeContextV2Buffer payload={.bytes=(unsigned char *)bytes,.length=length};
        guard->resources=evidence;
        result=cmeCopyOwnerApplyRenamedDelete(guard,&query,witness,snapshots,bytes ? &payload : NULL,resource,output);
        goto done;
    }
    if (registration->action==cmeCopyOwnerV2RegistrationDeletePreview)
    {
        sqlite3_int64 rowId;
        result=cmeColumnCatalogDeletePreflight(&snapshots[0],&snapshots[1],&query,
            (const unsigned char *)bytes,length,&rowId,digest);
        if (result) goto done;
        guard->resources=evidence;
        result=cmeCopyOwnerDeletePreview(guard,&query,witness,previewDigest,rowId,digest,NULL,resource,output);
        goto done;
    }
    if (registration->action==cmeCopyOwnerV2RegistrationRenameApply)
    {
        const cmeContextV2Buffer payload={.bytes=(unsigned char *)bytes,.length=length};
        guard->resources=evidence;
        result=cmeCopyOwnerApplyRename(guard,&query,witness,previewDigest,snapshots,&payload,resource,output);
        goto done;
    }
    if (registration->action==cmeCopyOwnerV2RegistrationRenamePreflight)
    {
        cmeColumnRenamePreflight proof;
        result=cmeColumnCatalogRenamePreflight(&snapshots[0],&snapshots[1],&query,
            (const unsigned char *)bytes,length,registration->newDocument,&proof);
        if (result) goto done;
        guard->resources=evidence;
        result=cmeCopyOwnerRenamePreflight(guard,&query,witness,previewDigest,&snapshots[0],&proof,resource,output);
        goto done;
    }
    if (guard->image->file>=0)
    {
        result=cmeColumnCatalogPreview(&snapshots[0],&snapshots[1],&query,(const unsigned char *)bytes,length,&present);
        if (result) goto done;
    }
    if (registration->action==cmeCopyOwnerV2RegistrationDeleteApply ||
        registration->action==cmeCopyOwnerV2RegistrationDeleteQuarantine ||
        registration->action==cmeCopyOwnerV2RegistrationDeleteFinalize)
    {
        guard->resources=evidence;
        result=cmeCopyOwnerApplyDelete(guard,&query,witness,&snapshots[0],NULL,NULL,resource,present,output);
        goto done;
    }
    result=1;
    if ((!present && (retire || registration->action==cmeCopyOwnerV2RegistrationPrepareLive)) ||
        cmeCopyOwnerV2RegistrationDigest(registration,evidence,previewDigest,witness,present,digest) ||
        cmeOfflineVerify(&evidence[1]) ||
        (registration->approvedDigest && CRYPTO_memcmp(registration->approvedDigest,digest,32))) goto done;
    guard->resources=evidence;
    result=cmeCopyOwnerCheckV2Catalog(guard);
    if (result) goto done;
    if (registration->action==cmeCopyOwnerV2RegistrationPrepareLive)
    {
        result=1;
        if (cmeContextLiveFloorTwoDigest(&query,image->destinationMap,image->destination,guard->image,
                registration->snapshot,evidence[0].digest,witness,digest) || cmeOfflineVerify(&evidence[1])) goto done;
        fputs("state=live-read-prepared-v2\nlive-read-digest=",output);
        cmeOwnerWriteHex(output,digest,32); fputc('\n',output);
        result=(fflush(output) || ferror(output)) ? 1 : 0;
        goto done;
    }
    effect=present ? "present" : "insert";
    if (registration->action!=cmeCopyOwnerV2RegistrationPreview)
    {
        result=cmeColumnCatalogUpdate(&snapshots[0],&query,&evidence[1],
            retire ? cmeColumnCatalogUnregister : cmeColumnCatalogRegister,&present,
            cmeCopyOwnerCheckV2Catalog,guard);
        if (result) goto done;
        state=retire ? "registration-retired-v2" : "registration-applied-v2";
        if (retire) effect="absent";
    }
    fprintf(output,"state=%s\nregistration-effect=%s\nregistration-preview-digest=",state,effect);
    cmeOwnerWriteHex(output,digest,32); fputc('\n',output);
    result=(fflush(output) || ferror(output)) ? 1 : 0;
done:
    guard->resources=NULL;
    for (i=0;i<2;i++) cmeOfflineClose(&evidence[i]);
    if (key) OPENSSL_cleanse(key,keyLength);
    free(key); free(bytes); free(resources[0]); free(resources[1]);
    return(result);
}

static int cmeCopyOwnerReadV2Cell(cmeContextManager *manager, const cmeContextBinding *binding,
    const cmeContextMap *map, const cmeCopyOwnerV2PromotionRequest *image, const cmeCopyOwnerV2ReadRequest *read,
    cmeContextV2Buffer *value)
{
    cmeContextColumnV2ImageInput input;
    char *bytes=NULL,*password=NULL;
    size_t length=0,passwordLength=0;
    int result=1;

    if (cmeOfflineReadPrivate(image->destination,cmeContextColumnMaxImageBytes,&bytes,&length,cmeOfflineBinaryFile) ||
        cmeOfflineReadPrivate(read->passwordFile,256,&password,&passwordLength,cmeOfflineBinaryFile)) goto done;
    input=(cmeContextColumnV2ImageInput){(const unsigned char *)bytes,(const unsigned char *)password,length,passwordLength};
    result=cmeColumnReadMappedCell(manager,binding,map,&input,image->imageDigest,read->table,read->row,read->field,value);
done:
    if (password) OPENSSL_cleanse(password,passwordLength);
    free(bytes); free(password);
    return(result);
}

static int cmeCopyOwnerRevokeV2Catalog(cmeCopyOwnerV2CatalogGuard *guard, cmeContextWitness *witness,
    const cmeContextAnchor *registry, const cmeContextCopyV2CatalogPins *pins,
    const cmeContextWitnessAnchor *acknowledged, const cmeCopyOwnerV2Revocation *revocation,
    cmeContextWitnessAnchor *published)
{
    cmeContextManager *manager=guard->manager;
    cmeContextBinding *binding=NULL;
    cmeContextMapAnchor next=revocation->successor;
    cmeContextWitnessAnchor current={0};
    cmeContextWitnessRecovery recovery=cmeWitnessRecoveryInvalid;
    unsigned char token[32];
    int result=1,complete=revocation->token!=NULL;

    if (acknowledged->revision==UINT64_MAX || pins->approved->revision==UINT64_MAX ||
        (complete && (next.revision!=pins->approved->revision+1 ||
            cmeContextManagerCopyV2RevocationToken(manager,pins->previewDigest,acknowledged,&next,token) ||
            CRYPTO_memcmp(revocation->token,token,32)))) goto done;
    result=cmeContextManagerCheckAnchors(manager,registry,pins->approved);
    if (!result)
    {
        result=cmeContextWitnessReconcile(witness,pins->acknowledged,registry,pins->approved,&recovery,&current);
        if (result) goto done;
        if (recovery!=cmeWitnessRecoveryAlreadyAdvanced || current.revision!=acknowledged->revision ||
            CRYPTO_memcmp(current.digest,acknowledged->digest,32)) { result=2; goto done; }
        result=cmeContextManagerMapBindWitness(manager,witness,acknowledged,pins->name,registry,pins->approved,&binding);
        if (result) goto done;
        guard->binding=binding;
        result=cmeCopyOwnerCheckV2Catalog(guard);
        if (result) goto done;
        if (!complete)
        {
            result=cmeContextManagerMapRemovePlan(manager,pins->name,registry,pins->approved,&next);
            if (result) goto done;
            result=cmeCopyOwnerCheckV2Catalog(guard);
            if (result) goto done;
            result=cmeContextManagerCopyV2RevocationToken(manager,pins->previewDigest,acknowledged,&next,token);
            if (result) goto done;
            printf("state=revocation-preview-v2\n");
            cmeColumnOwnerAnchor("next-catalog=",next.revision,next.digest);
            printf("revocation-token="); cmeOwnerPrint(token,32); putchar('\n');
            result=(fflush(stdout) || ferror(stdout));
            goto done;
        }
        result=cmeContextManagerMapRemoveApproved(manager,pins->name,registry,pins->approved,&next);
        if (result) goto done;
        guard->binding=NULL;
        if (published) cmeCopyOwnerDeleteCheckpoint("after-catalog");
    }
    else if (result!=2 || !complete) goto done;

    result=cmeCopyOwnerCheckV2Catalog(guard);
    if (result) goto done;
    result=cmeColumnRevocationFinish(manager,witness,pins->name,registry,pins->approved,&next,acknowledged,&current);
    if (result) goto done;
    result=cmeCopyOwnerCheckV2Catalog(guard);
    if (result) goto done;
    if (published)
    {
        *published=current;
        goto done;
    }
    printf("state=catalog-revoked-v2\n");
    cmeColumnOwnerAnchor("catalog=",next.revision,next.digest);
    cmeColumnOwnerAnchor("witness-token=",current.revision,current.digest);
    result=(fflush(stdout) || ferror(stdout));
done:
    guard->binding=NULL;
    cmeContextBindingFree(&binding);
    return(result);
}

static int cmeCopyOwnerCatalogV2(cmeContextManager *manager, cmeContextWitness *witness,
    const cmeContextWitnessAnchor *retained, const cmeOwnerApproval *approval, const char *const *lookups,
    const unsigned char planDigest[32], const cmeCopyOwnerV2PromotionRequest *request,
    const cmeContextCopyV2CatalogPins *pins, cmeContextCopyV2CatalogAction action,
    const cmeContextWitnessAnchor *catalogWitness, const cmeCopyOwnerV2ReadRequest *read,
    const cmeCopyOwnerV2Registration *registration, FILE *registrationOutput,
    const cmeCopyOwnerV2Revocation *revocation)
{
    cmeCopyOwnerV2CatalogProof proof[]={
        {.path=request->receipt,.digest=request->receiptDigest,.maximum=cmeContextCopyV2ImageReceiptMaxBytes},
        {.path=request->intent,.digest=request->intentDigest,.maximum=cmeContextCopyV2PromotionIntentMaxBytes},
        {.path=request->catalogPreview,.digest=pins->previewDigest,.maximum=cmeContextCopyV2CatalogMaxBytes},
        {.path=approval->values[8],.digest=planDigest,.maximum=cmeContextCopyPlanMaxBytes}
    };
    cmeOfflineArtifact staged={.file=-1,.directory=-1},image={.file=-1,.directory=-1},source={.file=-1,.directory=-1};
    cmeOfflineArtifact original={.file=-1,.directory=-1};
    cmeCopyOwnerV2CatalogGuard guard={
        .manager=manager,.approval=approval,.request=request,.staged=&staged,.image=&image,.source=&source,
        .imagePath=request->destination,
        .proof=proof,.proofCount=sizeof(proof)/sizeof(proof[0])
    };
    cmeContextCopyPreviewPins allocationPins={approval->values[4],lookups,approval->count,approval->source,retained};
    cmeContextCopyV2CatalogState outcome=cmeCatalogV2Unknown;
    cmeContextWitnessAnchor witnessToken={0};
    cmeContextAnchor committed={0};
    cmeContextBinding *binding=NULL;
    cmeContextMap *map=NULL;
    cmeContextV2Buffer cell={0};
    unsigned char custody[32];
    size_t i,length=0;
    char *plan=NULL;
    const char *state="catalog-ready-v2",*witnessState="current";
    int finalizing=registration && cmeCopyOwnerFinalizingDelete(registration->action);
    int renamedDelete=registration && cmeCopyOwnerRenamedDelete(registration->action);
    int quarantining=registration && (registration->action==cmeCopyOwnerV2RegistrationDeleteQuarantine ||
        registration->action==cmeCopyOwnerV2RegistrationRenamedDeleteQuarantine);
    int result=1;

    for (i=0;i<guard.proofCount;i++) proof[i].file.file=proof[i].file.directory=-1;
    if (signal(SIGPIPE,SIG_IGN)==SIG_ERR || cmeCopyOwnerV2PromotionPaths(approval,request) ||
        cmeOfflineOpen(request->staged,0,&staged) || cmeOfflineAbsent(&staged) ||
        cmeCopyOwnerOpenV2Source(approval,&source)) goto done;
    if (finalizing || quarantining)
    {
        if (cmeOfflineOpen(request->destination,0,&original)) goto done;
        if (!cmeOfflineAbsent(&original)) guard.imagePath=registration->deleteQuarantine;
        else if (finalizing) goto done;
    }
    if (finalizing)
    {
        if (cmeOfflineOpen(guard.imagePath,0,&image)) goto done;
        if (cmeOfflineAbsent(&image))
        {
            cmeOfflineClose(&image);
            if (cmeOfflineOpen(guard.imagePath,1,&image)) goto done;
        }
    }
    else if (cmeOfflineOpen(guard.imagePath,1,&image)) goto done;
    for (i=0;i<guard.proofCount;i++)
        if (cmeOfflineOpenPayload(proof[i].path,&proof[i].file) ||
            proof[i].file.status.st_size>(off_t)proof[i].maximum ||
            CRYPTO_memcmp(proof[i].file.digest,proof[i].digest,32) || fsync(proof[i].file.directory)) goto done;
    if ((image.file>=0 && (cmeCopyOwnerV2PromotionDigest(request,&staged,&image,&image,custody) ||
        cmeContextManagerCopyV2PromotionMatch(manager,custody,pins->intentDigest) || cmeOfflineSync(&image,&staged))) ||
        cmeOfflineReadPrivate(approval->values[8],cmeContextCopyPlanMaxBytes,&plan,&length,cmeOfflineDurableBinaryFile) ||
        cmeCopyOwnerCheckV2Catalog(&guard)) goto done;
    if (revocation)
    {
        result=cmeContextManagerCopyV2CatalogMatch(manager,(const unsigned char *)plan,length,planDigest,
            &approval->registry,&approval->catalog,&allocationPins,pins,&committed);
        if (!result) result=cmeCopyOwnerRevokeV2Catalog(&guard,witness,&committed,pins,catalogWitness,revocation,NULL);
        goto done;
    }
    if (registration && (registration->action==cmeCopyOwnerV2RegistrationRenameApply ||
        registration->action==cmeCopyOwnerV2RegistrationDeleteApply || renamedDelete || quarantining || finalizing))
    {
        const cmeContextMapAnchor *successor=registration->action==cmeCopyOwnerV2RegistrationRenameApply ?
            &registration->renameSuccessor : &registration->deleteSuccessor;
        result=cmeContextManagerCopyV2CatalogMatch(manager,(const unsigned char *)plan,length,planDigest,
            &approval->registry,&approval->catalog,&allocationPins,pins,&committed);
        if (result) goto done;
        const cmeContextMapAnchor *current=renamedDelete ? &registration->renameSuccessor : pins->approved;
        result=cmeContextManagerMapRead(manager,pins->name,&committed,current,&map);
        if (result==2)
            result=cmeContextManagerMapRead(manager,pins->name,&committed,successor,&map);
        if (result) goto done;
        guard.registration=registration;
        guard.witness=witness; guard.registry=&committed; guard.catalog=pins->approved; guard.pins=pins;
        result=cmeCopyOwnerRegisterV2(&guard,pins->previewDigest,catalogWitness,map->resource,registrationOutput);
        goto done;
    }
    result=cmeContextManagerCopyV2CatalogStep(manager,witness,(const unsigned char *)plan,length,planDigest,
        &approval->registry,&approval->catalog,&allocationPins,pins,action,&outcome,&witnessToken,&committed);
    if (result) goto done;
    if (catalogWitness)
    {
        if (outcome!=cmeCatalogV2Witnessed || catalogWitness->revision!=witnessToken.revision ||
            CRYPTO_memcmp(catalogWitness->digest,witnessToken.digest,32)) { result=2; goto done; }
        result=cmeContextManagerMapBindWitness(manager,witness,catalogWitness,pins->name,&committed,pins->approved,&binding);
        if (result) goto done;
        guard.binding=binding;
    }
    if (read)
    {
        result=1;
        if (!cmeCopyOwnerOutsideV2(approval,read->passwordFile)) goto done;
        result=cmeContextManagerMapRead(manager,pins->name,&committed,pins->approved,&map);
        if (result) goto done;
        result=cmeCopyOwnerReadV2Cell(manager,binding,map,request,read,&cell);
        if (result) goto done;
    }
    if (registration)
    {
        guard.registration=registration;
        if (registration->action==cmeCopyOwnerV2RegistrationRenamePreflight ||
            registration->action==cmeCopyOwnerV2RegistrationDeletePreview)
        {
            result=cmeContextManagerMapRead(manager,pins->name,&committed,pins->approved,&map);
            if (result) goto done;
            guard.witness=witness; guard.registry=&committed; guard.catalog=pins->approved;
        }
        result=cmeCopyOwnerRegisterV2(&guard,pins->previewDigest,catalogWitness,map ? map->resource : NULL,
            registrationOutput);
        goto done;
    }
    result=cmeCopyOwnerCheckV2Catalog(&guard);
    if (result) goto done;
    if (read)
    {
        result=(fwrite(cell.bytes,1,cell.length,stdout)!=cell.length || fflush(stdout) || ferror(stdout));
        goto done;
    }
    if (outcome!=cmeCatalogV2Ready)
    {
        state=action==cmeCatalogV2Advance ? "catalog-witness-advanced-v2" : "catalog-committed-v2";
        if (action!=cmeCatalogV2Advance)
            witnessState=outcome==cmeCatalogV2Witnessed ? "already-advanced" : "advance-required";
    }
    printf("state=%s\n",state);
    cmeColumnOwnerAnchor("next-catalog=",pins->approved->revision,pins->approved->digest);
    printf("witness-state=%s\n",witnessState);
    if (outcome==cmeCatalogV2Witnessed)
        cmeColumnOwnerAnchor("witness-token=",witnessToken.revision,witnessToken.digest);
    result=(fflush(stdout) || ferror(stdout)) ? 1 : 0;
done:
    free(plan);
    cmeOfflineClose(&original);
    cmeContextV2BufferFree(&cell);
    cmeContextBindingFree(&binding);
    cmeContextMapFree(&map);
    for (i=0;i<guard.proofCount;i++) cmeOfflineClose(&proof[i].file);
    cmeOfflineClose(&staged); cmeOfflineClose(&image); cmeOfflineClose(&source);
    return(result);
}

static int cmeCopyOwnerStepV2(cmeContextManager *manager, cmeContextWitness *witness,
    const cmeContextWitnessAnchor *retained, const cmeOwnerApproval *approval, const char *const *lookups,
    const unsigned char digest[32], int commit, const unsigned char *approved,
    const cmeContextWitnessAnchor *bindToken)
{
    cmeContextCopyPreviewPins pins={approval->values[4],lookups,approval->count,approval->source,retained};
    cmeOfflineArtifact source={.file=-1,.directory=-1};
    cmeContextAnchor next={0};
    cmeContextBinding *binding=NULL;
    cmeContextWitnessAnchor current={0};
    cmeContextWitnessRecovery recovery=cmeWitnessRecoveryInvalid;
    const cmeContextAnchor *registry;
    char *plan=NULL;
    unsigned char bytes[73];
    size_t length=0;
    int state=0,result=1;

    if (signal(SIGPIPE,SIG_IGN)==SIG_ERR) goto done;
    if (bindToken)
    {
        result=cmeCopyOwnerBindV2(manager,witness,retained,bindToken,approval,lookups,digest,&binding,&next);
        if (result) goto done;
        cmeCopyOwnerRegistry(&next,bytes);
        goto output;
    }
    if (cmeOfflineReadPrivate(approval->values[8],cmeContextCopyPlanMaxBytes,&plan,&length,cmeOfflineDurableBinaryFile)) goto done;
    result=cmeContextManagerCopyPreviewV2Step(manager,witness,(const unsigned char *)plan,length,digest,
        &approval->registry,&approval->catalog,&pins,0,&state,&next);
    if (result) goto done;
    if (commit && state==1)
    {
        result=1;
        if (cmeCopyOwnerOpenV2Source(approval,&source)) goto done;
        result=cmeContextManagerCopyPreviewV2Step(manager,witness,(const unsigned char *)plan,length,digest,
            &approval->registry,&approval->catalog,&pins,1,&state,&next);
        if (result) goto done;
    }
    registry=state==1 ? &approval->registry : &next;
    cmeCopyOwnerRegistry(&next,bytes);
    if (approved)
    {
        if (state!=2) { result=2; goto done; }
        if (CRYPTO_memcmp(bytes,approved,sizeof(bytes))) { result=1; goto done; }
        result=cmeContextManagerCheckAnchors(manager,registry,&approval->catalog);
        if (result) goto done;
        result=cmeContextWitnessAdvance(witness,retained,registry,&approval->catalog,&current);
        if (result) goto done;
    }
    result=cmeContextManagerCheckAnchors(manager,registry,&approval->catalog);
    if (result) goto done;
    result=cmeContextWitnessReconcile(witness,retained,registry,&approval->catalog,&recovery,&current);
    if (result) goto done;
    if (state==1 ? recovery!=cmeWitnessRecoveryCurrent :
        (recovery!=cmeWitnessRecoveryAlreadyAdvanced && (approved || recovery!=cmeWitnessRecoveryAdvanceRequired)))
    { result=2; goto done; }

output:
    printf("state=%s\npreview-digest=",bindToken ? "bound-v2" : (approved ? "witness-advanced" : (state==1 ? "ready" : "committed")));
    cmeOwnerPrint(digest,32);
    fputs("\nregistry=",stdout); cmeOwnerPrint(bytes,sizeof(bytes)); putchar('\n');
    cmeColumnOwnerAnchor("catalog=",approval->catalog.revision,approval->catalog.digest);
    printf("witness-state=%s\n",bindToken || approved || state==1 ? "current" :
        (recovery==cmeWitnessRecoveryAdvanceRequired ? "advance-required" : "already-advanced"));
    if (approved) cmeColumnOwnerAnchor("witness-token=",current.revision,current.digest);
    if (fflush(stdout) || ferror(stdout)) result=1;
done:
    cmeContextBindingFree(&binding); free(plan); cmeOfflineClose(&source);
    return(result);
}

static int cmeCopyOwnerMain(int argc, char **argv)
{
    cmeOwnerApproval approval={0};
    cmeContextManager *manager=NULL;
    cmeContextWitness *witness=NULL;
    cmeContextWitnessAnchor retained={0},current={0},bindToken={0},catalogWitness={0};
    cmeContextWitnessRecovery recovery=cmeWitnessRecoveryInvalid;
    cmeContextAnchor next={0};
    cmeContextMapAnchor approvedCatalog={0};
    cmeContextMap *copy=NULL;
    cmeContextMap *source=NULL;
    cmeContextBinding *binding=NULL,*destinationBinding=NULL;
    cmeOfflineArtifact parent={.file=-1,.directory=-1};
    cmeOfflineArtifact intentParent={.file=-1,.directory=-1};
    const char *manifest=NULL,*keyFile=NULL,*witnessFile=NULL,*witnessDirectory=NULL,*confirmation=NULL;
    const char *token=NULL,*digestText=NULL,*approvedRegistry=NULL,*action=NULL;
    const char *orgFile=NULL,*publicationDigestText=NULL,*currentRegistryText=NULL,*currentCatalogText=NULL;
    const char *passwordFile=NULL,*currentWitnessText=NULL,*targetPasswordFile=NULL,*outputImage=NULL;
    const char *stagedImage=NULL,*imageDigestText=NULL,*imageReceipt=NULL,*receiptDigestText=NULL;
    const char *destinationImage=NULL,*promotionIntent=NULL,*intentDigestText=NULL;
    const char *destinationMap=NULL,*catalogPreviewFile=NULL;
    const char *catalogPreviewDigestText=NULL,*approvedCatalogText=NULL;
    const char *catalogWitnessText=NULL,*readRow=NULL;
    const char *registrationDigestText=NULL;
    const char *renamePreflightDigestText=NULL,*renameSelectorDigestText=NULL;
    const char *renameIntentDigestText=NULL,*renameCatalogText=NULL;
    const char *deleteIntentDigestText=NULL,*deleteCatalogText=NULL,*deleteWitnessText=NULL;
    const char *renamedWitnessText=NULL;
    const char *revocationTokenText=NULL,*revokedCatalogText=NULL;
    cmeCopyOwnerV2ReadRequest read={0};
    cmeCopyOwnerV2Registration registration={0};
    cmeCopyOwnerV2Revocation revocation={0};
    const char **lookups=NULL;
    char *body=NULL,*keyText=NULL,*witnessText=NULL,*planText=NULL,*orgText=NULL,*intentText=NULL;
    FILE *output=NULL,*diagnostics=NULL;
    unsigned char key[32]={0},witnessKey[32]={0},digest[32],bytes[73],approved[73],*prepared=NULL;
    unsigned char publicationDigest[32],requestDigest[32],*intent=NULL;
    unsigned char imageDigest[32],receiptDigest[32],intentDigest[32],catalogPreviewDigest[32];
    unsigned char registrationDigest[32],revocationToken[32];
    unsigned char renamePreflightDigest[32],renameSelectorDigest[32],renameIntentDigest[32];
    unsigned char deleteIntentDigest[32];
    size_t length=0,i,intentLength=0;
    int result=1,state=0,prepare=0,advance=0,check=0,registered=0,export=0,destination=0;
    int publication=0,publicationPrepare=0,installPrepare=0,installInit=0,installRecovery=0,preview=0,v2Step=0,bind=0,stage=0;
    int receiptAction=0,verifyReceipt=0,promotion=0,intentRequired=0,catalogAction=0,catalogStep=0,reading=0;
    int registrationStep=0,deletePreview=0,deleteApply=0,renamePreflight=0,renameApply=0,prepareRenamedLive=0;
    int deleteFinalize=0,deleteRenamedPreview=0,deleteRenamedApply=0,deleteRenamedQuarantine=0,deleteRenamedFinalize=0;
    int revoking=0,completeRevocation=0;
    cmeContextCopyV2CatalogAction catalogOperation=cmeCatalogV2Status;
    if (argc==3 && !strcmp(argv[2],"--help"))
    {
        puts("Usage: caumedse-admin context-copy-plan --approval FILE --confirmed-offline APPROVAL_REALPATH\n"
             "  --registry-key-file FILE --witness-directory DIRECTORY --witness-key-file FILE\n"
             "  --retained-witness-token TOKEN (--prepare | --status | --commit | --advance-witness)\n"
             "  Status/commit/advance: --plan-digest SHA256\n"
             "  Advance only: --approved-registry PLANNED_NEXT_REGISTRY_TOKEN\n"
             "  Schema 2 only: --check-candidate --plan-digest SHA256 --org-key-file FILE\n"
             "  Schema 3 only: --check-registration --plan-digest SHA256 --org-key-file FILE\n"
             "  Schema 4 only: --check-export --plan-digest SHA256 --org-key-file FILE\n"
             "  Schema 5 only: --check-destination --plan-digest SHA256 --org-key-file FILE\n"
             "  Schema 6 only: --prepare-publication or --publication-status, plus --plan-digest SHA256 --org-key-file FILE\n"
             "  Publication status also requires --publication-digest SHA256\n"
             "  Schema 1: --init-install (catalog v3 required, before preparing plans)\n"
             "  Schema 6: --prepare-install --plan-digest SHA256 --publication-digest SHA256 --org-key-file FILE\n"
             "  Schema 6: --install-status | --complete-install | --abort-install | --advance-install-witness\n"
             "    --plan-digest SHA256 --publication-digest SHA256 --current-registry TOKEN --current-catalog TOKEN\n"
             "  Schema 7: --preview-v2 --password-file FILE (current floor-2 witnessed V2 map)\n"
             "  Schema 7: --status-v2 | --commit-v2 | --advance-v2-witness, with --plan-digest SHA256\n"
             "  Advance v2 witness only: --approved-registry PLANNED_NEXT_REGISTRY_TOKEN\n"
             "  Schema 7: --bind-v2 --plan-digest SHA256 --current-witness-token TOKEN\n"
             "  Schema 7: --stage-v2 --plan-digest SHA256 --current-witness-token TOKEN\n"
             "    --password-file SOURCE_FILE --target-password-file TARGET_FILE --output-image NEW_FILE\n"
             "  Schema 7: --approve-staged-v2 | --verify-staged-v2, with --plan-digest SHA256 --current-witness-token TOKEN\n"
             "    --password-file SOURCE_FILE --target-password-file TARGET_FILE --staged-image FILE --image-digest SHA256\n"
             "    --image-receipt FILE; verify also requires --receipt-digest SHA256\n"
             "  Schema 7: --prepare-promotion-v2 | --promote-v2, with --plan-digest SHA256 --current-witness-token TOKEN\n"
             "    --staged-image FILE --image-digest SHA256 --image-receipt FILE --receipt-digest SHA256\n"
             "    --destination-image FILE --promotion-intent FILE; promote also requires --intent-digest SHA256\n"
             "  Schema 7: --preview-v2-catalog uses the same pins as --promote-v2 after promotion\n"
             "    and requires --destination-map NAME --catalog-preview NEW_FILE\n"
             "  Schema 7: --status-v2-catalog | --commit-v2-catalog | --advance-v2-catalog-witness\n"
             "    use the catalog preview arguments with the original allocation acknowledgement\n"
             "    and require --catalog-preview-digest SHA256 --approved-catalog TOKEN\n"
             "  Schema 7: --read-v2-copy takes the same catalog pins and --catalog-witness-token TOKEN\n"
             "    --target-password-file FILE --table NAME --row POSITIVE_INTEGER --field NAME\n"
             "    Stdout contains the verified cell bytes.\n"
             "  Schema 7: --preview-v2-registration takes the same catalog pins and --catalog-witness-token TOKEN\n"
             "    --registration-resources FILE --registration-resources-digest SHA256 --active-resources FILE\n"
             "    --registration-key-file FILE --metadata-profile AES_PROFILE\n"
             "    --org-resource-id ORG --storage-id STORAGE --document-id DOCUMENT\n"
             "    Review and retain the preview digest. Both ResourcesDB files stay read-only.\n"
             "  Schema 7: --apply-v2-registration takes the same registration pins\n"
             "    and --registration-preview-digest SHA256 from the reviewed preview.\n"
             "  Schema 7: --prepare-v2-live-read takes the apply arguments with a reviewed present digest\n"
             "    and reports the digest for the HTTPS floor-2 reader.\n"
             "  Schema 7: --retire-v2-registration takes the apply arguments with a reviewed present digest\n"
             "    and removes the exact approved document row from the stopped engine's ResourcesDB.\n"
             "  Schema 7: --preview-v2-delete takes the registration preview pins plus\n"
             "    --delete-intent-file FILE --delete-quarantine FILE. The quarantine path must\n"
             "    be unused in the promoted image's directory. Retain the digest and next catalog.\n"
             "  Schema 7: --preview-v2-renamed-delete takes the apply-rename pins,\n"
             "    --renamed-witness-token TOKEN --delete-intent-file FILE --delete-quarantine FILE.\n"
             "    Keep the original document ID and catalog witness as the rename predecessor pins.\n"
             "  Schema 7: --apply-v2-renamed-delete takes the renamed delete preview pins plus\n"
             "    --delete-intent-digest SHA256 and --approved-delete-catalog TOKEN.\n"
             "  Schema 7: --quarantine-v2-renamed-delete takes the renamed delete apply pins\n"
             "    plus --delete-witness-token TOKEN from the successful apply.\n"
             "  Schema 7: --apply-v2-delete takes the same pins plus --delete-intent-digest SHA256\n"
             "    and --approved-delete-catalog TOKEN. Stop the engine and all writers.\n"
             "    Repeat the exact approval to recover registration retirement and witnessed revocation.\n"
             "  Schema 7: --quarantine-v2-delete takes the apply pins plus --delete-witness-token TOKEN.\n"
             "    Keep the engine stopped. The token must be the retained acknowledgment of the tombstone.\n"
             "  Schema 7: --finalize-v2-delete takes the quarantine pins plus\n"
             "    --delete-authorization-file FILE --delete-completion-file FILE.\n"
             "    Keep all writers stopped. Repeat with the same evidence paths to recover.\n"
             "  Schema 7: --finalize-v2-renamed-delete takes the renamed quarantine pins\n"
             "    plus --delete-authorization-file FILE --delete-completion-file FILE.\n"
             "  Schema 7: --preview-v2-rename takes the registration preview arguments plus\n"
             "    --new-document-id DOCUMENT --rename-preflight FILE. Retain the signed preflight\n"
             "    and review its digest. The current registration and authority stay read-only.\n"
             "    Add --rename-preflight-digest SHA256 --rename-selector-file FILE to prepare\n"
             "    the protected replacement selector after approving the saved preflight.\n"
             "    Add --rename-selector-digest SHA256 --rename-intent-file FILE to retain the\n"
             "    exact replacement row approval and preview its next catalog anchor.\n"
             "  Schema 7: --apply-v2-rename uses the registration preview pins, --new-document-id DOCUMENT\n"
             "    --rename-intent-file FILE --rename-intent-digest SHA256 --approved-rename-catalog TOKEN.\n"
             "    Keep the engine stopped. Repeat the same command to recover an interrupted apply.\n"
             "    Use --advance-v2-rename-witness with the same pins after verifying the applied row.\n"
             "    Use --read-v2-renamed or --prepare-v2-renamed-live-read with those pins and\n"
             "    --renamed-witness-token TOKEN. Read takes --target-password-file, --table, --row,\n"
             "    and --field. HTTPS preparation takes --renamed-registration FILE.\n"
             "  Schema 7: --preview-v2-catalog-revocation | --revoke-v2-catalog\n"
             "    require the original catalog proofs and --catalog-witness-token TOKEN.\n"
             "    Revoke also requires --revocation-token HMAC_SHA256 and --approved-revoked-catalog TOKEN.\n"
             "Private schema-1 approval, original pins, independently retained digest/token.\n"
             "Prepare exclusively creates and syncs the plan, never overwrites or allocates IDs.\n"
             "Stop all readers/writers. Retain uncertain files; never reset/blindly regenerate.\n"
             "Candidate check verifies complete selected ColumnFile cells and a byte-exact legacy clone.\n"
             "Registration check also verifies the selected source ResourcesDB association.\n"
             "Export check also accounts for all registered payloads, part groups and local storage.\n"
             "Destination check also verifies an independently approved add-only copy registration.\n"
             "Checks do not publish files or authenticate V2 contexts.\n"
             "Publication preparation exclusively persists a signed intent; status rechecks it and all approvals.\n"
             "Install actions require stopped readers/writers and explicit witness advancement after every catalog write.\n"
             "The V2 preview verifies every cell in the pinned source and saves a signed allocation preview.\n"
             "Preview runs with no V2 writes.\n"
             "Retain the preview digest and original witness token separately for the V2 allocation actions.");
        return(0);
    }
    for (i=2;i<(size_t)argc;i++)
    {
        const char **option=NULL;
        if (!strcmp(argv[i],"--prepare") || !strcmp(argv[i],"--preview-v2") || !strcmp(argv[i],"--status-v2") ||
            !strcmp(argv[i],"--commit-v2") || !strcmp(argv[i],"--advance-v2-witness") || !strcmp(argv[i],"--bind-v2") ||
            !strcmp(argv[i],"--stage-v2") || !strcmp(argv[i],"--approve-staged-v2") || !strcmp(argv[i],"--verify-staged-v2") ||
            !strcmp(argv[i],"--prepare-promotion-v2") || !strcmp(argv[i],"--promote-v2") || !strcmp(argv[i],"--preview-v2-catalog") ||
            !strcmp(argv[i],"--status-v2-catalog") || !strcmp(argv[i],"--commit-v2-catalog") ||
            !strcmp(argv[i],"--advance-v2-catalog-witness") || !strcmp(argv[i],"--read-v2-copy") ||
            !strcmp(argv[i],"--preview-v2-registration") || !strcmp(argv[i],"--apply-v2-registration") ||
            !strcmp(argv[i],"--prepare-v2-live-read") || !strcmp(argv[i],"--retire-v2-registration") ||
            !strcmp(argv[i],"--preview-v2-delete") || !strcmp(argv[i],"--preview-v2-renamed-delete") ||
            !strcmp(argv[i],"--apply-v2-delete") || !strcmp(argv[i],"--apply-v2-renamed-delete") ||
            !strcmp(argv[i],"--quarantine-v2-delete") || !strcmp(argv[i],"--quarantine-v2-renamed-delete") ||
            !strcmp(argv[i],"--finalize-v2-delete") || !strcmp(argv[i],"--finalize-v2-renamed-delete") ||
            !strcmp(argv[i],"--preview-v2-rename") || !strcmp(argv[i],"--apply-v2-rename") ||
            !strcmp(argv[i],"--advance-v2-rename-witness") || !strcmp(argv[i],"--read-v2-renamed") ||
            !strcmp(argv[i],"--prepare-v2-renamed-live-read") ||
            !strcmp(argv[i],"--preview-v2-catalog-revocation") || !strcmp(argv[i],"--revoke-v2-catalog") ||
            !strcmp(argv[i],"--status") ||
            !strcmp(argv[i],"--commit") || !strcmp(argv[i],"--advance-witness") || !strcmp(argv[i],"--check-candidate") ||
            !strcmp(argv[i],"--check-registration") || !strcmp(argv[i],"--check-export") ||
            !strcmp(argv[i],"--check-destination") || !strcmp(argv[i],"--prepare-publication") || !strcmp(argv[i],"--publication-status") ||
            !strcmp(argv[i],"--init-install") || !strcmp(argv[i],"--prepare-install") ||
            !strcmp(argv[i],"--install-status") || !strcmp(argv[i],"--complete-install") ||
            !strcmp(argv[i],"--abort-install") || !strcmp(argv[i],"--advance-install-witness"))
        { if (action) goto done; action=argv[i]; continue; }
        if (!strcmp(argv[i],"--approval")) option=&manifest;
        else if (!strcmp(argv[i],"--registry-key-file")) option=&keyFile;
        else if (!strcmp(argv[i],"--witness-key-file")) option=&witnessFile;
        else if (!strcmp(argv[i],"--witness-directory")) option=&witnessDirectory;
        else if (!strcmp(argv[i],"--confirmed-offline")) option=&confirmation;
        else if (!strcmp(argv[i],"--retained-witness-token")) option=&token;
        else if (!strcmp(argv[i],"--current-witness-token")) option=&currentWitnessText;
        else if (!strcmp(argv[i],"--plan-digest")) option=&digestText;
        else if (!strcmp(argv[i],"--approved-registry")) option=&approvedRegistry;
        else if (!strcmp(argv[i],"--org-key-file")) option=&orgFile;
        else if (!strcmp(argv[i],"--password-file")) option=&passwordFile;
        else if (!strcmp(argv[i],"--target-password-file")) option=&targetPasswordFile;
        else if (!strcmp(argv[i],"--output-image")) option=&outputImage;
        else if (!strcmp(argv[i],"--staged-image")) option=&stagedImage;
        else if (!strcmp(argv[i],"--image-digest")) option=&imageDigestText;
        else if (!strcmp(argv[i],"--image-receipt")) option=&imageReceipt;
        else if (!strcmp(argv[i],"--receipt-digest")) option=&receiptDigestText;
        else if (!strcmp(argv[i],"--destination-image")) option=&destinationImage;
        else if (!strcmp(argv[i],"--promotion-intent")) option=&promotionIntent;
        else if (!strcmp(argv[i],"--intent-digest")) option=&intentDigestText;
        else if (!strcmp(argv[i],"--destination-map")) option=&destinationMap;
        else if (!strcmp(argv[i],"--catalog-preview")) option=&catalogPreviewFile;
        else if (!strcmp(argv[i],"--catalog-preview-digest")) option=&catalogPreviewDigestText;
        else if (!strcmp(argv[i],"--approved-catalog")) option=&approvedCatalogText;
        else if (!strcmp(argv[i],"--catalog-witness-token")) option=&catalogWitnessText;
        else if (!strcmp(argv[i],"--table")) option=&read.table;
        else if (!strcmp(argv[i],"--row")) option=&readRow;
        else if (!strcmp(argv[i],"--field")) option=&read.field;
        else if (!strcmp(argv[i],"--registration-resources")) option=&registration.snapshot;
        else if (!strcmp(argv[i],"--registration-resources-digest")) option=&registration.snapshotDigest;
        else if (!strcmp(argv[i],"--registration-preview-digest")) option=&registrationDigestText;
        else if (!strcmp(argv[i],"--revocation-token")) option=&revocationTokenText;
        else if (!strcmp(argv[i],"--approved-revoked-catalog")) option=&revokedCatalogText;
        else if (!strcmp(argv[i],"--registration-key-file")) option=&registration.keyFile;
        else if (!strcmp(argv[i],"--active-resources")) option=&registration.query.path;
        else if (!strcmp(argv[i],"--metadata-profile")) option=&registration.query.profile;
        else if (!strcmp(argv[i],"--org-resource-id")) option=&registration.query.organization;
        else if (!strcmp(argv[i],"--storage-id")) option=&registration.query.storage;
        else if (!strcmp(argv[i],"--document-id")) option=&registration.query.document;
        else if (!strcmp(argv[i],"--new-document-id")) option=&registration.newDocument;
        else if (!strcmp(argv[i],"--rename-preflight")) option=&registration.renamePreflight;
        else if (!strcmp(argv[i],"--rename-preflight-digest")) option=&renamePreflightDigestText;
        else if (!strcmp(argv[i],"--rename-selector-file")) option=&registration.renameSelector;
        else if (!strcmp(argv[i],"--rename-selector-digest")) option=&renameSelectorDigestText;
        else if (!strcmp(argv[i],"--rename-intent-file")) option=&registration.renameIntent;
        else if (!strcmp(argv[i],"--rename-intent-digest")) option=&renameIntentDigestText;
        else if (!strcmp(argv[i],"--approved-rename-catalog")) option=&renameCatalogText;
        else if (!strcmp(argv[i],"--renamed-witness-token")) option=&renamedWitnessText;
        else if (!strcmp(argv[i],"--renamed-registration")) option=&registration.renamedRegistration;
        else if (!strcmp(argv[i],"--delete-intent-file")) option=&registration.deleteIntent;
        else if (!strcmp(argv[i],"--delete-quarantine")) option=&registration.deleteQuarantine;
        else if (!strcmp(argv[i],"--delete-intent-digest")) option=&deleteIntentDigestText;
        else if (!strcmp(argv[i],"--approved-delete-catalog")) option=&deleteCatalogText;
        else if (!strcmp(argv[i],"--delete-witness-token")) option=&deleteWitnessText;
        else if (!strcmp(argv[i],"--delete-authorization-file")) option=&registration.deleteAuthorization;
        else if (!strcmp(argv[i],"--delete-completion-file")) option=&registration.deleteCompletion;
        else if (!strcmp(argv[i],"--publication-digest")) option=&publicationDigestText;
        else if (!strcmp(argv[i],"--current-registry")) option=&currentRegistryText;
        else if (!strcmp(argv[i],"--current-catalog")) option=&currentCatalogText;
        if (!option || *option || ++i>=(size_t)argc || !*argv[i]) goto done;
        *option=argv[i];
    }
    if (!manifest || !keyFile || !witnessFile || !witnessDirectory || !confirmation || !token || !action ||
        strcmp(manifest,confirmation) || cmeOwnerFile(manifest,cmeContextRegistryMaxBytes,&body) ||
        cmeCopyOwnerParse(body,&approval) || strcmp(witnessDirectory,approval.values[12]) ||
        cmeCopyOwnerPaths(&approval,manifest,keyFile,witnessFile,&parent) ||
        cmeOwnerFile(keyFile,65,&keyText) || cmeOwnerFile(witnessFile,65,&witnessText)) goto done;
    installInit=!strcmp(action,"--init-install"); installPrepare=!strcmp(action,"--prepare-install");
    installRecovery=!strcmp(action,"--install-status") || !strcmp(action,"--complete-install") ||
        !strcmp(action,"--abort-install") || !strcmp(action,"--advance-install-witness");
    if (installRecovery ? (!currentRegistryText || !currentCatalogText || orgFile || approval.schema!=6) :
        (currentRegistryText || currentCatalogText)) goto done;
    prepare=!strcmp(action,"--prepare"); advance=!strcmp(action,"--advance-witness") || !strcmp(action,"--advance-v2-witness");
    preview=!strcmp(action,"--preview-v2");
    bind=!strcmp(action,"--bind-v2");
    stage=!strcmp(action,"--stage-v2");
    verifyReceipt=!strcmp(action,"--verify-staged-v2");
    receiptAction=verifyReceipt || !strcmp(action,"--approve-staged-v2");
    reading=!strcmp(action,"--read-v2-copy");
    if (!strcmp(action,"--apply-v2-registration")) registration.action=cmeCopyOwnerV2RegistrationApply;
    else if (!strcmp(action,"--prepare-v2-live-read")) registration.action=cmeCopyOwnerV2RegistrationPrepareLive;
    else if (!strcmp(action,"--retire-v2-registration")) registration.action=cmeCopyOwnerV2RegistrationRetire;
    else if (!strcmp(action,"--preview-v2-delete"))
    {
        deletePreview=1;
        registration.action=cmeCopyOwnerV2RegistrationDeletePreview;
        registration.registryKey=key;
    }
    else if (!strcmp(action,"--apply-v2-delete") || !strcmp(action,"--quarantine-v2-delete") ||
        !strcmp(action,"--finalize-v2-delete") || !strcmp(action,"--apply-v2-renamed-delete") ||
        !strcmp(action,"--quarantine-v2-renamed-delete") || !strcmp(action,"--finalize-v2-renamed-delete"))
    {
        deleteApply=1;
        deleteRenamedFinalize=!strcmp(action,"--finalize-v2-renamed-delete");
        deleteFinalize=deleteRenamedFinalize || !strcmp(action,"--finalize-v2-delete");
        deleteRenamedApply=!strcmp(action,"--apply-v2-renamed-delete");
        deleteRenamedQuarantine=!strcmp(action,"--quarantine-v2-renamed-delete");
        renameApply=deleteRenamedApply || deleteRenamedQuarantine || deleteRenamedFinalize;
        registration.action=deleteRenamedFinalize ? cmeCopyOwnerV2RegistrationRenamedDeleteFinalize :
            deleteRenamedQuarantine ? cmeCopyOwnerV2RegistrationRenamedDeleteQuarantine :
            deleteRenamedApply ? cmeCopyOwnerV2RegistrationRenamedDeleteApply :
            deleteFinalize ? cmeCopyOwnerV2RegistrationDeleteFinalize :
            !strcmp(action,"--quarantine-v2-delete") ? cmeCopyOwnerV2RegistrationDeleteQuarantine :
            cmeCopyOwnerV2RegistrationDeleteApply;
        registration.registryKey=key;
    }
    else if (!strcmp(action,"--preview-v2-rename"))
    {
        renamePreflight=1;
        registration.action=cmeCopyOwnerV2RegistrationRenamePreflight;
        registration.registryKey=key;
    }
    else if (!strcmp(action,"--apply-v2-rename") || !strcmp(action,"--advance-v2-rename-witness") ||
        !strcmp(action,"--read-v2-renamed") || !strcmp(action,"--prepare-v2-renamed-live-read") ||
        !strcmp(action,"--preview-v2-renamed-delete"))
    {
        renameApply=1;
        registration.action=cmeCopyOwnerV2RegistrationRenameApply;
        registration.registryKey=key;
        registration.advanceRenameWitness=!strcmp(action,"--advance-v2-rename-witness");
        if (!strcmp(action,"--read-v2-renamed"))
        {
            reading=1;
            registration.renamedRead=&read;
        }
        prepareRenamedLive=!strcmp(action,"--prepare-v2-renamed-live-read");
        deleteRenamedPreview=!strcmp(action,"--preview-v2-renamed-delete");
    }
    registrationStep=registration.action!=cmeCopyOwnerV2RegistrationPreview || !strcmp(action,"--preview-v2-registration");
    completeRevocation=!strcmp(action,"--revoke-v2-catalog");
    revoking=completeRevocation || !strcmp(action,"--preview-v2-catalog-revocation");
    if (!strcmp(action,"--commit-v2-catalog")) catalogOperation=cmeCatalogV2Commit;
    if (!strcmp(action,"--advance-v2-catalog-witness")) catalogOperation=cmeCatalogV2Advance;
    catalogStep=reading || registrationStep || revoking || catalogOperation!=cmeCatalogV2Status ||
        !strcmp(action,"--status-v2-catalog");
    catalogAction=catalogStep || !strcmp(action,"--preview-v2-catalog");
    intentRequired=catalogAction || !strcmp(action,"--promote-v2");
    promotion=intentRequired || !strcmp(action,"--prepare-promotion-v2");
    v2Step=bind || stage || receiptAction || promotion || !strcmp(action,"--status-v2") || !strcmp(action,"--commit-v2") ||
        !strcmp(action,"--advance-v2-witness");
    if ((preview || v2Step) && (approval.schema!=7 || orgFile)) goto done;
    if ((preview || stage || receiptAction)!=!!passwordFile ||
        (bind || stage || receiptAction || promotion)!=!!currentWitnessText ||
        (stage || receiptAction || reading)!=!!targetPasswordFile || stage!=!!outputImage ||
        (receiptAction || promotion)!=!!stagedImage || (receiptAction || promotion)!=!!imageDigestText ||
        (receiptAction || promotion)!=!!imageReceipt || (verifyReceipt || promotion)!=!!receiptDigestText ||
        promotion!=!!destinationImage || promotion!=!!promotionIntent || intentRequired!=!!intentDigestText ||
        catalogAction!=!!destinationMap || catalogAction!=!!catalogPreviewFile ||
        catalogStep!=!!catalogPreviewDigestText || catalogStep!=!!approvedCatalogText ||
        (reading || registrationStep || revoking)!=!!catalogWitnessText ||
        reading!=!!read.table || reading!=!!readRow || reading!=!!read.field ||
        registrationStep!=!!registration.snapshot || registrationStep!=!!registration.snapshotDigest ||
        registrationStep!=!!registration.keyFile || registrationStep!=!!registration.query.path ||
        registrationStep!=!!registration.query.profile || registrationStep!=!!registration.query.organization ||
        registrationStep!=!!registration.query.storage || registrationStep!=!!registration.query.document ||
        (registration.action!=cmeCopyOwnerV2RegistrationPreview && !deletePreview && !deleteApply &&
            !renamePreflight && !renameApply)!=!!registrationDigestText ||
        (deletePreview || deleteApply || deleteRenamedPreview)!=!!registration.deleteIntent ||
        (deletePreview || deleteApply || deleteRenamedPreview)!=!!registration.deleteQuarantine ||
        deleteApply!=!!deleteIntentDigestText || deleteApply!=!!deleteCatalogText ||
        (registration.action==cmeCopyOwnerV2RegistrationDeleteQuarantine ||
            deleteRenamedQuarantine || deleteFinalize)!=!!deleteWitnessText ||
        deleteFinalize!=!!registration.deleteAuthorization || deleteFinalize!=!!registration.deleteCompletion ||
        (renamePreflight || renameApply)!=!!registration.newDocument || renamePreflight!=!!registration.renamePreflight ||
        (!!registration.renameSelector!=!!renamePreflightDigestText) ||
        (registration.renameSelector && !renamePreflight) ||
        (!!registration.renameIntent!=(renameApply || !!renameSelectorDigestText)) ||
        (renameSelectorDigestText && !registration.renameSelector) ||
        renameApply!=!!renameIntentDigestText || renameApply!=!!renameCatalogText ||
        (!!registration.renamedRead || prepareRenamedLive || deleteRenamedPreview ||
            cmeCopyOwnerRenamedDelete(registration.action))!=!!renamedWitnessText ||
        prepareRenamedLive!=!!registration.renamedRegistration ||
        completeRevocation!=!!revocationTokenText || completeRevocation!=!!revokedCatalogText) goto done;
    if (renamedWitnessText && cmeContextWitnessDecodeToken(renamedWitnessText,&registration.renamedWitness)) goto done;
    if (deleteWitnessText && cmeContextWitnessDecodeToken(deleteWitnessText,&registration.deleteWitness)) goto done;
    if (deleteApply)
    {
        if (cmeOfflineDecodeHex(deleteIntentDigestText,deleteIntentDigest,32) ||
            cmeOfflineDecodeHex(deleteCatalogText,bytes,40)) goto done;
        for (i=0;i<8;i++) registration.deleteSuccessor.revision=(registration.deleteSuccessor.revision<<8)|bytes[i];
        memcpy(registration.deleteSuccessor.digest,bytes+8,32);
        registration.approvedDeleteIntent=deleteIntentDigest;
    }
    if (renameApply)
    {
        if (cmeOfflineDecodeHex(renameIntentDigestText,renameIntentDigest,32) ||
            cmeOfflineDecodeHex(renameCatalogText,bytes,40)) goto done;
        for (i=0;i<8;i++) registration.renameSuccessor.revision=(registration.renameSuccessor.revision<<8)|bytes[i];
        memcpy(registration.renameSuccessor.digest,bytes+8,32);
        registration.approvedIntent=renameIntentDigest;
    }
    if (renamePreflightDigestText)
    {
        if (cmeOfflineDecodeHex(renamePreflightDigestText,renamePreflightDigest,32)) goto done;
        registration.approvedPreflight=renamePreflightDigest;
    }
    if (renameSelectorDigestText)
    {
        if (cmeOfflineDecodeHex(renameSelectorDigestText,renameSelectorDigest,32)) goto done;
        registration.approvedSelector=renameSelectorDigest;
    }
    if (completeRevocation)
    {
        if (cmeOfflineDecodeHex(revocationTokenText,revocationToken,32) ||
            cmeOfflineDecodeHex(revokedCatalogText,bytes,40)) goto done;
        for (i=0;i<8;i++) revocation.successor.revision=(revocation.successor.revision<<8)|bytes[i];
        memcpy(revocation.successor.digest,bytes+8,32);
        revocation.token=revocationToken;
    }
    if (registrationDigestText)
    {
        if (cmeOfflineDecodeHex(registrationDigestText,registrationDigest,32)) goto done;
        registration.approvedDigest=registrationDigest;
    }
    if (((receiptAction || promotion) && cmeOfflineDecodeHex(imageDigestText,imageDigest,32)) ||
        ((verifyReceipt || promotion) && cmeOfflineDecodeHex(receiptDigestText,receiptDigest,32)) ||
        (intentRequired && cmeOfflineDecodeHex(intentDigestText,intentDigest,32))) goto done;
    if (catalogStep)
    {
        if (cmeOfflineDecodeHex(catalogPreviewDigestText,catalogPreviewDigest,32) ||
            cmeOfflineDecodeHex(approvedCatalogText,bytes,40)) goto done;
        for (i=0;i<8;i++) approvedCatalog.revision=(approvedCatalog.revision<<8)|bytes[i];
        memcpy(approvedCatalog.digest,bytes+8,32);
    }
    if (catalogWitnessText)
    {
        if (cmeOfflineDecodeHex(catalogWitnessText,bytes,40)) goto done;
        for (i=0;i<8;i++) catalogWitness.revision=(catalogWitness.revision<<8)|bytes[i];
        memcpy(catalogWitness.digest,bytes+8,32);
        if (!catalogWitness.revision) goto done;
    }
    if (reading)
    {
        long long row;
        if (strspn(readRow,"0123456789")!=strlen(readRow)) goto done;
        errno=0;
        row=strtoll(readRow,NULL,10);
        if (errno || row<1 || row>INT64_MAX) goto done;
        read.row=row;
        read.passwordFile=targetPasswordFile;
    }
    publicationPrepare=!strcmp(action,"--prepare-publication");
    publication=publicationPrepare || installPrepare || !strcmp(action,"--publication-status");
    destination=publication || !strcmp(action,"--check-destination"); export=destination || !strcmp(action,"--check-export");
    registered=export || !strcmp(action,"--check-registration"); check=registered || !strcmp(action,"--check-candidate");
    if (!preview && !v2Step && !installRecovery && (check ? (approval.schema!=(publication ? 6 : (destination ? 5 : (export ? 4 : (registered ? 3 : 2)))) || !orgFile) :
        (approval.schema!=1 || orgFile))) goto done;
    if ((publication && !publicationPrepare) || installRecovery)
    { if (!publicationDigestText || cmeOfflineDecodeHex(publicationDigestText,publicationDigest,32)) goto done; }
    else if (publicationDigestText) goto done;
    if (((prepare || installInit || preview) ? digestText!=NULL : (!digestText || cmeOfflineDecodeHex(digestText,digest,32))) ||
        (advance ? (!approvedRegistry || cmeOfflineDecodeHex(approvedRegistry,approved,73)) : approvedRegistry!=NULL)) goto done;
    if (strlen(keyText)==65 && keyText[64]=='\n') keyText[64]=0;
    if (strlen(witnessText)==65 && witnessText[64]=='\n') witnessText[64]=0;
    if (cmeOfflineDecodeHex(keyText,key,32) || cmeOfflineDecodeHex(witnessText,witnessKey,32) || !CRYPTO_memcmp(key,witnessKey,32) ||
        cmeOfflineDecodeHex(token,bytes,40)) goto done;
    for (i=0;i<8;i++) retained.revision=(retained.revision<<8)|bytes[i];
    memcpy(retained.digest,bytes+8,32);
    if (currentWitnessText)
    {
        if (cmeOfflineDecodeHex(currentWitnessText,bytes,40)) goto done;
        for (i=0;i<8;i++) bindToken.revision=(bindToken.revision<<8)|bytes[i];
        memcpy(bindToken.digest,bytes+8,32);
    }
    if (cmeContextManagerOpen(approval.values[1],0,key,approval.deployment,approval.organization,&manager) ||
        cmeContextWitnessOpen(approval.values[12],0,witnessKey,approval.deployment,approval.organization,
            &approval.registry,&approval.catalog,&witness)) goto done;
    lookups=calloc(approval.count,sizeof(*lookups));
    if (!lookups) goto done;
    for (i=0;i<approval.count;i++) lookups[i]=approval.slots[i].lookup;
    if (preview)
    {
        result=cmeCopyOwnerPreviewV2(manager,witness,&retained,&approval,lookups,passwordFile,&parent);
        goto done;
    }
    if (stage)
    {
        result=cmeCopyOwnerStageV2(manager,witness,&retained,&bindToken,&approval,lookups,digest,
            passwordFile,targetPasswordFile,outputImage);
        goto done;
    }
    if (receiptAction)
    {
        cmeCopyOwnerV2ReceiptRequest request={stagedImage,imageReceipt,passwordFile,targetPasswordFile,
            imageDigest,verifyReceipt ? receiptDigest : NULL};
        result=cmeCopyOwnerReceiptV2(manager,witness,&retained,&bindToken,&approval,lookups,digest,&request);
        goto done;
    }
    if (promotion)
    {
        cmeCopyOwnerV2PromotionRequest request={stagedImage,destinationImage,imageReceipt,promotionIntent,
            imageDigest,receiptDigest,intentRequired ? intentDigest : NULL,destinationMap,catalogPreviewFile};
        if (catalogStep)
        {
            cmeContextCopyV2CatalogPins pins={destinationMap,intentDigest,catalogPreviewDigest,&bindToken,&approvedCatalog};
            if (registrationStep)
            {
                /* Keep legacy metadata crypto diagnostics out of the registration response. */
                int fd=dup(STDOUT_FILENO);
                if (fd<0 || !(output=fdopen(fd,"w"))) { if (fd>=0) close(fd); goto done; }
                fd=dup(STDERR_FILENO);
                if (fd<0 || !(diagnostics=fdopen(fd,"w"))) { if (fd>=0) close(fd); goto done; }
                if (fflush(NULL) || !freopen("/dev/null","w",stdout) || !freopen("/dev/null","w",stderr)) goto done;
            }
            result=cmeCopyOwnerCatalogV2(manager,witness,&retained,&approval,lookups,digest,&request,&pins,catalogOperation,
                catalogWitnessText ? &catalogWitness : NULL,reading ? &read : NULL,registrationStep ? &registration : NULL,
                output,revoking ? &revocation : NULL);
        }
        else result=cmeCopyOwnerPromotionV2(manager,witness,&retained,&bindToken,&approval,lookups,digest,&request);
        goto done;
    }
    if (v2Step)
    {
        result=cmeCopyOwnerStepV2(manager,witness,&retained,&approval,lookups,digest,
            !strcmp(action,"--commit-v2"),advance ? approved : NULL,bind ? &bindToken : NULL);
        goto done;
    }
    if (installInit)
    {
        cmeContextMapAnchor published={0};
        if (cmeOfflineAbsent(&parent)) goto done;
        result=cmeContextWitnessReconcile(witness,&retained,&approval.registry,&approval.catalog,&recovery,&current);
        if (result) goto done;
        if (recovery!=cmeWitnessRecoveryCurrent) { result=2; goto done; }
        result=cmeContextManagerCopyInstallInit(manager,&approval.registry,&approval.catalog,&published);
        if (result) goto done;
        printf("state=install-initialized\ncatalog=");
        for (i=0;i<8;i++) bytes[i]=(unsigned char)(published.revision>>(56-8*i));
        memcpy(bytes+8,published.digest,32); cmeOwnerPrint(bytes,40);
        printf("\nwitness-state=advance-required\n");
        goto done;
    }
    if (installRecovery)
    {
        if (cmeCopyOwnerPublicationPaths(&approval,&parent,manifest,keyFile,witnessFile,manifest,&intentParent) ||
            cmeOfflineReadPrivate(approval.values[8],cmeContextCopyPlanMaxBytes,&planText,&length,cmeOfflineDurableBinaryFile) ||
            cmeOfflineReadPrivate(approval.values[26],cmeContextCopyPublicationMaxBytes,&intentText,&intentLength,cmeOfflineDurableBinaryFile)) goto done;
        result=cmeCopyOwnerInstall(manager,witness,&retained,&approval,action,currentRegistryText,currentCatalogText,
            digest,publicationDigest,(unsigned char *)planText,length,(unsigned char *)intentText,intentLength,lookups);
        goto done;
    }
    if (prepare)
    {
        result=cmeContextManagerCheckAnchors(manager,&approval.registry,&approval.catalog); if (result) goto done;
        result=cmeContextWitnessReconcile(witness,&retained,&approval.registry,&approval.catalog,&recovery,&current);
        if (result) goto done;
        if (recovery!=cmeWitnessRecoveryCurrent) { result=2; goto done; }
        result=cmeContextManagerCopyPlanPrepare(manager,approval.values[4],lookups,approval.count,
            &approval.registry,&approval.catalog,&prepared,&length,digest);
        if (result) goto done;
        planText=(char *)prepared; prepared=NULL;
    }
    else if (cmeOfflineReadPrivate(approval.values[8],cmeContextCopyPlanMaxBytes,&planText,&length,cmeOfflineDurableBinaryFile)) goto done;
    result=1;
    if (cmeContextManagerCopyPlanMatch(manager,(unsigned char *)planText,length,digest,&approval.registry,
        &approval.catalog,approval.values[4],lookups,approval.count)) goto done;
    result=cmeContextManagerCopyPlanStatus(manager,(unsigned char *)planText,length,digest,&approval.registry,
        &approval.catalog,&state,&copy,&next);
    if (result) goto done;
    if (!check) cmeContextMapFree(&copy);
    result=cmeContextWitnessReconcile(witness,&retained,state==1 ? &approval.registry : &next,
        &approval.catalog,&recovery,&current);
    if (result) goto done;
    if (state==1 && recovery!=cmeWitnessRecoveryCurrent) { result=2; goto done; }
    if (state==2 && recovery==cmeWitnessRecoveryAdvanceRequired)
    { result=cmeContextWitnessCheck(witness,&approval.registry,&approval.catalog); if (result) goto done; }
    if (publication && (state!=2 || recovery!=cmeWitnessRecoveryCurrent)) { result=2; goto done; }
    if (publication && cmeContextWitnessCheck(witness,&next,&approval.catalog)) { result=2; goto done; }
    if (check)
    {
        cmeContextAnchor currentRegistry=state==1 ? approval.registry : next;
        result=1;
        if (cmeCopyOwnerCandidatePaths(&approval,&parent,manifest,keyFile,witnessFile,orgFile) ||
            cmeOwnerFile(orgFile,257,&orgText)) goto done;
        if (orgText[strlen(orgText)-1]=='\n') orgText[strlen(orgText)-1]=0;
        if (!*orgText || strlen(orgText)>256) goto done;
        output=fdopen(dup(STDOUT_FILENO),"w"); diagnostics=fdopen(dup(STDERR_FILENO),"w");
        if (!output || !diagnostics || fflush(NULL) || !freopen("/dev/null","w",stdout) || !freopen("/dev/null","w",stderr)) goto done;
        result=cmeContextManagerMapRead(manager,approval.values[4],&currentRegistry,&approval.catalog,&source);
        if (result) goto done;
        result=cmeContextManagerMapBind(manager,approval.values[4],&currentRegistry,&approval.catalog,&binding);
        if (result) goto done;
        if (state==2)
        {
            result=cmeContextManagerBind(manager,copy->resource,copy->role,copy->slots,copy->count,&currentRegistry,&destinationBinding);
            if (result) goto done;
        }
        result=1;
#if OPENSSL_VERSION_NUMBER < 0x10100000L
        OpenSSL_add_all_algorithms();
#else
        OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG | OPENSSL_INIT_ADD_ALL_CIPHERS | OPENSSL_INIT_ADD_ALL_DIGESTS,NULL);
#endif
        if (cmeCopyOwnerPreflight(&approval,source,copy,orgText)) goto done;
        result=cmeContextBindingCheck(manager,binding); if (result) goto done;
        if (destinationBinding) { result=cmeContextBindingCheck(manager,destinationBinding); if (result) goto done; }
        result=cmeContextWitnessReconcile(witness,&retained,&currentRegistry,&approval.catalog,&recovery,&current);
        if (result) goto done;
        if (state==1 && recovery!=cmeWitnessRecoveryCurrent) { result=2; goto done; }
        if (state==2 && recovery==cmeWitnessRecoveryAdvanceRequired)
        { result=cmeContextWitnessCheck(witness,&approval.registry,&approval.catalog); if (result) goto done; }
        if (publication)
        {
            result=1;
            if (recovery!=cmeWitnessRecoveryCurrent) { result=2; goto done; }
            if (cmeCopyOwnerPublicationPaths(&approval,&parent,manifest,keyFile,witnessFile,orgFile,&intentParent) ||
                cmeCopyOwnerRequestDigest(&approval,requestDigest)) goto done;
            if (publicationPrepare)
            {
                result=cmeContextManagerCopyPublicationPrepare(manager,(unsigned char *)planText,length,digest,
                    &approval.registry,&approval.catalog,requestDigest,approval.values[27],&intent,&intentLength,publicationDigest);
                if (result) goto done;
                result=cmeContextWitnessCheck(witness,&next,&approval.catalog); if (result) goto done;
                result=cmeOwnerSave(&intentParent,approval.values[26],intent,intentLength); if (result) goto done;
                intentText=(char *)intent; intent=NULL;
            }
            else if (cmeOfflineReadPrivate(approval.values[26],cmeContextCopyPublicationMaxBytes,&intentText,&intentLength,cmeOfflineDurableBinaryFile)) goto done;
            result=cmeContextManagerCopyPublicationMatch(manager,(unsigned char *)planText,length,digest,
                &approval.registry,&approval.catalog,requestDigest,approval.values[27],
                (unsigned char *)intentText,intentLength,publicationDigest);
            if (result) goto done;
            result=cmeContextWitnessCheck(witness,&next,&approval.catalog); if (result) goto done;
            if (installPrepare)
            {
                cmeContextMapAnchor published={0};
                cmeContextCopyArtifacts artifacts={0};
                artifacts.sourcePath=approval.values[13]; artifacts.stagedPath=approval.values[14];
                artifacts.resourcesPath=approval.values[19]; artifacts.stagedResourcesPath=approval.values[22];
                memcpy(artifacts.columnDigest,approval.source,32);
                memcpy(artifacts.resourcesDigest,approval.resourcesSource,32);
                memcpy(artifacts.stagedResourcesDigest,approval.resourcesTarget,32);
                result=cmeContextManagerCopyInstallPrepare(manager,(unsigned char *)planText,length,digest,
                    &approval.registry,&approval.catalog,requestDigest,approval.values[27],
                    (unsigned char *)intentText,intentLength,publicationDigest,&artifacts,&published);
                if (result) goto done;
                fprintf(output,"state=install-prepared\ncontext-authentication=absent\ncatalog=");
                for (i=0;i<8;i++) bytes[i]=(unsigned char)(published.revision>>(56-8*i));
                memcpy(bytes+8,published.digest,32); cmeOwnerWriteHex(output,bytes,40);
                fprintf(output,"\nwitness-state=advance-required\n");
                goto done;
            }
            fprintf(output,"state=%s\npublication=disabled\ncontext-authentication=absent\nplan-digest=",
                publicationPrepare ? "publication-prepared" : "publication-current");
            cmeOwnerWriteHex(output,digest,32); fprintf(output,"\npublication-plan-digest=");
            cmeOwnerWriteHex(output,publicationDigest,32); fprintf(output,"\nrequest-digest=");
            cmeOwnerWriteHex(output,requestDigest,32); fputc('\n',output);
            goto done;
        }
        fprintf(output,"state=%s\npublication=disabled\ninventory=complete-columnfile-cells\ncontext-authentication=absent\nplan-digest=",
            destination ? "verified-legacy-destination" : (export ? "verified-legacy-export" :
                (registered ? "verified-legacy-registration" : "verified-legacy-candidate")));
        cmeOwnerWriteHex(output,digest,32); fputc('\n',output);
        if (registered)
        {
            fprintf(output,"registration=selected-source-columnfile\nresources-digest=");
            cmeOwnerWriteHex(output,approval.resourcesSource,32); fputc('\n',output);
        }
        if (export) fprintf(output,"export-inventory=complete-registered-payloads\npayload-authentication=registered-file-macs\n");
        if (destination)
        {
            fprintf(output,"destination-registration=verified-add-only-copy\ndestination-resources-digest=");
            cmeOwnerWriteHex(output,approval.resourcesTarget,32); fputc('\n',output);
        }
        goto done;
    }
    if (prepare)
    {
        if (state!=1) { result=2; goto done; }
        result=cmeOwnerSave(&parent,approval.values[8],(unsigned char *)planText,length); if (result) goto done;
    }
    else if (!strcmp(action,"--commit") || advance)
    {
        if (advance)
        {
            cmeCopyOwnerRegistry(&next,bytes);
            if (state!=2 || CRYPTO_memcmp(bytes,approved,73)) { result=1; goto done; }
        }
        result=cmeContextWitnessCopyCommit(manager,witness,&retained,(unsigned char *)planText,length,digest,
            &approval.registry,&approval.catalog,&copy,&next);
        if (result) goto done;
        state=2;
        result=cmeContextWitnessReconcile(witness,&retained,&next,&approval.catalog,&recovery,&current);
        if (result) goto done;
        if (advance && recovery==cmeWitnessRecoveryAdvanceRequired)
        {
            result=cmeContextManagerCheckAnchors(manager,&next,&approval.catalog); if (result) goto done;
            result=cmeContextWitnessAdvance(witness,&retained,&next,&approval.catalog,&current); if (result) goto done;
            recovery=cmeWitnessRecoveryCurrent;
        }
    }
    printf("state=%s\nplan-digest=",prepare ? "prepared" : (advance ? "witness-advanced" : (state==1 ? "ready" : "committed")));
    cmeOwnerPrint(digest,32); cmeCopyOwnerRegistry(&next,bytes);
    printf("\nregistry="); cmeOwnerPrint(bytes,73);
    for (i=0;i<8;i++) bytes[i]=(unsigned char)(approval.catalog.revision>>(56-8*i));
    memcpy(bytes+8,approval.catalog.digest,32); printf("\ncatalog="); cmeOwnerPrint(bytes,40);
    printf("\nwitness-state=%s\n",recovery==cmeWitnessRecoveryAdvanceRequired ? "advance-required" :
        (recovery==cmeWitnessRecoveryAlreadyAdvanced ? "already-advanced" : "current"));
    if (advance)
    {
        for (i=0;i<8;i++) bytes[i]=(unsigned char)(current.revision>>(56-8*i));
        memcpy(bytes+8,current.digest,32); printf("witness-token="); cmeOwnerPrint(bytes,40); putchar('\n');
    }
    result=0;
done:
    if (result) fprintf(diagnostics ? diagnostics : stderr,"context-copy-plan: %s; retain existing plans, never reset blindly\n",
        result==2 ? "stale approval; reconcile owner pins" : (result==3 ? "V2 provider or image support is unavailable" :
            "invalid approval or unavailable state"));
    if (keyText) { OPENSSL_cleanse(keyText,strlen(keyText)); free(keyText); }
    if (witnessText) { OPENSSL_cleanse(witnessText,strlen(witnessText)); free(witnessText); }
    if (orgText) { OPENSSL_cleanse(orgText,strlen(orgText)); free(orgText); }
    OPENSSL_cleanse(key,sizeof(key)); OPENSSL_cleanse(witnessKey,sizeof(witnessKey));
    free(body); free(planText); free(prepared); free(lookups); free(intent); free(intentText);
    cmeOfflineClose(&parent); cmeOfflineClose(&intentParent);
    cmeOwnerFree(&approval); cmeContextMapFree(&copy);
    cmeContextMapFree(&source); cmeContextBindingFree(&binding); cmeContextBindingFree(&destinationBinding);
    if (output) fclose(output);
    if (diagnostics) fclose(diagnostics);
    cmeContextWitnessClose(&witness); cmeContextManagerClose(&manager); return(result);
}

static int cmeOwnerOutside(const char *export, const char *path)
{
    size_t length=strlen(export);
    return(strncmp(export,path,length) || (path[length] && path[length]!='/'));
}

static int cmeOwnerPaths(const cmeOwnerApproval *approval, const char *manifest, const char *key)
{
    char export[PATH_MAX],canonical[PATH_MAX],*slash;
    const char *paths[]={approval->values[1],approval->values[8],manifest,key};
    size_t i;
    if (*approval->values[7]!='/' || strlen(approval->values[7])>=sizeof(export)) return(1);
    strcpy(export,approval->values[7]); slash=strrchr(export,'/');
    if (!slash || slash==export || !slash[1]) return(1);
    *slash=0;
    if (!realpath(export,canonical) || strcmp(export,canonical)) return(1);
    for (i=0;i<4;i++) if (!cmeOwnerOutside(export,paths[i])) return(1);
    /* Manager and staged paths must also be canonical, including a missing staged basename. */
    if (!realpath(paths[0],canonical) || strcmp(paths[0],canonical)) return(1);
    {
        cmeOfflineArtifact parent={.file=-1,.directory=-1};
        int result=cmeOfflineOpen(paths[1],0,&parent);
        cmeOfflineClose(&parent); return(result);
    }
}

static int cmeOwnerSameSlot(const cmeContextSlot *a, const cmeContextSlot *b)
{
    return(!strcmp(a->lookup,b->lookup) && !strcmp(a->table,b->table) && !strcmp(a->field,b->field));
}

static int cmeOwnerWitnessPaths(const cmeOwnerApproval *approval, const char *manifest, const char *keyFile, const char *witnessKey)
{
    char canonical[PATH_MAX],export[PATH_MAX],staging[PATH_MAX],*slash;
    struct stat managerDirectory,witnessDirectory,stagedDirectory;
    const char *directory=approval->values[12];
    if (!directory || !witnessKey || !realpath(directory,canonical) || strcmp(directory,canonical) ||
        !cmeOwnerOutside(approval->values[1],directory) || !cmeOwnerOutside(directory,approval->values[1]) ||
        !cmeOwnerOutside(directory,keyFile) || !cmeOwnerOutside(directory,witnessKey) || !cmeOwnerOutside(directory,manifest) ||
        !cmeOwnerOutside(approval->values[1],keyFile) || !cmeOwnerOutside(approval->values[1],witnessKey) ||
        lstat(directory,&witnessDirectory) || lstat(approval->values[1],&managerDirectory) ||
        (witnessDirectory.st_dev==managerDirectory.st_dev && witnessDirectory.st_ino==managerDirectory.st_ino)) return(1);
    strcpy(staging,approval->values[8]); slash=strrchr(staging,'/');
    if (!slash || slash==staging) return(1);
    *slash=0;
    if (!cmeOwnerOutside(directory,staging) || !cmeOwnerOutside(staging,directory) || lstat(staging,&stagedDirectory) ||
        (witnessDirectory.st_dev==stagedDirectory.st_dev && witnessDirectory.st_ino==stagedDirectory.st_ino)) return(1);
    strcpy(export,approval->values[7]); slash=strrchr(export,'/');
    if (!slash || slash==export) return(1);
    *slash=0;
    return(!cmeOwnerOutside(export,directory) || !cmeOwnerOutside(directory,export) || !cmeOwnerOutside(export,witnessKey));
}

static int cmeOwnerReceipt(const cmeOwnerApproval *approval, const cmeContextShuffle *shuffle)
{
    size_t i,j;
    if (strcmp(approval->values[7],shuffle->activePath) || strcmp(approval->values[8],shuffle->stagedPath) ||
        memcmp(approval->source,shuffle->sourceDigest,32) || memcmp(approval->target,shuffle->targetDigest,32) ||
        approval->count!=shuffle->target->count) return(1);
    for (i=0;i<shuffle->target->count;i++)
    {
        size_t matches=0;
        for (j=0;j<approval->count;j++)
            if (cmeOwnerSameSlot(&approval->slots[j],&shuffle->target->slots[i]) &&
                approval->slots[j].row==shuffle->target->slots[i].row) matches++;
        if (matches!=1) return(1);
    }
    return(0);
}

static int cmeOwnerCell(sqlite3_stmt *a, sqlite3_stmt *b, int column)
{
    int type=sqlite3_column_type(a,column);
    if (type!=sqlite3_column_type(b,column)) return(1);
    if (type==SQLITE_NULL) return(0);
    if (type==SQLITE_INTEGER) return(sqlite3_column_int64(a,column)!=sqlite3_column_int64(b,column));
    if (type==SQLITE_FLOAT)
    {
        double left=sqlite3_column_double(a,column),right=sqlite3_column_double(b,column);
        return(memcmp(&left,&right,sizeof(left))!=0);
    }
    {
        int length=sqlite3_column_bytes(a,column);
        const void *left=sqlite3_column_blob(a,column),*right=sqlite3_column_blob(b,column);
        return(length!=sqlite3_column_bytes(b,column) || (length && (!left || !right || memcmp(left,right,(size_t)length))));
    }
}

static int cmeOwnerBudget(void *context)
{
    unsigned int *remaining=context;
    if (!*remaining) return(1);
    --*remaining; return(0);
}

/* Compare all rows/columns by authenticated source slots, never candidate labels.
   Only integer primary-key relocation is allowed; salts, tags and rowOrder stay unchanged. */
static int cmeOwnerPermutation(const cmeOwnerApproval *approval, const cmeContextMap *source)
{
    cmeOfflineArtifact active={.file=-1,.directory=-1},staged={.file=-1,.directory=-1};
    sqlite3 *a=NULL,*b=NULL;
    sqlite3_stmt *left=NULL,*right=NULL;
    size_t i,j,k,rows[2]={0,0};
    unsigned int leftBudget=20000,rightBudget=20000;
    int result=1,table,column;
    if (cmeOfflineOpen(approval->values[7],1,&active) || cmeOfflineOpen(approval->values[8],1,&staged) ||
        memcmp(active.digest,approval->source,32) || memcmp(staged.digest,approval->target,32) ||
        source->count!=approval->count || sqlite3_open_v2(approval->values[7],&a,SQLITE_OPEN_READONLY|SQLITE_OPEN_NOFOLLOW,NULL)!=SQLITE_OK ||
        sqlite3_open_v2(approval->values[8],&b,SQLITE_OPEN_READONLY|SQLITE_OPEN_NOFOLLOW,NULL)!=SQLITE_OK) goto done;
    sqlite3_limit(a,SQLITE_LIMIT_LENGTH,cmeContextRegistryMaxBytes);
    sqlite3_limit(b,SQLITE_LIMIT_LENGTH,cmeContextRegistryMaxBytes);
    sqlite3_limit(a,SQLITE_LIMIT_SQL_LENGTH,65536); sqlite3_limit(b,SQLITE_LIMIT_SQL_LENGTH,65536);
    sqlite3_progress_handler(a,1000,cmeOwnerBudget,&leftBudget);
    sqlite3_progress_handler(b,1000,cmeOwnerBudget,&rightBudget);
    if (sqlite3_exec(a,"PRAGMA trusted_schema=OFF",NULL,NULL,NULL)!=SQLITE_OK ||
        sqlite3_exec(b,"PRAGMA trusted_schema=OFF",NULL,NULL,NULL)!=SQLITE_OK || cmeAdminSchema(a) || cmeAdminSchema(b)) goto done;
    for (table=0;table<2;table++)
    {
        const char *name=table ? "meta" : "data";
        if (sqlite3_prepare_v2(a,"SELECT sql FROM sqlite_master WHERE name=?1",-1,&left,NULL)!=SQLITE_OK ||
            sqlite3_prepare_v2(b,"SELECT sql FROM sqlite_master WHERE name=?1",-1,&right,NULL)!=SQLITE_OK ||
            sqlite3_bind_text(left,1,name,-1,SQLITE_STATIC)!=SQLITE_OK || sqlite3_bind_text(right,1,name,-1,SQLITE_STATIC)!=SQLITE_OK ||
            sqlite3_step(left)!=SQLITE_ROW || sqlite3_step(right)!=SQLITE_ROW || cmeOwnerCell(left,right,0)) goto done;
        sqlite3_finalize(left); left=NULL; sqlite3_finalize(right); right=NULL;
        if (sqlite3_prepare_v2(a,"PRAGMA integrity_check",-1,&left,NULL)!=SQLITE_OK ||
            sqlite3_prepare_v2(b,"PRAGMA integrity_check",-1,&right,NULL)!=SQLITE_OK ||
            sqlite3_step(left)!=SQLITE_ROW || sqlite3_step(right)!=SQLITE_ROW ||
            strcmp((const char *)sqlite3_column_text(left,0),"ok") || strcmp((const char *)sqlite3_column_text(right,0),"ok") ||
            sqlite3_step(left)!=SQLITE_DONE || sqlite3_step(right)!=SQLITE_DONE) goto done;
        sqlite3_finalize(left); left=NULL; sqlite3_finalize(right); right=NULL;
        if (sqlite3_prepare_v2(a,table ? "SELECT * FROM meta WHERE id=?1" : "SELECT * FROM data WHERE id=?1",-1,&left,NULL)!=SQLITE_OK ||
            sqlite3_prepare_v2(b,table ? "SELECT * FROM meta WHERE id=?1" : "SELECT * FROM data WHERE id=?1",-1,&right,NULL)!=SQLITE_OK) goto done;
        for (i=0;i<source->count;i++)
        {
            const cmeContextSlot *slot=&source->slots[i];
            if (strcmp(slot->table,name)) continue;
            for (j=0;j<approval->count;j++) if (cmeOwnerSameSlot(slot,&approval->slots[j])) break;
            if (j==approval->count || sqlite3_bind_int64(left,1,slot->row)!=SQLITE_OK ||
                sqlite3_bind_int64(right,1,approval->slots[j].row)!=SQLITE_OK ||
                sqlite3_step(left)!=SQLITE_ROW || sqlite3_step(right)!=SQLITE_ROW) goto done;
            for (column=1;column<sqlite3_column_count(left);column++) if (cmeOwnerCell(left,right,column)) goto done;
            for (column=1;column<sqlite3_column_count(left);column++)
                if (!strcmp(slot->field,sqlite3_column_name(left,column))) break;
            if (column==sqlite3_column_count(left) || sqlite3_step(left)!=SQLITE_DONE || sqlite3_step(right)!=SQLITE_DONE ||
                sqlite3_reset(left)!=SQLITE_OK || sqlite3_reset(right)!=SQLITE_OK) goto done;
            for (k=0;k<i;k++) if (!strcmp(source->slots[k].table,name) && source->slots[k].row==slot->row) break;
            if (k==i) rows[table]++;
        }
        sqlite3_finalize(left); left=NULL; sqlite3_finalize(right); right=NULL;
        if (sqlite3_prepare_v2(a,table ? "SELECT count(*) FROM meta" : "SELECT count(*) FROM data",-1,&left,NULL)!=SQLITE_OK ||
            sqlite3_prepare_v2(b,table ? "SELECT count(*) FROM meta" : "SELECT count(*) FROM data",-1,&right,NULL)!=SQLITE_OK ||
            sqlite3_step(left)!=SQLITE_ROW || sqlite3_step(right)!=SQLITE_ROW ||
            sqlite3_column_int64(left,0)!=(sqlite3_int64)rows[table] || sqlite3_column_int64(right,0)!=(sqlite3_int64)rows[table]) goto done;
        sqlite3_finalize(left); left=NULL; sqlite3_finalize(right); right=NULL;
    }
    for (i=0;i<source->count;i++) if (strcmp(source->slots[i].table,"data") && strcmp(source->slots[i].table,"meta")) goto done;
    if (sqlite3_close(a)!=SQLITE_OK) goto done;
    a=NULL;
    if (sqlite3_close(b)!=SQLITE_OK) goto done;
    b=NULL;
    if (cmeOfflineVerify(&active) || cmeOfflineVerify(&staged)) goto done;
    result=0;
done:
    sqlite3_finalize(left); sqlite3_finalize(right); sqlite3_close(a); sqlite3_close(b);
    cmeOfflineClose(&active); cmeOfflineClose(&staged); return(result);
}

static int cmeOwnerRegisteredPaths(const cmeOwnerApproval *approval, const char *manifest,
                                   const char *managerKey, const char *witnessKey, const char *orgKey)
{
    char export[PATH_MAX],staging[PATH_MAX],expected[PATH_MAX],*slash;
    const char *controls[]={manifest,managerKey,witnessKey,orgKey};
    size_t i;
    strcpy(export,approval->values[7]); slash=strrchr(export,'/'); if (!slash) return(1); *slash=0;
    strcpy(staging,approval->values[8]); slash=strrchr(staging,'/'); if (!slash) return(1); *slash=0;
    if (snprintf(expected,sizeof(expected),"%s/ResourcesDB",export)>=(int)sizeof(expected) ||
        strcmp(expected,approval->values[13]) ||
        snprintf(expected,sizeof(expected),"%s/ResourcesDB",staging)>=(int)sizeof(expected) ||
        strcmp(expected,approval->values[14]) || !cmeOwnerOutside(export,staging) || !cmeOwnerOutside(staging,export)) return(1);
    for (i=0;i<4;i++)
        if (!controls[i] || !cmeOwnerOutside(export,controls[i]) || !cmeOwnerOutside(staging,controls[i]) ||
            !cmeOwnerOutside(approval->values[1],controls[i]) || !cmeOwnerOutside(approval->values[12],controls[i])) return(1);
    return(0);
}

static int cmeOwnerRegisteredDecode(const char *value, const char *saltText, const char *key,
                                    const char *profile, int prefixed, char **plain)
{
    char *salt=NULL,*tag=NULL,*decoded=NULL;
    unsigned char *frame=NULL;
    int written=0,size=0,frameLength=0,result=1;
    *plain=NULL;
    if (!value || !saltText || !(salt=strdup(saltText)) || strlen(salt)!=32 || strspn(salt,"0123456789abcdefABCDEF")!=32) goto done;
    if (prefixed)
    {
        if (strlen(value)<=64 || cmeHMACByteString((const unsigned char *)value+64,(unsigned char **)&tag,strlen(value+64),
            &written,cmeDefaultMACAlg,&salt,key) || written!=64 || CRYPTO_memcmp(value,tag,64)) goto done;
        value+=64;
    }
    if (cmeB64ToStr((unsigned char *)value,&frame,strlen(value),&frameLength) || !frame) goto done;
    if (!strcmp(profile,cmeHerraduraKExProfileHSKENLA1AEAD256))
    {
        if (frameLength<9 || memcmp(frame,cmeHerraduraKExFrameMagic,8) ||
            frame[8]!=cmeHerraduraKExProfileIdHSKENLA1AEAD256) goto done;
    }
    else if (frameLength>=7 && !memcmp(frame,"CDSEHKX",7)) goto done;
    if (cmeUnprotectByteString(value,&decoded,profile,&salt,key,&size,strlen(value)) || size<32 ||
        memchr(decoded,0,size) || strspn(decoded,"0123456789abcdefABCDEF")<32 || !(*plain=strdup(decoded+32))) goto done;
    result=0;
done:
    if (decoded) OPENSSL_cleanse(decoded,size>0 ? size : 1);
    free(frame); free(decoded); free(salt); free(tag); return(result);
}

static int cmeOwnerRegisteredValue(sqlite3_stmt *stmt, int column, const char *key,
                                   const char *profile, char **plain)
{
    char *value=cmeOwnerText(stmt,column,cmeContextRegistryMaxBytes),*salt=cmeOwnerText(stmt,3,32);
    int result=cmeOwnerRegisteredDecode(value,salt,key,profile,1,plain);
    free(value); free(salt); return(result);
}

static int cmeOwnerRegisteredColumn(sqlite3 *db, const char *key, const char *profile)
{
    static const char *attributes[]={"name","protect","shuffle","MAC","sign","MACProtected","signProtected"};
    const char *queries[]={"SELECT salt,attribute,attributeData,userId,orgId FROM meta ORDER BY id",
        "SELECT salt,value,userId,orgId,rowOrder FROM data ORDER BY id"};
    unsigned char seen[7]={0},orders[cmeContextRegistryMaxEntries]={0};
    sqlite3_stmt *stmt=NULL;
    char *salt=NULL,*value=NULL,*plain[4]={0};
    size_t rows=0;
    int table,column,result=1,step,i;
    if (cmeAdminSchema(db)) return(1);
    for (table=0;table<2;table++)
    {
        if (sqlite3_prepare_v2(db,queries[table],-1,&stmt,NULL)!=SQLITE_OK) goto done;
        while ((step=sqlite3_step(stmt))==SQLITE_ROW)
        {
            salt=cmeOwnerText(stmt,0,32);
            if (!salt) goto done;
            for (column=1;column<=4;column++)
            {
                value=cmeOwnerText(stmt,column,cmeContextRegistryMaxBytes);
                if (!value) goto done;
                if (table && column==4 && !seen[2]) plain[column-1]=strdup(value);
                else if (cmeOwnerRegisteredDecode(value,salt,key,profile,0,&plain[column-1])) goto done;
                if (!plain[column-1]) goto done;
                free(value); value=NULL;
            }
            if (!table)
            {
                for (i=0;i<7;i++) if (!strcmp(plain[0],attributes[i])) break;
                if (i==7 || seen[i]++) goto done;
                if ((i==1 || i==2) && strcmp(plain[1],profile)) goto done;
                if (i>=3 && strcmp(plain[1],cmeDefaultMACAlg)) goto done;
            }
            else
            {
                char *end=NULL;
                unsigned long long order;
                errno=0; order=strtoull(plain[3],&end,10);
                if (!*plain[3] || strspn(plain[3],"0123456789")!=strlen(plain[3]) || errno || !end || *end ||
                    !order || order>cmeContextRegistryMaxEntries || orders[order-1]++ || ++rows>cmeContextRegistryMaxEntries) goto done;
            }
            for (i=0;i<4;i++) { OPENSSL_cleanse(plain[i],strlen(plain[i])); free(plain[i]); plain[i]=NULL; }
            free(salt); salt=NULL;
        }
        if (step!=SQLITE_DONE) goto done;
        sqlite3_finalize(stmt); stmt=NULL;
        if (!table && !seen[1]) goto done;
    }
    for (i=0;i<(int)rows;i++) if (!orders[i]) goto done;
    if (cmeVerifyMemSecureDBIntegrity(db,key,profile,0)) goto done;
    result=0;
done:
    for (i=0;i<4;i++) if (plain[i]) { OPENSSL_cleanse(plain[i],strlen(plain[i])); free(plain[i]); }
    free(salt); free(value); sqlite3_finalize(stmt); return(result);
}

/* Coverage is every identity-bearing cell, not merely one handle per row.
   Salt, integer IDs and integrity/helper columns are checked by legacy schema/
   crypto verification; they are not independently allocated cell identities. */
static int cmeCopyOwnerInventory(sqlite3 *db, const cmeContextMap *source, const cmeContextMap *destination)
{
    static const char *tables[]={"data","meta"};
    static const char *fields[2][4]={{"value","userId","orgId","rowOrder"},
                                   {"attribute","attributeData","userId","orgId"}};
    sqlite3_stmt *stmt=NULL;
    size_t table,field,i,cells=0;
    int result=1,step;
    if (!source->active || source->blocked || source->role!=4 || source->count!=destination->count) return(1);
    for (i=0;i<source->count;i++)
        if (strcmp(source->slots[i].table,destination->slots[i].table) ||
            source->slots[i].row!=destination->slots[i].row || strcmp(source->slots[i].field,destination->slots[i].field)) return(1);
    for (table=0;table<2;table++)
    {
        if (sqlite3_prepare_v2(db,table ? "SELECT id FROM meta ORDER BY id" : "SELECT id FROM data ORDER BY id",
            -1,&stmt,NULL)!=SQLITE_OK) goto done;
        while ((step=sqlite3_step(stmt))==SQLITE_ROW)
        {
            int64_t row=sqlite3_column_int64(stmt,0);
            if (sqlite3_column_type(stmt,0)!=SQLITE_INTEGER || row<1) goto done;
            for (field=0;field<4;field++)
            {
                size_t matches=0;
                if (++cells>cmeContextRegistryMaxEntries) goto done;
                for (i=0;i<source->count;i++)
                    if (!strcmp(source->slots[i].table,tables[table]) && source->slots[i].row==row &&
                        !strcmp(source->slots[i].field,fields[table][field])) matches++;
                if (matches!=1) goto done;
            }
        }
        if (step!=SQLITE_DONE) goto done;
        sqlite3_finalize(stmt); stmt=NULL;
    }
    if (cells && cells==source->count) result=0;
done:
    sqlite3_finalize(stmt); return(result);
}

static int cmeCopyOwnerPreflight(const cmeOwnerApproval *approval, const cmeContextMap *source,
    const cmeContextMap *destination, const char *key)
{
    cmeOfflineArtifact files[4];
    const char *paths[]={approval->values[13],approval->values[14]};
    sqlite3 *db[4]={NULL,NULL,NULL,NULL};
    sqlite3_stmt *stmt=NULL;
    unsigned int budgets[4]={20000,20000,20000,20000};
    cmeCryptoProfile profile;
    char savedProfile[64];
    int i,j,result=1,count=approval->schema>=5 ? 4 : (approval->schema>=3 ? 3 : 2);
    strcpy(savedProfile,cmeDefaultEncAlg);
    for (i=0;i<4;i++) { memset(&files[i],0,sizeof(files[i])); files[i].file=-1; files[i].directory=-1; }
    if ((strcmp(approval->values[18],"aes-256-gcm") && strcmp(approval->values[18],"aes-256-cbc")) ||
        cmeGetCryptoProfile(&profile,approval->values[18]) || !profile.implemented || !profile.allowedAsDefault ||
        CRYPTO_memcmp(approval->source,approval->target,32)) goto done;
    strcpy(cmeDefaultEncAlg,approval->values[18]);
    for (i=0;i<2;i++)
    {
        if (cmeOfflineOpen(paths[i],1,&files[i]) || CRYPTO_memcmp(files[i].digest,approval->source,32) ||
            sqlite3_open_v2(paths[i],&db[i],SQLITE_OPEN_READONLY|SQLITE_OPEN_NOFOLLOW,NULL)!=SQLITE_OK) goto done;
        sqlite3_limit(db[i],SQLITE_LIMIT_LENGTH,cmeContextRegistryMaxBytes);
        sqlite3_limit(db[i],SQLITE_LIMIT_SQL_LENGTH,65536);
        sqlite3_progress_handler(db[i],1000,cmeOwnerBudget,&budgets[i]);
        if (sqlite3_exec(db[i],"PRAGMA trusted_schema=OFF; BEGIN",NULL,NULL,NULL)!=SQLITE_OK ||
            sqlite3_prepare_v2(db[i],"SELECT 1 FROM pragma_table_list WHERE schema='main' AND type IN ('virtual','shadow')",
                -1,&stmt,NULL)!=SQLITE_OK || sqlite3_step(stmt)!=SQLITE_DONE) goto done;
        sqlite3_finalize(stmt); stmt=NULL;
        if (sqlite3_prepare_v2(db[i],"PRAGMA integrity_check",-1,&stmt,NULL)!=SQLITE_OK || sqlite3_step(stmt)!=SQLITE_ROW ||
            !sqlite3_column_text(stmt,0) || strcmp((const char *)sqlite3_column_text(stmt,0),"ok") || sqlite3_step(stmt)!=SQLITE_DONE) goto done;
        sqlite3_finalize(stmt); stmt=NULL;
        if (cmeOwnerRegisteredColumn(db[i],key,approval->values[18]) || cmeCopyOwnerInventory(db[i],source,destination)) goto done;
    }
    if ((files[0].status.st_dev==files[1].status.st_dev && files[0].status.st_ino==files[1].status.st_ino) ||
        (files[0].parent.st_dev==files[1].parent.st_dev && files[0].parent.st_ino==files[1].parent.st_ino)) goto done;
    if (count>=3)
    {
        if (cmeOfflineOpen(approval->values[19],1,&files[2]) || CRYPTO_memcmp(files[2].digest,approval->resourcesSource,32) ||
            sqlite3_open_v2(approval->values[19],&db[2],SQLITE_OPEN_READONLY|SQLITE_OPEN_NOFOLLOW,NULL)!=SQLITE_OK) goto done;
        sqlite3_limit(db[2],SQLITE_LIMIT_LENGTH,cmeContextRegistryMaxBytes);
        sqlite3_limit(db[2],SQLITE_LIMIT_SQL_LENGTH,65536);
        sqlite3_progress_handler(db[2],1000,cmeOwnerBudget,&budgets[2]);
        if (sqlite3_exec(db[2],"PRAGMA trusted_schema=OFF; BEGIN",NULL,NULL,NULL)!=SQLITE_OK ||
            cmeCopyOwnerRegistration(db[2],approval,&files[0],key) ||
            (approval->schema>=4 && cmeCopyOwnerExport(db[2],approval,&files[2],key))) goto done;
    }
    if (count==4)
    {
        if (cmeOfflineOpen(approval->values[22],1,&files[3]) || CRYPTO_memcmp(files[3].digest,approval->resourcesTarget,32) ||
            sqlite3_open_v2(approval->values[22],&db[3],SQLITE_OPEN_READONLY|SQLITE_OPEN_NOFOLLOW,NULL)!=SQLITE_OK) goto done;
        sqlite3_limit(db[3],SQLITE_LIMIT_LENGTH,cmeContextRegistryMaxBytes);
        sqlite3_limit(db[3],SQLITE_LIMIT_SQL_LENGTH,65536);
        sqlite3_progress_handler(db[3],1000,cmeOwnerBudget,&budgets[3]);
        if (sqlite3_exec(db[3],"PRAGMA trusted_schema=OFF; BEGIN",NULL,NULL,NULL)!=SQLITE_OK ||
            cmeCopyOwnerDestination(db[2],db[3],approval,&files[1],key)) goto done;
    }
    for (i=0;i<count;i++) for (j=0;j<i;j++)
        if (files[i].status.st_dev==files[j].status.st_dev && files[i].status.st_ino==files[j].status.st_ino) goto done;
    for (i=0;i<count;i++)
    {
        if (sqlite3_exec(db[i],"COMMIT",NULL,NULL,NULL)!=SQLITE_OK || sqlite3_close(db[i])!=SQLITE_OK) goto done;
        db[i]=NULL;
        if (cmeOfflineVerify(&files[i])) goto done;
    }
    result=0;
done:
    strcpy(cmeDefaultEncAlg,savedProfile); sqlite3_finalize(stmt);
    for (i=0;i<4;i++) { sqlite3_close(db[i]); cmeOfflineClose(&files[i]); }
    return(result);
}

static int cmeOwnerRegisteredMAC(const cmeOfflineArtifact *artifact, const char *saltText,
                                 const char *key, const char *stored)
{
    char *bytes=NULL,*salt=NULL,*tag=NULL;
    off_t offset=0;
    int result=1,written=0;
    if (!(bytes=malloc((size_t)artifact->status.st_size)) || !(salt=strdup(saltText))) goto done;
    while (offset<artifact->status.st_size)
    {
        ssize_t got=pread(artifact->file,bytes+offset,(size_t)(artifact->status.st_size-offset),offset);
        if (got<0 && errno==EINTR) continue;
        if (got<=0) goto done;
        offset+=got;
    }
    if (cmeHMACByteString((const unsigned char *)bytes,(unsigned char **)&tag,(int)offset,&written,
        cmeDefaultMACAlg,&salt,key) || written!=64 || strlen(stored)!=64 || CRYPTO_memcmp(tag,stored,64) ||
        cmeOfflineVerify(artifact)) goto done;
    result=0;
done:
    free(bytes); free(salt); free(tag); return(result);
}

static int cmeOwnerRegisteredRow(sqlite3 *db, const cmeOwnerApproval *approval,
                                 const cmeOfflineArtifact *column, const char *key, const char *columnPath)
{
    static const char *names[]={"id","userId","orgId","salt","resourceInfo","columnFile","type","documentId",
        "storageId","orgResourceId","partMAC","totalParts","partId","lastModified","columnId",
        "documentIdLookup","storageIdLookup","orgResourceIdLookup"};
    static const int identity[]={7,8,9,14};
    sqlite3_stmt *stmt=NULL;
    char *plain[18]={0},*lookup=NULL;
    int result=1,i;
    if (sqlite3_prepare_v2(db,"SELECT * FROM documents WHERE id=?1",-1,&stmt,NULL)!=SQLITE_OK ||
        sqlite3_bind_int64(stmt,1,approval->documentRow)!=SQLITE_OK || sqlite3_column_count(stmt)!=18) goto done;
    for (i=0;i<18;i++) if (strcmp(sqlite3_column_name(stmt,i),names[i])) goto done;
    if (sqlite3_step(stmt)!=SQLITE_ROW || sqlite3_column_type(stmt,0)!=SQLITE_INTEGER ||
        sqlite3_column_int64(stmt,0)!=approval->documentRow) goto done;
    for (i=1;i<15;i++) if (i!=3 && cmeOwnerRegisteredValue(stmt,i,key,approval->values[18],&plain[i])) goto done;
    if (strcmp(plain[5],strrchr(columnPath,'/')+1) || strcmp(plain[6],"file.csv") ||
        strcmp(plain[11],"1") || strcmp(plain[12],"1")) goto done;
    for (i=0;i<4;i++) if (strcmp(plain[identity[i]],approval->registration[i])) goto done;
    for (i=0;i<3;i++)
    {
        char *stored=cmeOwnerText(stmt,15+i,64);
        int bad=!stored || cmeGetProtectDBLookupValue(names[7+i],plain[7+i],key,&lookup) ||
            strlen(stored)!=64 || !lookup || strlen(lookup)!=64 || CRYPTO_memcmp(stored,lookup,64);
        free(stored); free(lookup); lookup=NULL;
        if (bad) goto done;
    }
    plain[3]=cmeOwnerText(stmt,3,32);
    if (!plain[3] || cmeOwnerRegisteredMAC(column,plain[3],key,plain[10]) || sqlite3_step(stmt)!=SQLITE_DONE) goto done;
    result=0;
done:
    for (i=0;i<18;i++) if (plain[i]) { OPENSSL_cleanse(plain[i],strlen(plain[i])); free(plain[i]); }
    free(lookup); sqlite3_finalize(stmt); return(result);
}

/* Every logical ResourcesDB cell remains exact except the selected encrypted
   partMAC. Whole-file hashes additionally pin physical bytes, including free pages. */
static int cmeOwnerRegisteredMetadata(sqlite3 *a, sqlite3 *b, const cmeOwnerApproval *approval,
                                      const char *key, const char *columnPath)
{
    static const char *tables[]={"documents","users","organizations","storage","filterWhitelist","filterBlacklist","schema_meta"};
    sqlite3_stmt *left=NULL,*right=NULL;
    char *query=NULL,*value=NULL,*storage=NULL,*organization=NULL,*type=NULL;
    size_t table,rows=0,selected=0,matches=0;
    int result=1,sa,sb,column;
    for (table=0;table<2;table++)
    {
        sqlite3 *db=table ? b : a;
        if (cmeCheckInternalDBSchema(db,"ResourcesDB",0) || sqlite3_prepare_v2(db,
            "SELECT 1 FROM sqlite_master WHERE type NOT IN ('table','index') OR "
            "tbl_name NOT IN ('documents','users','organizations','storage','filterWhitelist','filterBlacklist','schema_meta') "
            "UNION ALL SELECT 1 FROM pragma_table_list WHERE schema='main' AND type IN ('virtual','shadow')",
            -1,&left,NULL)!=SQLITE_OK || sqlite3_step(left)!=SQLITE_DONE) goto done;
        sqlite3_finalize(left); left=NULL;
        if (sqlite3_prepare_v2(db,"PRAGMA integrity_check",-1,&left,NULL)!=SQLITE_OK || sqlite3_step(left)!=SQLITE_ROW ||
            strcmp((const char *)sqlite3_column_text(left,0),"ok") || sqlite3_step(left)!=SQLITE_DONE) goto done;
        sqlite3_finalize(left); left=NULL;
    }
    for (table=0;table<8;table++)
    {
        query=table==7 ? sqlite3_mprintf("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY name COLLATE BINARY") :
            sqlite3_mprintf("SELECT * FROM \"%w\" ORDER BY %s",tables[table],table==6 ? "key COLLATE BINARY" : "id");
        if (!query || sqlite3_prepare_v2(a,query,-1,&left,NULL)!=SQLITE_OK ||
            sqlite3_prepare_v2(b,query,-1,&right,NULL)!=SQLITE_OK || sqlite3_column_count(left)!=sqlite3_column_count(right)) goto done;
        if (sqlite3_column_count(left)!=(table==0 ? 18 : (table==2 ? 8 : (table==6 ? 2 : (table==7 ? 4 : 12))))) goto done;
        sqlite3_free(query); query=NULL;
        for (column=0;column<sqlite3_column_count(left);column++)
            if (strcmp(sqlite3_column_name(left,column),sqlite3_column_name(right,column))) goto done;
        while ((sa=sqlite3_step(left))==SQLITE_ROW)
        {
            sb=sqlite3_step(right);
            if (sb!=SQLITE_ROW || ++rows>cmeContextRegistryMaxEntries) goto done;
            if (table<6 && (sqlite3_column_type(left,0)!=SQLITE_INTEGER || sqlite3_column_int64(left,0)<1)) goto done;
            for (column=0;column<sqlite3_column_count(left);column++)
                if ((table || column!=10 || sqlite3_column_int64(left,0)!=approval->documentRow) && cmeOwnerCell(left,right,column)) goto done;
            if (table==6)
            {
                const char *name=(const char *)sqlite3_column_text(left,0),*text=(const char *)sqlite3_column_text(left,1),*expected=NULL;
                char version[24];
                snprintf(version,sizeof(version),"%d",cmeInternalDBSchemaVersion);
                if (!name || !text || sqlite3_column_type(left,0)!=SQLITE_TEXT || sqlite3_column_type(left,1)!=SQLITE_TEXT ||
                    strlen(name)!=(size_t)sqlite3_column_bytes(left,0) || strlen(text)!=(size_t)sqlite3_column_bytes(left,1)) goto done;
                if (!strcmp(name,"schemaClass")) expected="ResourcesDB";
                else if (!strcmp(name,"schemaVersion")) expected=version;
                else if (!strcmp(name,"definitionsVersion")) expected=cmeInternalDBDefinitionsVersion;
                else if (!strcmp(name,"migrationState")) expected="complete";
                if (!expected || strcmp(text,expected)) goto done;
            }
            if (!table)
            {
                if (sqlite3_column_int64(left,0)==approval->documentRow) selected++;
                if (cmeOwnerRegisteredValue(left,5,key,approval->values[18],&value)) goto done;
                if (!strcmp(value,strrchr(columnPath,'/')+1) && sqlite3_column_int64(left,0)!=approval->documentRow) goto done;
                OPENSSL_cleanse(value,strlen(value)); free(value); value=NULL;
            }
        }
        if (sa!=SQLITE_DONE || sqlite3_step(right)!=SQLITE_DONE) goto done;
        sqlite3_finalize(left); left=NULL; sqlite3_finalize(right); right=NULL;
    }
    if (selected!=1 || sqlite3_prepare_v2(a,"SELECT * FROM storage",-1,&left,NULL)!=SQLITE_OK ||
        sqlite3_column_count(left)!=12) goto done;
    while ((sa=sqlite3_step(left))==SQLITE_ROW)
    {
        if (cmeOwnerRegisteredValue(left,7,key,approval->values[18],&storage) ||
            cmeOwnerRegisteredValue(left,11,key,approval->values[18],&organization)) goto done;
        if (!strcmp(storage,approval->registration[1]) && !strcmp(organization,approval->registration[2]))
        {
            if (++matches!=1 || cmeOwnerRegisteredValue(left,6,key,approval->values[18],&type) || strcmp(type,"local")) goto done;
            free(type); type=NULL;
        }
        OPENSSL_cleanse(storage,strlen(storage)); free(storage); storage=NULL;
        OPENSSL_cleanse(organization,strlen(organization)); free(organization); organization=NULL;
    }
    if (sa==SQLITE_DONE && matches==1) result=0;
done:
    if (value) { OPENSSL_cleanse(value,strlen(value)); free(value); }
    if (storage) { OPENSSL_cleanse(storage,strlen(storage)); free(storage); }
    if (organization) { OPENSSL_cleanse(organization,strlen(organization)); free(organization); }
    free(type); sqlite3_free(query); sqlite3_finalize(left); sqlite3_finalize(right); return(result);
}

/* Source association only: same-handle comparison reuses the bounded schema,
   duplicate-filename and unique-local-storage checks without inventing a target
   ResourcesDB. Selected selectors/partMAC are authenticated separately. */
static int cmeCopyOwnerRegistration(sqlite3 *db, const cmeOwnerApproval *approval,
    const cmeOfflineArtifact *column, const char *key)
{
    static const int identity[]={7,8,9,14};
    sqlite3_stmt *stmt=NULL;
    char *plain[4]={0},*path=NULL;
    size_t i,rows=0,matches=0;
    int result=1,step;
    if (cmeOwnerRegisteredMetadata(db,db,approval,key,approval->values[13]) ||
        cmeOwnerRegisteredRow(db,approval,column,key,approval->values[13]) ||
        sqlite3_prepare_v2(db,"SELECT * FROM documents ORDER BY id",-1,&stmt,NULL)!=SQLITE_OK) goto done;
    while ((step=sqlite3_step(stmt))==SQLITE_ROW)
    {
        int same=1;
        if (++rows>cmeContextRegistryMaxEntries) goto done;
        for (i=0;i<4;i++)
        {
            if (cmeOwnerRegisteredValue(stmt,identity[i],key,approval->values[18],&plain[i])) goto done;
            if (strcmp(plain[i],approval->registration[i])) same=0;
        }
        if (same && sqlite3_column_int64(stmt,0)!=approval->documentRow) goto done;
        for (i=0;i<4;i++) { OPENSSL_cleanse(plain[i],strlen(plain[i])); free(plain[i]); plain[i]=NULL; }
    }
    if (step!=SQLITE_DONE) goto done;
    sqlite3_finalize(stmt); stmt=NULL;
    if (sqlite3_prepare_v2(db,"SELECT * FROM storage ORDER BY id",-1,&stmt,NULL)!=SQLITE_OK) goto done;
    rows=0;
    while ((step=sqlite3_step(stmt))==SQLITE_ROW)
    {
        if (++rows>cmeContextRegistryMaxEntries ||
            cmeOwnerRegisteredValue(stmt,7,key,approval->values[18],&plain[0]) ||
            cmeOwnerRegisteredValue(stmt,11,key,approval->values[18],&plain[1])) goto done;
        if (!strcmp(plain[0],approval->registration[1]) && !strcmp(plain[1],approval->registration[2]))
        {
            if (++matches!=1 || cmeOwnerRegisteredValue(stmt,8,key,approval->values[18],&path) ||
                strcmp(path,approval->values[21])) goto done;
            OPENSSL_cleanse(path,strlen(path)); free(path); path=NULL;
        }
        for (i=0;i<2;i++) { OPENSSL_cleanse(plain[i],strlen(plain[i])); free(plain[i]); plain[i]=NULL; }
    }
    if (step==SQLITE_DONE && matches==1) result=0;
done:
    for (i=0;i<4;i++) if (plain[i]) { OPENSSL_cleanse(plain[i],strlen(plain[i])); free(plain[i]); }
    if (path) { OPENSSL_cleanse(path,strlen(path)); free(path); }
    sqlite3_finalize(stmt); return(result);
}

/* The staged ResourcesDB must preserve all logical cells/schema and add exactly
   the independently approved row. It is never installed by this verifier. */
static int cmeCopyOwnerDestination(sqlite3 *source, sqlite3 *destination,
    const cmeOwnerApproval *approval, const cmeOfflineArtifact *column, const char *key)
{
    static const char *tables[]={"documents","users","organizations","storage","filterWhitelist","filterBlacklist","schema_meta"};
    static const int preserved[]={1,2,4,6,8,9,11,12,13,14};
    cmeOwnerApproval projected=*approval;
    sqlite3_stmt *left=NULL,*right=NULL;
    char *query=NULL,*value=NULL,*a=NULL,*b=NULL;
    size_t table,rows=0,i;
    int result=1,step,field;
    projected.documentRow=approval->destinationRow;
    for (i=0;i<4;i++) projected.registration[i]=approval->destinationRegistration[i];
    projected.values[13]=approval->values[14]; projected.values[19]=approval->values[22];
    projected.values[21]=approval->values[25];
    if (cmeCopyOwnerRegistration(destination,&projected,column,key)) goto done;
    for (table=0;table<8;table++)
    {
        query=table==7 ? sqlite3_mprintf("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY name COLLATE BINARY") :
            sqlite3_mprintf("SELECT * FROM \"%w\" ORDER BY %s",tables[table],table==6 ? "key COLLATE BINARY" : "id");
        if (!query || sqlite3_prepare_v2(source,query,-1,&left,NULL)!=SQLITE_OK) goto done;
        if (!table)
        {
            sqlite3_free(query);
            query=sqlite3_mprintf("SELECT * FROM documents WHERE id!=?1 ORDER BY id");
        }
        if (!query || sqlite3_prepare_v2(destination,query,-1,&right,NULL)!=SQLITE_OK ||
            (!table && sqlite3_bind_int64(right,1,approval->destinationRow)!=SQLITE_OK) ||
            sqlite3_column_count(left)!=sqlite3_column_count(right)) goto done;
        sqlite3_free(query); query=NULL;
        for (field=0;field<sqlite3_column_count(left);field++)
            if (strcmp(sqlite3_column_name(left,field),sqlite3_column_name(right,field))) goto done;
        while ((step=sqlite3_step(left))==SQLITE_ROW)
        {
            if (++rows>cmeContextRegistryMaxEntries || sqlite3_step(right)!=SQLITE_ROW) goto done;
            for (field=0;field<sqlite3_column_count(left);field++) if (cmeOwnerCell(left,right,field)) goto done;
            if (!table)
            {
                if (sqlite3_column_int64(left,0)==approval->destinationRow ||
                    cmeOwnerRegisteredValue(left,7,key,approval->values[18],&value) ||
                    !strcmp(value,approval->destinationRegistration[0])) goto done;
                OPENSSL_cleanse(value,strlen(value)); free(value); value=NULL;
            }
        }
        if (step!=SQLITE_DONE || sqlite3_step(right)!=SQLITE_DONE) goto done;
        sqlite3_finalize(left); left=NULL; sqlite3_finalize(right); right=NULL;
    }
    if (sqlite3_prepare_v2(source,"SELECT * FROM documents WHERE id=?1",-1,&left,NULL)!=SQLITE_OK ||
        sqlite3_prepare_v2(destination,"SELECT * FROM documents WHERE id=?1",-1,&right,NULL)!=SQLITE_OK ||
        sqlite3_bind_int64(left,1,approval->documentRow)!=SQLITE_OK ||
        sqlite3_bind_int64(right,1,approval->destinationRow)!=SQLITE_OK ||
        sqlite3_step(left)!=SQLITE_ROW || sqlite3_step(right)!=SQLITE_ROW) goto done;
    for (i=0;i<sizeof(preserved)/sizeof(*preserved);i++)
    {
        if (cmeOwnerRegisteredValue(left,preserved[i],key,approval->values[18],&a) ||
            cmeOwnerRegisteredValue(right,preserved[i],key,approval->values[18],&b) || strcmp(a,b)) goto done;
        OPENSSL_cleanse(a,strlen(a)); free(a); a=NULL;
        OPENSSL_cleanse(b,strlen(b)); free(b); b=NULL;
    }
    if (sqlite3_step(left)==SQLITE_DONE && sqlite3_step(right)==SQLITE_DONE) result=0;
done:
    if (value) { OPENSSL_cleanse(value,strlen(value)); free(value); }
    if (a) { OPENSSL_cleanse(a,strlen(a)); free(a); }
    if (b) { OPENSSL_cleanse(b,strlen(b)); free(b); }
    sqlite3_free(query); sqlite3_finalize(left); sqlite3_finalize(right); return(result);
}

/* Enumerate twice against authenticated names. Never interpret a registered name
   as a path, or follow a protected historical storage accessPath. */
static int cmeCopyOwnerExportNames(sqlite3 *inventory, const char *root, size_t expected)
{
    DIR *directory=opendir(root);
    struct dirent *entry;
    sqlite3_stmt *stmt=NULL;
    size_t count=0;
    int result=1;
    if (!directory || sqlite3_prepare_v2(inventory,
        "SELECT 1 FROM parts WHERE name=?1 UNION ALL SELECT 1 WHERE ?1 IN ('ResourcesDB','RolesDB','LogsDB')",
        -1,&stmt,NULL)!=SQLITE_OK) goto done;
    for (;;)
    {
        errno=0; entry=readdir(directory);
        if (!entry) { if (errno) goto done; break; }
        if (!strcmp(entry->d_name,".") || !strcmp(entry->d_name,"..")) continue;
        if (++count>expected || sqlite3_bind_text(stmt,1,entry->d_name,-1,SQLITE_TRANSIENT)!=SQLITE_OK ||
            sqlite3_step(stmt)!=SQLITE_ROW || sqlite3_step(stmt)!=SQLITE_DONE || sqlite3_reset(stmt)!=SQLITE_OK) goto done;
    }
    if (count==expected) result=0;
done:
    sqlite3_finalize(stmt); if (directory) closedir(directory); return(result);
}

static int cmeCopyOwnerExport(sqlite3 *db, const cmeOwnerApproval *approval,
    const cmeOfflineArtifact *resources, const char *key)
{
    static const int fields[]={5,7,8,9,6,14,11,12};
    static const char *lookupNames[]={"documentId","storageId","orgResourceId"};
    static const char *internal[]={"RolesDB","LogsDB"};
    sqlite3 *inventory=NULL;
    sqlite3_stmt *read=NULL,*insert=NULL,*check=NULL;
    cmeOfflineArtifact *artifacts=NULL,current={.file=-1,.directory=-1};
    char *plain[15]={0},*lookup=NULL,path[PATH_MAX];
    struct stat directory;
    size_t count=0,rows=0,i,j;
    unsigned int budget=20000;
    int result=1,step;
    artifacts=calloc(cmeContextRegistryMaxEntries+2,sizeof(*artifacts));
    if (!artifacts || sqlite3_open(":memory:",&inventory)!=SQLITE_OK) goto done;
    sqlite3_limit(inventory,SQLITE_LIMIT_LENGTH,cmeContextRegistryMaxBytes);
    sqlite3_progress_handler(inventory,1000,cmeOwnerBudget,&budget);
    if (sqlite3_exec(inventory,"PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;"
        "CREATE TABLE parts(name TEXT PRIMARY KEY,doc TEXT,storage TEXT,org TEXT,type TEXT,col TEXT,total INTEGER,part INTEGER);"
        "CREATE TABLE stores(storage TEXT,org TEXT,PRIMARY KEY(storage,org));",NULL,NULL,NULL)!=SQLITE_OK ||
        sqlite3_prepare_v2(db,"SELECT * FROM documents ORDER BY id",-1,&read,NULL)!=SQLITE_OK ||
        sqlite3_prepare_v2(inventory,"INSERT INTO parts VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",-1,&insert,NULL)!=SQLITE_OK) goto done;
    while ((step=sqlite3_step(read))==SQLITE_ROW)
    {
        if (++rows>cmeContextRegistryMaxEntries) goto done;
        for (i=1;i<15;i++)
            if (i!=3 && cmeOwnerRegisteredValue(read,(int)i,key,approval->values[18],&plain[i])) goto done;
        plain[3]=cmeOwnerText(read,3,32);
        if (!plain[3] || !*plain[5] || strlen(plain[5])>NAME_MAX || strchr(plain[5],'/') ||
            !strcmp(plain[5],".") || !strcmp(plain[5],"..") || !strcmp(plain[5],"ResourcesDB") ||
            !strcmp(plain[5],"RolesDB") || !strcmp(plain[5],"LogsDB")) goto done;
        for (i=6;i<=9;i++) if (!*plain[i] || strlen(plain[i])>128) goto done;
        if (!*plain[14] || strlen(plain[14])>128) goto done;
        for (i=11;i<=12;i++)
        {
            char *end=NULL;
            unsigned long value;
            errno=0; value=strtoul(plain[i],&end,10);
            if (!*plain[i] || strspn(plain[i],"0123456789")!=strlen(plain[i]) || errno || !end || *end ||
                !value || value>cmeContextRegistryMaxEntries) goto done;
        }
        for (i=0;i<3;i++)
        {
            char *stored=cmeOwnerText(read,15+(int)i,64);
            int bad=!stored || cmeGetProtectDBLookupValue(lookupNames[i],plain[7+i],key,&lookup) ||
                !lookup || strlen(stored)!=64 || strlen(lookup)!=64 || CRYPTO_memcmp(stored,lookup,64);
            free(stored); free(lookup); lookup=NULL;
            if (bad) goto done;
        }
        for (i=0;i<8;i++)
            if (sqlite3_bind_text(insert,(int)i+1,plain[fields[i]],-1,SQLITE_TRANSIENT)!=SQLITE_OK) goto done;
        if (sqlite3_step(insert)!=SQLITE_DONE || sqlite3_reset(insert)!=SQLITE_OK ||
            snprintf(path,sizeof(path),"%s/%s",approval->values[7],plain[5])>=(int)sizeof(path) ||
            cmeOfflineOpenPayload(path,&current) || cmeOwnerRegisteredMAC(&current,plain[3],key,plain[10])) goto done;
        /* Retain bounded metadata, not thousands of open descriptors. The final
           pass rechecks every entry through the held export directory. */
        artifacts[count++]=current; cmeOfflineClose(&current);
        for (i=1;i<15;i++) if (plain[i]) { OPENSSL_cleanse(plain[i],strlen(plain[i])); free(plain[i]); plain[i]=NULL; }
    }
    if (step!=SQLITE_DONE || !rows) goto done;
    sqlite3_finalize(read); read=NULL; sqlite3_finalize(insert); insert=NULL;
    if (sqlite3_prepare_v2(db,"SELECT * FROM storage ORDER BY id",-1,&read,NULL)!=SQLITE_OK ||
        sqlite3_prepare_v2(inventory,"INSERT INTO stores VALUES(?1,?2)",-1,&insert,NULL)!=SQLITE_OK) goto done;
    rows=0;
    while ((step=sqlite3_step(read))==SQLITE_ROW)
    {
        if (++rows>cmeContextRegistryMaxEntries) goto done;
        for (i=6;i<=11;i++) if ((i<=8 || i==11) &&
            cmeOwnerRegisteredValue(read,(int)i,key,approval->values[18],&plain[i])) goto done;
        if (strcmp(plain[6],"local") || strcmp(plain[8],approval->values[21]) ||
            !*plain[7] || strlen(plain[7])>128 || !*plain[11] || strlen(plain[11])>128 ||
            sqlite3_bind_text(insert,1,plain[7],-1,SQLITE_TRANSIENT)!=SQLITE_OK ||
            sqlite3_bind_text(insert,2,plain[11],-1,SQLITE_TRANSIENT)!=SQLITE_OK ||
            sqlite3_step(insert)!=SQLITE_DONE || sqlite3_reset(insert)!=SQLITE_OK) goto done;
        for (i=6;i<=11;i++) if (plain[i]) { OPENSSL_cleanse(plain[i],strlen(plain[i])); free(plain[i]); plain[i]=NULL; }
    }
    if (step!=SQLITE_DONE || sqlite3_prepare_v2(inventory,
        "SELECT 1 FROM parts p WHERE part>total OR NOT EXISTS (SELECT 1 FROM stores s WHERE s.storage=p.storage AND s.org=p.org) "
        "UNION ALL SELECT 1 FROM parts GROUP BY doc,storage,org,type,col "
        "HAVING count(*)!=max(total) OR count(DISTINCT part)!=count(*) OR min(total)!=max(total)",
        -1,&check,NULL)!=SQLITE_OK || sqlite3_step(check)!=SQLITE_DONE) goto done;
    for (i=0;i<2;i++)
    {
        if (snprintf(path,sizeof(path),"%s/%s",approval->values[7],internal[i])>=(int)sizeof(path) ||
            cmeOfflineOpen(path,1,&current)) goto done;
        artifacts[count++]=current; cmeOfflineClose(&current);
    }
    if (cmeCopyOwnerExportNames(inventory,approval->values[7],count+1)) goto done;
    for (i=0;i<count;i++)
    {
        artifacts[i].file=-1; artifacts[i].directory=resources->directory;
        j=cmeOfflineVerify(&artifacts[i]); artifacts[i].directory=-1;
        if (j) goto done;
    }
    if (cmeCopyOwnerExportNames(inventory,approval->values[7],count+1) ||
        fstat(resources->directory,&directory) ||
        directory.st_mtim.tv_sec!=resources->parent.st_mtim.tv_sec || directory.st_mtim.tv_nsec!=resources->parent.st_mtim.tv_nsec ||
        directory.st_ctim.tv_sec!=resources->parent.st_ctim.tv_sec || directory.st_ctim.tv_nsec!=resources->parent.st_ctim.tv_nsec ||
        lstat(approval->values[7],&directory) || directory.st_dev!=resources->parent.st_dev ||
        directory.st_ino!=resources->parent.st_ino || directory.st_uid!=geteuid() || (directory.st_mode&07777)!=0700) goto done;
    result=0;
done:
    for (i=0;i<15;i++) if (plain[i]) { OPENSSL_cleanse(plain[i],strlen(plain[i])); free(plain[i]); }
    free(lookup); free(artifacts); cmeOfflineClose(&current);
    sqlite3_finalize(read); sqlite3_finalize(insert); sqlite3_finalize(check); sqlite3_close(inventory); return(result);
}

static int cmeOwnerRegisteredVerify(const cmeOwnerApproval *approval, const char *key)
{
    const char *paths[]={approval->values[7],approval->values[8],approval->values[13],approval->values[14]};
    const unsigned char *pins[]={approval->source,approval->target,approval->resourcesSource,approval->resourcesTarget};
    cmeOfflineArtifact files[4];
    sqlite3 *db[4]={NULL,NULL,NULL,NULL};
    unsigned int budgets[4]={20000,20000,20000,20000};
    cmeCryptoProfile profile;
    char savedProfile[64];
    int i,j,result=1;
    for (i=0;i<4;i++) { memset(&files[i],0,sizeof(files[i])); files[i].file=-1; files[i].directory=-1; }
    strcpy(savedProfile,cmeDefaultEncAlg);
    if ((strcmp(approval->values[18],"aes-256-gcm") && strcmp(approval->values[18],"aes-256-cbc") &&
        strcmp(approval->values[18],cmeHerraduraKExProfileHSKENLA1AEAD256)) ||
        cmeGetCryptoProfile(&profile,approval->values[18]) || !profile.implemented || !profile.allowedAsDefault ||
        strlen(approval->values[18])>=sizeof(savedProfile)) goto done;
    strcpy(cmeDefaultEncAlg,approval->values[18]);
    for (i=0;i<4;i++)
    {
        if (cmeOfflineOpen(paths[i],1,&files[i]) || memcmp(files[i].digest,pins[i],32) ||
            sqlite3_open_v2(paths[i],&db[i],SQLITE_OPEN_READONLY|SQLITE_OPEN_NOFOLLOW,NULL)!=SQLITE_OK) goto done;
        sqlite3_limit(db[i],SQLITE_LIMIT_LENGTH,cmeContextRegistryMaxBytes);
        sqlite3_limit(db[i],SQLITE_LIMIT_SQL_LENGTH,65536);
        sqlite3_progress_handler(db[i],1000,cmeOwnerBudget,&budgets[i]);
        if (sqlite3_exec(db[i],"PRAGMA trusted_schema=OFF; BEGIN",NULL,NULL,NULL)!=SQLITE_OK) goto done;
    }
    if (files[0].parent.st_dev==files[1].parent.st_dev && files[0].parent.st_ino==files[1].parent.st_ino) goto done;
    for (i=0;i<4;i++) for (j=0;j<i;j++)
        if (files[i].status.st_dev==files[j].status.st_dev && files[i].status.st_ino==files[j].status.st_ino) goto done;
    if (cmeOwnerRegisteredColumn(db[0],key,approval->values[18]) ||
        cmeOwnerRegisteredColumn(db[1],key,approval->values[18]) ||
        cmeOwnerRegisteredRow(db[2],approval,&files[0],key,approval->values[7]) ||
        cmeOwnerRegisteredRow(db[3],approval,&files[1],key,approval->values[7]) ||
        cmeOwnerRegisteredMetadata(db[2],db[3],approval,key,approval->values[7])) goto done;
    for (i=0;i<4;i++)
        if (sqlite3_exec(db[i],"COMMIT",NULL,NULL,NULL)!=SQLITE_OK || cmeOfflineVerify(&files[i])) goto done;
    result=0;
done:
    strcpy(cmeDefaultEncAlg,savedProfile);
    for (i=0;i<4;i++) { sqlite3_close(db[i]); cmeOfflineClose(&files[i]); }
    return(result);
}

/* Bind selectors/profile independently of reapproved manager and witness pins.
   Length-prefixed UTF-8 bytes prevent JSON spelling/order and delimiter aliases. */
static int cmeOwnerRegisteredPair(const cmeOwnerApproval *approval, cmeContextShufflePair *pair)
{
    static const unsigned char domain[]="CDSE-REGISTERED-SHUFFLE-v1";
    EVP_MD_CTX *hash=EVP_MD_CTX_new();
    unsigned char bytes[8];
    unsigned int written;
    int i,result=1;
    pair->activePath=approval->values[13]; pair->stagedPath=approval->values[14];
    memcpy(pair->sourceDigest,approval->resourcesSource,32); memcpy(pair->targetDigest,approval->resourcesTarget,32);
    if (!hash || !EVP_DigestInit_ex(hash,EVP_sha256(),NULL) ||
        !EVP_DigestUpdate(hash,domain,sizeof(domain))) goto done;
    for (i=0;i<8;i++) bytes[i]=(unsigned char)((uint64_t)approval->documentRow>>(56-8*i));
    if (!EVP_DigestUpdate(hash,bytes,8)) goto done;
    for (i=0;i<5;i++)
    {
        const char *value=i==4 ? approval->values[18] : approval->registration[i];
        size_t length=strlen(value);
        if (!length || length>65535) goto done;
        bytes[0]=(unsigned char)(length>>8); bytes[1]=(unsigned char)length;
        if (!EVP_DigestUpdate(hash,bytes,2) || !EVP_DigestUpdate(hash,value,length)) goto done;
    }
    if (EVP_DigestFinal_ex(hash,pair->selectionDigest,&written) && written==32) result=0;
done:
    EVP_MD_CTX_free(hash); return(result);
}

static int cmeOwnerRegisteredReceipt(const cmeOwnerApproval *approval, const cmeContextShufflePair *pair,
                                     const cmeContextShuffle *shuffle)
{
    return(!shuffle->pair || cmeOwnerReceipt(approval,shuffle) ||
        strcmp(pair->activePath,shuffle->pair->activePath) || strcmp(pair->stagedPath,shuffle->pair->stagedPath) ||
        CRYPTO_memcmp(pair->sourceDigest,shuffle->pair->sourceDigest,32) ||
        CRYPTO_memcmp(pair->targetDigest,shuffle->pair->targetDigest,32) ||
        CRYPTO_memcmp(pair->selectionDigest,shuffle->pair->selectionDigest,32));
}

static void cmeOwnerRegisteredOutput(FILE *output, const char *action, const cmeContextShuffle *shuffle,
                                     const cmeContextMapAnchor *catalog, const unsigned char job[32])
{
    unsigned char revision[8];
    int i;
    fprintf(output,"state=%s\n",!strcmp(action,"--status") ?
        (shuffle->state==1 ? "prepared" : (shuffle->state==2 ? "completed" : "aborted")) : action+2);
    if (!strcmp(action,"--prepare") || !strcmp(action,"--status"))
    {
        fprintf(output,"job="); cmeOwnerWriteHex(output,job,32); fputc('\n',output);
    }
    for (i=0;i<8;i++) revision[i]=(unsigned char)(catalog->revision>>(56-8*i));
    fprintf(output,"catalog="); cmeOwnerWriteHex(output,revision,8);
    cmeOwnerWriteHex(output,catalog->digest,32); fputc('\n',output);
}

static int cmeOwnerCheckpointSame(const cmeContextWitnessAnchor *left, const cmeContextWitnessAnchor *right)
{
    return(left->revision==right->revision && !CRYPTO_memcmp(left->digest,right->digest,sizeof(left->digest)));
}

static int cmeOwnerReplaceCustody(const char *path, cmeOfflineArtifact *file,
    const char *deployment, const char *organization, const cmeContextWitnessAnchor *token, const unsigned char keyId[32])
{
    char text[cmeContextWitnessCustodyMaxBytes+1],digest[65],id[65];
    size_t i;
    int length;

    for (i=0;i<32;i++)
    {
        snprintf(digest+2*i,3,"%02x",token->digest[i]);
        snprintf(id+2*i,3,"%02x",keyId[i]);
    }
    length=snprintf(text,sizeof(text),"CDSE-WITNESS-CUSTODY-v1\ndeployment=%s\norganization=%s\n"
        "witness-token=%016" PRIx64 "%s\nwitness-key-id=%s\n",deployment,organization,token->revision,digest,id);
    return(length<0 || (size_t)length>=sizeof(text) || cmeOfflineReplace(path,file,text,(size_t)length));
}

static int cmeOwnerRetainKeyId(const char *path, cmeOfflineArtifact *file, const cmeContextWitnessKeyRotation *rotation)
{
    static const char hex[]="0123456789abcdef";
    unsigned char retained[32];
    char text[65];
    size_t i;

    if (cmeOfflineReadKey(path,retained) || cmeOfflineVerifyParent(path,file) || cmeOfflineVerify(file)) return(1);
    if (!CRYPTO_memcmp(retained,rotation->newKeyId,sizeof(retained)))
        return(fsync(file->file) || fsync(file->directory));
    if (CRYPTO_memcmp(retained,rotation->currentKeyId,sizeof(retained))) return(2);
    for (i=0;i<sizeof(retained);i++)
    {
        text[2*i]=hex[rotation->newKeyId[i]>>4];
        text[2*i+1]=hex[rotation->newKeyId[i]&15];
    }
    text[64]='\n';
    return(cmeOfflineReplace(path,file,text,sizeof(text)));
}

typedef enum
{
    cmeCheckpointVerify=1,
    cmeCheckpointRetain=2,
    cmeCheckpointKeyPreview=4,
    cmeCheckpointKeyStage=8,
    cmeCheckpointKeyRetain=16,
    cmeCheckpointKeyUseStage=cmeCheckpointKeyStage|cmeCheckpointKeyRetain,
    cmeCheckpointKeyRotation=cmeCheckpointKeyPreview|cmeCheckpointKeyUseStage,
    cmeCheckpointAll=31
} cmeOwnerCheckpointAction;

static int cmeOwnerCheckpoint(int argc, char **argv, cmeOwnerCheckpointAction action)
{
    enum { registryDir,witnessDir,deploymentId,organizationId,registryKey,witnessKey,tokenFile,
        keyIdFile,custodyFile,previousToken,approvedToken,newWitnessKey,rotationDigest,stagingDir,optionCount };
    static const struct { const char *name; unsigned int actions; } options[optionCount]={
        [registryDir]={"--registry-directory",cmeCheckpointAll},
        [witnessDir]={"--witness-directory",cmeCheckpointAll},
        [deploymentId]={"--deployment",cmeCheckpointAll},
        [organizationId]={"--organization",cmeCheckpointAll},
        [registryKey]={"--registry-key-file",cmeCheckpointAll},
        [witnessKey]={"--witness-key-file",cmeCheckpointAll},
        [tokenFile]={"--retained-witness-token-file",cmeCheckpointAll},
        [keyIdFile]={"--retained-witness-key-id-file",cmeCheckpointAll},
        [custodyFile]={"--retained-witness-custody-file",cmeCheckpointAll},
        [previousToken]={"--previous-witness-token",cmeCheckpointRetain},
        [approvedToken]={"--approved-witness-token",cmeCheckpointRetain},
        [newWitnessKey]={"--new-witness-key-file",cmeCheckpointKeyRotation},
        [rotationDigest]={"--approved-rotation-digest",cmeCheckpointKeyUseStage},
        [stagingDir]={"--staging-directory",cmeCheckpointKeyUseStage}
    };
    static const char *const databases[]={"registry.sqlite","witness.sqlite"};
    static const char *const states[]={
        [cmeCheckpointVerify]="checkpoint-verified",
        [cmeCheckpointRetain]="checkpoint-retained",
        [cmeCheckpointKeyPreview]="witness-key-rotation-preview",
        [cmeCheckpointKeyStage]="witness-key-rotation-staged",
        [cmeCheckpointKeyRetain]="witness-key-id-retained"
    };
    const char *values[optionCount]={0};
    cmeOfflineArtifact files[2]={{.file=-1,.directory=-1},{.file=-1,.directory=-1}};
    cmeOfflineArtifact custody={.file=-1,.directory=-1},retainedFile={.file=-1,.directory=-1};
    char paths[2][PATH_MAX];
    unsigned char keys[2][32]={{0}},deployment[16],organization[16],registry[73];
    unsigned char candidateKey[32]={0},recheckedKey[32]={0},approvedRotation[32];
    unsigned char custodyKeyId[32],currentKeyId[32];
    cmeContextManager *manager=NULL;
    cmeContextWitness *witness=NULL;
    cmeContextWitnessState state={0};
    cmeContextWitnessKeyRotation rotation={0};
    cmeContextWitnessAnchor expected={0},current={0},previous={0},approved={0};
    cmeContextWitnessRecovery recovery=cmeWitnessRecoveryInvalid;
    size_t i,j;
    int retain=action==cmeCheckpointRetain,keyRetain=action==cmeCheckpointKeyRetain;
    int useStage=(action&cmeCheckpointKeyUseStage)!=0,keyRotation=(action&cmeCheckpointKeyRotation)!=0;
    const char *custodyPath;
    int custodyUnchanged,result=1;

    if (argc==3 && !strcmp(argv[2],"--help"))
    {
        printf("Usage: caumedse-admin %s --registry-directory DIRECTORY --witness-directory DIRECTORY\n"
               "  --deployment HEX32 --organization HEX32 --registry-key-file FILE --witness-key-file FILE\n",argv[1]);
        puts("  --retained-witness-custody-file FILE");
        printf("  or --retained-witness-token-file FILE %s\n",keyRetain ? "--retained-witness-key-id-file FILE" :
               "[--retained-witness-key-id-file FILE]");
        if (retain)
            puts("  --previous-witness-token HEX80 --approved-witness-token HEX80\n"
                 "Retain one independently approved witness advance. Stop readers and authority writers first.");
        else if (useStage)
        {
            puts("  --new-witness-key-file FILE --approved-rotation-digest HEX64 --staging-directory DIRECTORY");
            puts(keyRetain ? "Retain the approved staged witness key ID. Stop readers and authority writers first." :
                "Stage the reviewed witness key transition in a separate directory. Stop authority writers first.");
        }
        else if (keyRotation)
            puts("  --new-witness-key-file FILE\n"
                 "Preview an exact current witness key transition read-only. Stop authority writers first.");
        else
            puts("Verify the existing registry/catalog and witness pair read-only. Success prints the verified tokens.\n"
                 "Stop authority writers before verification.");
        puts("Use private canonical paths and retain the latest witness token outside both backups.\n"
             "Exit 2 indicates a checkpoint mismatch. Exit 1 indicates invalid or unavailable inputs.");
        return(0);
    }
    for (i=2;i<(size_t)argc;i++)
    {
        for (j=0;j<optionCount;j++) if (!strcmp(argv[i],options[j].name)) break;
        if (j==optionCount || !(options[j].actions&action) ||
            values[j] || ++i>=(size_t)argc || !*argv[i]) goto done;
        values[j]=argv[i];
    }
    if (values[custodyFile] && (values[tokenFile] || values[keyIdFile])) goto done;
    for (j=0;j<optionCount;j++)
        if ((options[j].actions&action) && !values[j] &&
            j!=custodyFile && (j!=keyIdFile || (keyRetain && !values[custodyFile])) &&
            (j!=tokenFile || !values[custodyFile])) goto done;
    if (!cmeOwnerOutside(values[registryDir],values[witnessDir]) ||
        !cmeOwnerOutside(values[witnessDir],values[registryDir]) ||
        cmeOfflineDecodeHex(values[deploymentId],deployment,sizeof(deployment)) ||
        cmeOfflineDecodeHex(values[organizationId],organization,sizeof(organization)) ||
        cmeOfflineReadKey(values[registryKey],keys[0]) || cmeOfflineReadKey(values[witnessKey],keys[1]) ||
        !CRYPTO_memcmp(keys[0],keys[1],32) || signal(SIGPIPE,SIG_IGN)==SIG_ERR) goto done;
    if (values[keyIdFile] && !keyRetain)
    {
        result=cmeContextWitnessCheckKeyId(values[keyIdFile],values[registryDir],values[witnessDir],keys[1]);
        if (result) goto done;
        result=1;
    }
    if (keyRotation && (!cmeOwnerOutside(values[registryDir],values[newWitnessKey]) ||
        !cmeOwnerOutside(values[witnessDir],values[newWitnessKey]) ||
        cmeOfflineReadKey(values[newWitnessKey],candidateKey) || !CRYPTO_memcmp(keys[0],candidateKey,32) ||
        !CRYPTO_memcmp(keys[1],candidateKey,32))) goto done;
    if (useStage && (cmeOfflineDecodeHex(values[rotationDigest],approvedRotation,sizeof(approvedRotation)) ||
        !cmeOwnerOutside(values[registryDir],values[stagingDir]) || !cmeOwnerOutside(values[stagingDir],values[registryDir]) ||
        !cmeOwnerOutside(values[witnessDir],values[stagingDir]) || !cmeOwnerOutside(values[stagingDir],values[witnessDir]) ||
        !cmeOwnerOutside(values[stagingDir],values[custodyFile] ? values[custodyFile] : values[tokenFile]) ||
        !cmeOwnerOutside(values[stagingDir],values[newWitnessKey]) ||
        (values[keyIdFile] && !cmeOwnerOutside(values[stagingDir],values[keyIdFile])) ||
        !cmeOwnerOutside(values[stagingDir],values[registryKey]) || !cmeOwnerOutside(values[stagingDir],values[witnessKey]))) goto done;
    if (values[custodyFile] && (!cmeOwnerOutside(values[registryDir],values[custodyFile]) ||
        !cmeOwnerOutside(values[witnessDir],values[custodyFile]) || !strcmp(values[custodyFile],values[registryKey]) ||
        !strcmp(values[custodyFile],values[witnessKey]) ||
        (keyRotation && !strcmp(values[custodyFile],values[newWitnessKey])))) goto done;
    if (keyRetain && values[keyIdFile] && (!cmeOwnerOutside(values[registryDir],values[keyIdFile]) ||
        !cmeOwnerOutside(values[witnessDir],values[keyIdFile]) || !strcmp(values[keyIdFile],values[tokenFile]) ||
        !strcmp(values[keyIdFile],values[registryKey]) || !strcmp(values[keyIdFile],values[witnessKey]) ||
        !strcmp(values[keyIdFile],values[newWitnessKey]))) goto done;
    if (retain && (cmeContextWitnessDecodeToken(values[previousToken],&previous) ||
        cmeContextWitnessDecodeToken(values[approvedToken],&approved))) goto done;
    if (retain && (previous.revision==UINT64_MAX || approved.revision!=previous.revision+1))
    { result=2; goto done; }
    custodyPath=NULL;
    if (retain || keyRetain)
        custodyPath=values[custodyFile] ? values[custodyFile] : (keyRetain ? values[keyIdFile] : values[tokenFile]);
    if (custodyPath && (cmeOfflineOpen(custodyPath,0,&custody) || flock(custody.directory,LOCK_EX|LOCK_NB) ||
        cmeOfflineOpenBoundedPayload(custodyPath,cmeContextWitnessCustodyMaxBytes,&retainedFile) ||
        custody.parent.st_dev!=retainedFile.parent.st_dev ||
        custody.parent.st_ino!=retainedFile.parent.st_ino)) goto done;
    result=values[custodyFile] ?
        cmeContextWitnessLoadCustody(values[custodyFile],values[registryDir],values[witnessDir],deployment,organization,&expected,custodyKeyId) :
        cmeContextWitnessReadToken(values[tokenFile],values[registryDir],values[witnessDir],&expected);
    if (result) goto done;
    result=1;
    if (values[custodyFile] && !keyRetain)
    {
        if (cmeContextWitnessKeyId(keys[1],currentKeyId)) goto done;
        if (CRYPTO_memcmp(custodyKeyId,currentKeyId,sizeof(custodyKeyId))) { result=2; goto done; }
    }
    if (retain && !cmeOwnerCheckpointSame(&expected,&previous) && !cmeOwnerCheckpointSame(&expected,&approved))
    { result=2; goto done; }
    if (!retain) previous=approved=expected;
    for (j=0;j<2;j++)
        if (snprintf(paths[j],sizeof(paths[j]),"%s/%s",values[j],databases[j])>=(int)sizeof(paths[j]) ||
            cmeOfflineOpenReadOnly(paths[j],cmeOfflineMaxBytes,&files[j])) goto done;
    if (cmeContextManagerOpenReadOnly(values[registryDir],keys[0],deployment,organization,&manager) ||
        cmeContextWitnessOpenReadOnly(values[witnessDir],keys[1],deployment,organization,&witness) ||
        cmeContextWitnessFetch(witness,&state)) goto done;
    if (!cmeOwnerCheckpointSame(&approved,&state.anchor)) { result=2; goto done; }
    result=cmeContextManagerCheckAnchors(manager,&state.registry,&state.catalog);
    if (result) goto done;
    result=cmeContextWitnessReconcile(witness,&previous,&state.registry,&state.catalog,&recovery,&current);
    if (result) goto done;
    if (recovery!=(retain ? cmeWitnessRecoveryAlreadyAdvanced : cmeWitnessRecoveryCurrent) ||
        !cmeOwnerCheckpointSame(&approved,&current)) { result=2; goto done; }
    if (keyRotation)
    {
        result=cmeContextWitnessPreviewKeyRotation(witness,&approved,candidateKey,&rotation);
        if (result) goto done;
    }
    if (keyRetain)
    {
        if (values[custodyFile] && CRYPTO_memcmp(custodyKeyId,rotation.currentKeyId,sizeof(custodyKeyId)) &&
            CRYPTO_memcmp(custodyKeyId,rotation.newKeyId,sizeof(custodyKeyId))) { result=2; goto done; }
        result=cmeContextWitnessStageKeyRotation(witness,&approved,candidateKey,approvedRotation,values[stagingDir],1);
        if (result) goto done;
    }
    result=1;
    for (j=0;j<2;j++)
        if (cmeOfflineVerifyParent(paths[j],&files[j]) || cmeOfflineVerify(&files[j])) goto done;
    result=values[custodyFile] ?
        cmeContextWitnessLoadCustody(values[custodyFile],values[registryDir],values[witnessDir],deployment,organization,&current,currentKeyId) :
        cmeContextWitnessReadToken(values[tokenFile],values[registryDir],values[witnessDir],&current);
    if (result) goto done;
    if (!cmeOwnerCheckpointSame(&expected,&current) ||
        (values[custodyFile] && CRYPTO_memcmp(custodyKeyId,currentKeyId,sizeof(custodyKeyId)))) { result=2; goto done; }
    result=1;
    if (values[keyIdFile] && !keyRetain)
    {
        result=cmeContextWitnessCheckKeyId(values[keyIdFile],values[registryDir],values[witnessDir],keys[1]);
        if (result) goto done;
        result=1;
    }
    if (keyRotation)
    {
        if (cmeOfflineReadKey(values[newWitnessKey],recheckedKey)) goto done;
        if (CRYPTO_memcmp(candidateKey,recheckedKey,32)) { result=2; goto done; }
    }
    if (action==cmeCheckpointKeyStage)
    {
        result=cmeContextWitnessStageKeyRotation(witness,&approved,candidateKey,approvedRotation,values[stagingDir],0);
        if (result) goto done;
    }
    if (custodyPath && values[custodyFile])
    {
        if (cmeOfflineVerifyParent(custodyPath,&retainedFile) || cmeOfflineVerify(&retainedFile)) goto done;
        custodyUnchanged=retain ? cmeOwnerCheckpointSame(&expected,&approved) :
            !CRYPTO_memcmp(custodyKeyId,rotation.newKeyId,sizeof(custodyKeyId));
        if (custodyUnchanged)
        {
            if (fsync(retainedFile.file) || fsync(retainedFile.directory)) goto done;
        }
        else if (cmeOwnerReplaceCustody(custodyPath,&retainedFile,values[deploymentId],values[organizationId],
            &approved,retain ? custodyKeyId : rotation.newKeyId)) goto done;
    }
    else if (keyRetain)
    {
        result=cmeOwnerRetainKeyId(custodyPath,&retainedFile,&rotation);
        if (result) goto done;
    }
    else if (retain)
    {
        if (cmeOfflineVerifyParent(custodyPath,&retainedFile) || cmeOfflineVerify(&retainedFile)) goto done;
        if (cmeOwnerCheckpointSame(&expected,&approved))
        {
            if (fsync(retainedFile.file) || fsync(retainedFile.directory)) goto done;
        }
        else
        {
            char text[81];
            memcpy(text,values[approvedToken],80); text[80]='\n';
            if (cmeOfflineReplace(custodyPath,&retainedFile,text,sizeof(text))) goto done;
        }
    }

    cmeCopyOwnerRegistry(&state.registry,registry);
    printf("state=%s\nregistry=",states[action]);
    cmeOwnerPrint(registry,sizeof(registry)); putchar('\n');
    cmeColumnOwnerAnchor("catalog=",state.catalog.revision,state.catalog.digest);
    cmeColumnOwnerAnchor("witness-token=",approved.revision,approved.digest);
    if (keyRotation)
    {
        printf("current-key-id="); cmeOwnerPrint(rotation.currentKeyId,sizeof(rotation.currentKeyId)); putchar('\n');
        printf("new-key-id="); cmeOwnerPrint(rotation.newKeyId,sizeof(rotation.newKeyId)); putchar('\n');
        printf("rotation-digest="); cmeOwnerPrint(rotation.digest,sizeof(rotation.digest)); putchar('\n');
    }
    result=(fflush(stdout) || ferror(stdout));
done:
    if (result) fprintf(stderr,"%s: %s\n",argv[1],
        result==2 ? "checkpoint does not match the independently retained state" : "invalid or unavailable checkpoint inputs");
    cmeContextWitnessClose(&witness); cmeContextManagerClose(&manager);
    for (j=0;j<2;j++) cmeOfflineClose(&files[j]);
    cmeOfflineClose(&retainedFile); cmeOfflineClose(&custody);
    OPENSSL_cleanse(keys,sizeof(keys));
    OPENSSL_cleanse(candidateKey,sizeof(candidateKey));
    OPENSSL_cleanse(recheckedKey,sizeof(recheckedKey));
    return(result);
}

int cmeContextOwnerMain(int argc, char **argv)
{
    if (argc>1 && (!strcmp(argv[1],"context-column-read") || !strcmp(argv[1],"context-column-register") ||
        !strcmp(argv[1],"context-column-unregister") || !strcmp(argv[1],"context-column-release") ||
        !strcmp(argv[1],"context-column-revoke") ||
        !strcmp(argv[1],"context-column-admission") || !strcmp(argv[1],"context-column-publication")))
        return(cmeColumnOwnerMain(argc,argv));
    if (argc>1 && !strcmp(argv[1],"context-copy-plan")) return(cmeCopyOwnerMain(argc,argv));
    if (argc>1 && !strcmp(argv[1],"context-checkpoint-verify")) return(cmeOwnerCheckpoint(argc,argv,cmeCheckpointVerify));
    if (argc>1 && !strcmp(argv[1],"context-checkpoint-retain")) return(cmeOwnerCheckpoint(argc,argv,cmeCheckpointRetain));
    if (argc>1 && !strcmp(argv[1],"context-witness-key-preview")) return(cmeOwnerCheckpoint(argc,argv,cmeCheckpointKeyPreview));
    if (argc>1 && !strcmp(argv[1],"context-witness-key-stage")) return(cmeOwnerCheckpoint(argc,argv,cmeCheckpointKeyStage));
    if (argc>1 && !strcmp(argv[1],"context-witness-key-retain")) return(cmeOwnerCheckpoint(argc,argv,cmeCheckpointKeyRetain));
    cmeOwnerApproval approval={0};
    cmeContextManager *manager=NULL;
    cmeContextMap *source=NULL;
    cmeContextBinding *binding=NULL;
    cmeContextShuffle *shuffle=NULL;
    cmeContextMapAnchor published={0};
    cmeContextShufflePair pair={0};
    cmeContextWitness *witness=NULL;
    cmeContextWitnessState witnessed={0};
    cmeContextWitnessAnchor witnessExpected={0},witnessPublished={0};
    cmeContextWitnessRecovery recovery=cmeWitnessRecoveryInvalid;
    const char *manifest=NULL,*keyFile=NULL,*confirmation=NULL,*action=NULL,*jobText=NULL,*witnessFile=NULL,*witnessDirectory=NULL;
    const char *orgFile=NULL,*retainedToken=NULL;
    char *body=NULL,*keyText=NULL,*witnessText=NULL,*orgText=NULL;
    FILE *output=NULL,*diagnostics=NULL;
    unsigned char key[32]={0},witnessKey[32]={0},job[32]={0},bytes[40];
    int i,result=1,witnessCommand=argc>1 && !strcmp(argv[1],"context-witness");
    int registeredCommand=argc>1 && !strcmp(argv[1],"context-registered-shuffle");
    if (argc==3 && !strcmp(argv[2],"--help"))
    {
        puts("Usage: caumedse-admin (context-shuffle | context-witness | context-registered-shuffle)\n"
             "  --approval FILE --registry-key-file FILE\n"
             "  --confirmed-offline APPROVAL_REALPATH\n"
             "  Shuffle: (--init | --status | --prepare | --complete JOB_HEX | --abort JOB_HEX)\n"
             "  Schema 2/3: --witness-directory TRUSTED_DIRECTORY --witness-key-file FILE\n"
             "  Witness: (--init | --status | --advance WITNESS_TOKEN | --reconcile WITNESS_TOKEN)\n"
             "  Registered schema 3: (--check | --init | --prepare | --status | --complete JOB_HEX | --abort JOB_HEX)\n"
             "    --org-key-file FILE --retained-witness-token TOKEN\n"
             "Registered actions are floor-1-only. Init upgrades shuffle catalog v2 to paired v3.\n"
             "Init/prepare verify both artifacts; recovery requires exact authenticated paired receipts.\n"
             "Schemas 2/3 require witness directory and independent witness key; schema 1 is unchanged.\n"
             "Explicit registry/catalog pins, no automatic refresh. Witness advance is separately approved.\n"
             "Stop all readers/writers. Prepare verifies a complete byte-preserving row permutation.\n"
             "No encryption rotation, automatic backup/restore, live lease or V2 activation.");
        return(0);
    }
    for (i=2;i<argc;i++)
    {
        const char **option=NULL;
        if (!strcmp(argv[i],"--init") || !strcmp(argv[i],"--status") || !strcmp(argv[i],"--prepare") ||
            !strcmp(argv[i],"--complete") || !strcmp(argv[i],"--abort") || !strcmp(argv[i],"--advance") ||
            !strcmp(argv[i],"--reconcile") || !strcmp(argv[i],"--check"))
        {
            if (action) goto done;
            action=argv[i];
            if (!strcmp(action,"--complete") || !strcmp(action,"--abort") || !strcmp(action,"--advance") || !strcmp(action,"--reconcile"))
            { if (++i>=argc) goto done; jobText=argv[i]; }
            continue;
        }
        if (!strcmp(argv[i],"--approval")) option=&manifest;
        else if (!strcmp(argv[i],"--registry-key-file")) option=&keyFile;
        else if (!strcmp(argv[i],"--confirmed-offline")) option=&confirmation;
        else if (!strcmp(argv[i],"--witness-key-file")) option=&witnessFile;
        else if (!strcmp(argv[i],"--witness-directory")) option=&witnessDirectory;
        else if (!strcmp(argv[i],"--org-key-file")) option=&orgFile;
        else if (!strcmp(argv[i],"--retained-witness-token")) option=&retainedToken;
        if (!option || *option || ++i>=argc || !argv[i][0]) goto done;
        *option=argv[i];
    }
    if (!manifest || !keyFile || !confirmation || !action || strcmp(manifest,confirmation) ||
        cmeOwnerFile(manifest,cmeContextRegistryMaxBytes,&body) || cmeOwnerParse(body,&approval) ||
        cmeOwnerPaths(&approval,manifest,keyFile) || cmeOwnerFile(keyFile,65,&keyText)) goto done;
    if (strlen(keyText)==65 && keyText[64]=='\n') keyText[64]=0;
    if ((registeredCommand ? (approval.schema!=3 || !orgFile || !retainedToken ||
        approval.registry.minimumFormat!=1) :
        (approval.schema==3 || orgFile || retainedToken || !strcmp(action,"--check"))) ||
        cmeOfflineDecodeHex(keyText,key,32) || (!witnessCommand && jobText && cmeOfflineDecodeHex(jobText,job,32)) ||
        (witnessCommand && strcmp(action,"--init") && strcmp(action,"--status") && strcmp(action,"--advance") && strcmp(action,"--reconcile")) ||
        (!witnessCommand && (!strcmp(action,"--advance") || !strcmp(action,"--reconcile"))) ||
        (approval.schema==1 && (witnessCommand || witnessFile || witnessDirectory)) ||
        cmeContextManagerOpen(approval.values[1],0,key,approval.deployment,approval.organization,&manager)) goto done;
    if (approval.schema>=2)
    {
        if (!witnessDirectory || strcmp(witnessDirectory,approval.values[12]) ||
            cmeOwnerWitnessPaths(&approval,manifest,keyFile,witnessFile) || cmeOwnerFile(witnessFile,65,&witnessText)) goto done;
        if (strlen(witnessText)==65 && witnessText[64]=='\n') witnessText[64]=0;
        if (cmeOfflineDecodeHex(witnessText,witnessKey,32) || !CRYPTO_memcmp(key,witnessKey,32)) goto done;
        result=cmeContextManagerCheckAnchors(manager,&approval.registry,&approval.catalog); if (result) goto done;
        result=1;
        if (cmeContextWitnessOpen(approval.values[12],witnessCommand && !strcmp(action,"--init"),witnessKey,
            approval.deployment,approval.organization,&approval.registry,&approval.catalog,&witness)) goto done;
        if (registeredCommand)
        {
            if (cmeOfflineDecodeHex(retainedToken,bytes,40)) goto done;
            for (i=0;i<8;i++) witnessExpected.revision=(witnessExpected.revision<<8)|bytes[i];
            memcpy(witnessExpected.digest,bytes+8,32);
            result=cmeContextWitnessReconcile(witness,&witnessExpected,&approval.registry,&approval.catalog,&recovery,&witnessPublished);
            if (result) goto done;
            if (recovery!=cmeWitnessRecoveryCurrent) { result=2; goto done; }
        }
        else if (witnessCommand && (!strcmp(action,"--advance") || !strcmp(action,"--reconcile")))
        {
            if (!jobText || cmeOfflineDecodeHex(jobText,bytes,40)) goto done;
            for (i=0;i<8;i++) witnessExpected.revision=(witnessExpected.revision<<8)|bytes[i];
            memcpy(witnessExpected.digest,bytes+8,32);
            if (!strcmp(action,"--reconcile"))
                result=cmeContextWitnessReconcile(witness,&witnessExpected,&approval.registry,&approval.catalog,&recovery,&witnessPublished);
            else result=cmeContextWitnessAdvance(witness,&witnessExpected,&approval.registry,&approval.catalog,&witnessPublished);
            if (result) goto done;
        }
        else
        { result=cmeContextWitnessCheck(witness,&approval.registry,&approval.catalog); if (result) goto done; }
        if (witnessCommand)
        {
            if (!strcmp(action,"--advance") || !strcmp(action,"--reconcile")) witnessed.anchor=witnessPublished;
            else
            {
                result=cmeContextWitnessFetch(witness,&witnessed); if (result) goto done;
                if (witnessed.registry.generation!=approval.registry.generation ||
                    witnessed.registry.minimumFormat!=approval.registry.minimumFormat ||
                    memcmp(witnessed.registry.digest,approval.registry.digest,32) ||
                    witnessed.catalog.revision!=approval.catalog.revision || memcmp(witnessed.catalog.digest,approval.catalog.digest,32))
                { result=2; goto done; }
            }
            printf("state=%s\nwitness=",recovery==cmeWitnessRecoveryAdvanceRequired ? "advance-required" :
                (recovery==cmeWitnessRecoveryAlreadyAdvanced ? "already-advanced" : "current"));
            for (i=0;i<8;i++) bytes[i]=(unsigned char)(witnessed.anchor.revision>>(56-8*i));
            cmeOwnerPrint(bytes,8); cmeOwnerPrint(witnessed.anchor.digest,32); putchar('\n');
            goto done;
        }
    }
    if (registeredCommand)
    {
        result=1;
        if (cmeOwnerRegisteredPaths(&approval,manifest,keyFile,witnessFile,orgFile) || cmeOwnerFile(orgFile,257,&orgText)) goto done;
        if (orgText[strlen(orgText)-1]=='\n') orgText[strlen(orgText)-1]=0;
        if (!*orgText || strlen(orgText)>256) goto done;
        if (cmeOwnerRegisteredPair(&approval,&pair)) goto done;
        output=fdopen(dup(STDOUT_FILENO),"w"); diagnostics=fdopen(dup(STDERR_FILENO),"w");
        if (!output || !diagnostics || fflush(NULL) || !freopen("/dev/null","w",stdout) || !freopen("/dev/null","w",stderr)) goto done;
        if (!strcmp(action,"--status") || !strcmp(action,"--complete") || !strcmp(action,"--abort"))
        {
            result=cmeContextManagerShuffleRead(manager,approval.values[4],&approval.registry,&approval.catalog,&shuffle);
            if (result) goto done;
            result=1;
            if (cmeOwnerRegisteredReceipt(&approval,&pair,shuffle)) goto done;
            /* Current guard was checked above; recheck immediately before any install. */
            result=cmeContextManagerCheckAnchors(manager,&approval.registry,&approval.catalog); if (result) goto done;
            result=cmeContextWitnessReconcile(witness,&witnessExpected,&approval.registry,&approval.catalog,&recovery,&witnessPublished);
            if (result) goto done;
            if (recovery!=cmeWitnessRecoveryCurrent) { result=2; goto done; }
            if (!strcmp(action,"--status"))
            { published=approval.catalog; memcpy(job,shuffle->job,32); result=0; }
            else result=cmeContextManagerShufflePairRecover(manager,approval.values[4],job,!strcmp(action,"--complete"),
                &approval.registry,&approval.catalog,&published);
            if (!result) cmeOwnerRegisteredOutput(output,action,shuffle,&published,job);
            goto done;
        }
        result=cmeContextManagerMapRead(manager,approval.values[4],&approval.registry,&approval.catalog,&source);
        if (result) goto done;
        result=1;
        if (!source->active || source->blocked || source->role!=4 || cmeOwnerPermutation(&approval,source)) goto done;
        result=cmeContextManagerMapBind(manager,approval.values[4],&approval.registry,&approval.catalog,&binding);
        if (result) goto done;
        result=1;
#if OPENSSL_VERSION_NUMBER < 0x10100000L
        OpenSSL_add_all_algorithms();
#else
        OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG | OPENSSL_INIT_ADD_ALL_CIPHERS | OPENSSL_INIT_ADD_ALL_DIGESTS,NULL);
#endif
        if (cmeOwnerRegisteredVerify(&approval,orgText)) goto done;
        result=cmeContextBindingCheck(manager,binding); if (result) goto done;
        result=cmeContextManagerCheckAnchors(manager,&approval.registry,&approval.catalog); if (result) goto done;
        result=cmeContextWitnessReconcile(witness,&witnessExpected,&approval.registry,&approval.catalog,&recovery,&witnessPublished);
        if (result) goto done;
        if (recovery!=cmeWitnessRecoveryCurrent) { result=2; goto done; }
        if (!strcmp(action,"--check")) fprintf(output,"state=verified-pair\npublication=disabled\n");
        else
        {
            if (!strcmp(action,"--init"))
                result=cmeContextManagerShufflePairInit(manager,&approval.registry,&approval.catalog,&published);
            else result=cmeContextManagerShufflePairPrepare(manager,approval.values[4],approval.values[7],approval.values[8],
                approval.source,approval.target,approval.slots,approval.count,&pair,&approval.registry,&approval.catalog,job,&published);
            if (!result) cmeOwnerRegisteredOutput(output,action,NULL,&published,job);
        }
        goto done;
    }
    if (!strcmp(action,"--init"))
        result=cmeContextManagerShuffleInit(manager,&approval.registry,&approval.catalog,&published);
    else if (!strcmp(action,"--prepare"))
    {
        result=cmeContextManagerMapRead(manager,approval.values[4],&approval.registry,&approval.catalog,&source);
        if (result) goto done;
        result=1; if (!source->active || source->blocked || source->role!=4) goto done;
        result=cmeContextManagerBind(manager,source->resource,4,approval.slots,approval.count,&approval.registry,&binding);
        if (result) goto done;
        result=1; if (cmeOwnerPermutation(&approval,source)) goto done;
        result=cmeContextManagerShufflePrepare(manager,approval.values[4],approval.values[7],approval.values[8],
            approval.source,approval.target,approval.slots,approval.count,&approval.registry,&approval.catalog,job,&published);
    }
    else
    {
        result=cmeContextManagerShuffleRead(manager,approval.values[4],&approval.registry,&approval.catalog,&shuffle);
        if (result) goto done;
        result=1; if (shuffle->pair || cmeOwnerReceipt(&approval,shuffle)) goto done;
        if (!strcmp(action,"--status")) { published=approval.catalog; memcpy(job,shuffle->job,32); result=0; }
        else result=cmeContextManagerShuffleRecover(manager,approval.values[4],job,!strcmp(action,"--complete"),
            &approval.registry,&approval.catalog,&published);
    }
    if (!result)
    {
        printf("state=%s\n",!strcmp(action,"--status") ?
            (shuffle->state==1 ? "prepared" : (shuffle->state==2 ? "completed" : "aborted")) : action+2);
        if (!strcmp(action,"--prepare") || !strcmp(action,"--status"))
        { printf("job="); cmeOwnerPrint(job,32); putchar('\n'); }
        for (i=0;i<8;i++) bytes[i]=(unsigned char)(published.revision>>(56-8*i));
        printf("catalog="); cmeOwnerPrint(bytes,8); cmeOwnerPrint(published.digest,32); putchar('\n');
    }
done:
    if (result) fprintf(diagnostics ? diagnostics : stderr,"%s: %s\n",
        registeredCommand ? "context-registered-shuffle" : (witnessCommand ? "context-witness" : "context-shuffle"),
        result==2 ? "stale approval; reconcile owner pins" : "invalid approval or unavailable state");
    if (keyText) { OPENSSL_cleanse(keyText,strlen(keyText)); free(keyText); }
    if (witnessText) { OPENSSL_cleanse(witnessText,strlen(witnessText)); free(witnessText); }
    if (orgText) { OPENSSL_cleanse(orgText,strlen(orgText)); free(orgText); }
    OPENSSL_cleanse(key,sizeof(key)); OPENSSL_cleanse(witnessKey,sizeof(witnessKey));
    if (body) { OPENSSL_cleanse(body,strlen(body)); free(body); }
    cmeOwnerFree(&approval);
    cmeContextWitnessClose(&witness);
    if (output) fclose(output);
    if (diagnostics) fclose(diagnostics);
    cmeContextBindingFree(&binding); cmeContextMapFree(&source); cmeContextShuffleFree(&shuffle);
    cmeContextManagerClose(&manager); return(result);
}
