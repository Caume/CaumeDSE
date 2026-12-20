/* Verified offline registration snapshots; no physical publication. */
#include "common.h"
#include "context_column.h"
#include "context_column_internal.h"

static int cmeRegText(const char *value, size_t maximum, int leaf)
{
    size_t i,n;
    if (!value || !(n=strnlen(value,maximum+1)) || n>maximum) return(1);
    for (i=0;i<n;i++)
    {
        unsigned char c=value[i];
        if (c<32 || c==127 || (leaf && !((c>='a' && c<='z') || (c>='A' && c<='Z') ||
            (c>='0' && c<='9') || c=='_' || c=='-' || c=='.'))) return(1);
    }
    return(leaf && (value[0]=='.' || !strcmp(value,"ResourcesDB") || !strcmp(value,"RolesDB") || !strcmp(value,"LogsDB")));
}

static const char cmeRenameSelectorPrefix[]="cdsr1:";
enum { cmeRenameSaltBytes=32, cmeRenameNonceBytes=12, cmeRenameHeaderBytes=44, cmeRenameTagBytes=16,
    cmeRenameFrameMax=cmeRenameHeaderBytes+cmeRenameTagBytes+128 };

static int cmeRenameSelectorCipher(unsigned char *frame, int length, const char *key,
    const unsigned char binding[32], unsigned char *document, int seal)
{
    static const unsigned char domain[]="CDSE-FLOOR2-RENAME-SELECTOR-v1";
    EVP_CIPHER_CTX *ctx=NULL;
    unsigned char salt[sizeof(domain)+cmeRenameSaltBytes],derived[32],finalBlock[16];
    unsigned char *tag=frame+cmeRenameHeaderBytes+length;
    size_t keyLength=key ? strnlen(key,257) : 0;
    int written,final,result=1;

    if (!keyLength || keyLength>256 || !binding) return(1);
    memcpy(salt,domain,sizeof(domain));
    memcpy(salt+sizeof(domain),frame,cmeRenameSaltBytes);
    ctx=EVP_CIPHER_CTX_new();
    if (!ctx || !PKCS5_PBKDF2_HMAC(key,(int)keyLength,salt,sizeof(salt),100000,EVP_sha256(),sizeof(derived),derived) ||
        !EVP_CipherInit_ex(ctx,EVP_aes_256_gcm(),NULL,NULL,NULL,seal) ||
        !EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_GCM_SET_IVLEN,cmeRenameNonceBytes,NULL) ||
        !EVP_CipherInit_ex(ctx,NULL,NULL,derived,frame+cmeRenameSaltBytes,seal) ||
        !EVP_CipherUpdate(ctx,NULL,&written,domain,sizeof(domain)) ||
        !EVP_CipherUpdate(ctx,NULL,&written,binding,32) ||
        (!seal && !EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_GCM_SET_TAG,cmeRenameTagBytes,tag)) ||
        !EVP_CipherUpdate(ctx,seal ? frame+cmeRenameHeaderBytes : document,&written,
            seal ? document : frame+cmeRenameHeaderBytes,length) || written!=length ||
        !EVP_CipherFinal_ex(ctx,finalBlock,&final) || final ||
        (seal && !EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_GCM_GET_TAG,cmeRenameTagBytes,tag))) goto done;
    result=0;
done:
    OPENSSL_cleanse(derived,sizeof(derived));
    OPENSSL_cleanse(finalBlock,sizeof(finalBlock));
    EVP_CIPHER_CTX_free(ctx);
    return(result);
}

int cmeColumnRenameSelectorSeal(const char *document, const char *key, const unsigned char binding[32],
    char selector[cmeColumnRenameSelectorMax+1])
{
    static const char hex[]="0123456789abcdef";
    unsigned char frame[cmeRenameFrameMax],plain[128];
    size_t i,length,offset=sizeof(cmeRenameSelectorPrefix)-1;
    int result=1;

    _Static_assert(cmeColumnRenameSelectorMax==sizeof(cmeRenameSelectorPrefix)-1+2*cmeRenameFrameMax,
        "rename selector bound");
    selector[0]=0;
    if (cmeRegText(document,128,0) || RAND_bytes(frame,cmeRenameHeaderBytes)!=1) return(1);
    length=strlen(document);
    memcpy(plain,document,length);
    if (!cmeRenameSelectorCipher(frame,(int)length,key,binding,plain,1))
    {
        memcpy(selector,cmeRenameSelectorPrefix,offset);
        for (i=0;i<cmeRenameHeaderBytes+length+cmeRenameTagBytes;i++)
        {
            selector[offset++]=hex[frame[i]>>4];
            selector[offset++]=hex[frame[i]&15];
        }
        selector[offset]=0;
        result=0;
    }
    OPENSSL_cleanse(plain,sizeof(plain));
    return(result);
}

int cmeColumnRenameSelectorOpen(const char *selector, const char *key, const unsigned char binding[32], char document[129])
{
    unsigned char frame[cmeRenameFrameMax],plain[129]={0};
    size_t offset=sizeof(cmeRenameSelectorPrefix)-1,length;
    int result=1;

    document[0]=0;
    if (!selector || strncmp(selector,cmeRenameSelectorPrefix,offset)) return(1);
    length=strnlen(selector+offset,2*sizeof(frame)+1);
    if (length%2 || length>2*sizeof(frame) || length<=2*(cmeRenameHeaderBytes+cmeRenameTagBytes) ||
        cmeOfflineDecodeHex(selector+offset,frame,length/2)) return(1);
    length=length/2-cmeRenameHeaderBytes-cmeRenameTagBytes;
    if (!cmeRenameSelectorCipher(frame,(int)length,key,binding,plain,0) &&
        !memchr(plain,0,length) && !cmeRegText((const char *)plain,128,0))
    {
        memcpy(document,plain,length+1);
        result=0;
    }
    OPENSSL_cleanse(plain,sizeof(plain));
    return(result);
}

int cmeContextColumnRegistrationDigest(const cmeContextColumnTransformApproval *transform,
    const cmeContextColumnRegistrationApproval *approval, unsigned char digest[32])
{
    static const unsigned char domain[]="CDSE-HKX-COLUMN-REGISTRATION-v1";
    unsigned char body[4096],profile;
    unsigned int written=0;
    const char *text[9];
    size_t i,j,n,offset=0;
    int result;
    if (digest) memset(digest,0,32);
    if (!digest || !transform || !approval || !approval->metadataProfile || !transform->sourceProfile ||
        approval->sourceRow<1 || approval->sourceRow>INT_MAX || approval->destinationRow<1 ||
        approval->destinationRow>INT_MAX || approval->sourceRow==approval->destinationRow) return(1);
    if (!strcmp(approval->metadataProfile,"aes-256-gcm")) profile=1;
    else if (!strcmp(approval->metadataProfile,"aes-256-cbc")) profile=2;
    else return(1);
    text[0]=approval->sourceFile; text[1]=approval->destinationFile; text[2]=approval->sourceDocument;
    text[3]=approval->destinationDocument; text[4]=approval->storageId; text[5]=approval->organizationResource;
    text[6]=approval->columnId; text[7]=approval->storagePath; text[8]=transform->destinationMap;
    for (i=0;i<9;i++) if (cmeRegText(text[i],i<2 ? 255 : (i==7 ? 1024 : 128),i<2)) return(1);
    if (text[7][0]!='/' || !strcmp(text[0],text[1]) || !strcmp(text[2],text[3]) ||
        (strcmp(transform->sourceProfile,"aes-256-gcm") && strcmp(transform->sourceProfile,"aes-256-cbc"))) return(1);
#define CME_REG_APPEND(p,n) do { memcpy(body+offset,p,n); offset+=(n); } while (0)
    CME_REG_APPEND(domain,sizeof(domain)); body[offset++]=profile;
    body[offset++]=!strcmp(transform->sourceProfile,"aes-256-gcm") ? 1 : 2;
    CME_REG_APPEND(approval->sourceResourcesDigest,32); CME_REG_APPEND(approval->candidateResourcesDigest,32);
    CME_REG_APPEND(transform->sourceDigest,32); CME_REG_APPEND(transform->candidateDigest,32);
    for (i=0;i<2;i++)
    {
        uint64_t row=i ? approval->destinationRow : approval->sourceRow;
        for (j=0;j<8;j++) body[offset++]=(unsigned char)(row>>(8*(7-j)));
    }
    for (i=0;i<9;i++)
    {
        n=strlen(text[i]); body[offset++]=(unsigned char)(n>>8); body[offset++]=(unsigned char)n;
        CME_REG_APPEND(text[i],n);
    }
#undef CME_REG_APPEND
    _Static_assert(sizeof(domain)+2+128+16+18+2*255+6*128+1024<=sizeof(body),"registration approval bound");
    result=!EVP_Digest(body,offset,digest,&written,EVP_sha256(),NULL) || written!=32;
    OPENSSL_cleanse(body,sizeof(body));
    if (result) memset(digest,0,32);
    return(result);
}

#if defined(HAVE_SQLITE3_DESERIALIZE)
static const char *cmeRegSQLText(sqlite3_stmt *stmt, int column)
{
    const char *text;
    if (sqlite3_column_type(stmt,column)!=SQLITE_TEXT || sqlite3_column_bytes(stmt,column)>(int)cmeContextColumnMaxCellBytes) return(NULL);
    text=(const char *)sqlite3_column_text(stmt,column);
    return(text && strlen(text)==(size_t)sqlite3_column_bytes(stmt,column) ? text : NULL);
}

static int cmeRegBudget(void *context)
{
    unsigned int *budget=context;
    if (!*budget) return(1);
    --*budget; return(0);
}

static int cmeRegHash(const unsigned char *bytes, size_t length, const unsigned char expected[32])
{
    unsigned char digest[32]; unsigned int written=0;
    return(!EVP_Digest(bytes,length,digest,&written,EVP_sha256(),NULL) || written!=32 || CRYPTO_memcmp(digest,expected,32));
}

static int cmeRegOpen(const unsigned char *bytes, size_t length, const unsigned char digest[32],
    sqlite3 **db, unsigned char **copy, unsigned int *budget)
{
    sqlite3_stmt *stmt=NULL;
    int result=1;
    if (!bytes || length<100 || length>cmeContextColumnMaxBytes || !(*copy=sqlite3_malloc64(length))) return(1);
    memcpy(*copy,bytes,length);
    if (cmeRegHash(*copy,length,digest) || memcmp(*copy,"SQLite format 3",16) || (*copy)[18]!=1 || (*copy)[19]!=1 ||
        sqlite3_open(":memory:",db)!=SQLITE_OK || sqlite3_deserialize(*db,"main",*copy,length,length,SQLITE_DESERIALIZE_READONLY)!=SQLITE_OK) goto done;
    sqlite3_limit(*db,SQLITE_LIMIT_LENGTH,cmeContextColumnMaxCellBytes); sqlite3_limit(*db,SQLITE_LIMIT_COLUMN,24);
    sqlite3_limit(*db,SQLITE_LIMIT_SQL_LENGTH,65536); sqlite3_progress_handler(*db,1000,cmeRegBudget,budget);
    if (sqlite3_db_config(*db,SQLITE_DBCONFIG_DEFENSIVE,1,NULL)!=SQLITE_OK ||
        sqlite3_exec(*db,"PRAGMA trusted_schema=OFF; PRAGMA query_only=ON",NULL,NULL,NULL)!=SQLITE_OK ||
        cmeCheckInternalDBSchema(*db,"ResourcesDB",0) || sqlite3_prepare_v2(*db,
        "SELECT 1 FROM sqlite_master WHERE type NOT IN ('table','index') OR tbl_name NOT IN "
        "('documents','users','organizations','storage','filterWhitelist','filterBlacklist','schema_meta') UNION ALL "
        "SELECT 1 FROM pragma_table_list WHERE schema='main' AND type IN ('virtual','shadow')",-1,&stmt,NULL)!=SQLITE_OK ||
        sqlite3_step(stmt)!=SQLITE_DONE) goto done;
    sqlite3_finalize(stmt); stmt=NULL;
    {
        static const char *tables[]={"documents","users","organizations","storage","filterWhitelist","filterBlacklist","schema_meta"};
        static const int columns[]={18,12,8,12,12,12,2};
        size_t i;
        for (i=0;i<7;i++)
        {
            char *sql=sqlite3_mprintf("PRAGMA table_xinfo(\"%w\")",tables[i]);
            int column=0,step;
            if (!sql) goto done;
            result=sqlite3_prepare_v2(*db,sql,-1,&stmt,NULL)!=SQLITE_OK; sqlite3_free(sql);
            if (result) { result=1; goto done; }
            result=1;
            while ((step=sqlite3_step(stmt))==SQLITE_ROW)
            {
                if (sqlite3_column_int(stmt,6) || (!column &&
                    (!sqlite3_column_text(stmt,1) || strcmp((const char *)sqlite3_column_text(stmt,1),i==6 ? "key" : "id") ||
                    !sqlite3_column_text(stmt,2) || strcmp((const char *)sqlite3_column_text(stmt,2),i==6 ? "TEXT" : "INTEGER") ||
                    sqlite3_column_int(stmt,5)!=1))) goto done;
                column++;
            }
            if (step!=SQLITE_DONE || column!=columns[i]) goto done;
            sqlite3_finalize(stmt); stmt=NULL;
        }
    }
    if (sqlite3_prepare_v2(*db,"PRAGMA integrity_check",-1,&stmt,NULL)!=SQLITE_OK || sqlite3_step(stmt)!=SQLITE_ROW ||
        !sqlite3_column_text(stmt,0) || strcmp((const char *)sqlite3_column_text(stmt,0),"ok") || sqlite3_step(stmt)!=SQLITE_DONE) goto done;
    result=0;
done:
    sqlite3_finalize(stmt); return(result);
}

static int cmeRegDocumentColumns(sqlite3_stmt *stmt);
static int cmeRegRenameRowDigest(sqlite3_stmt *row, sqlite3_int64 id, const char *selector,
    const char *lookup, unsigned char digest[32]);

static int cmeRegDecodeRenameSelector(sqlite3_stmt *stmt, const char *value, const char *key, char **plain)
{
    const char *stored=cmeRegSQLText(stmt,15);
    unsigned char binding[32];
    char document[129],*lookup=NULL;
    int result=1;

    if (!stored || strlen(stored)!=64 || cmeRegRenameRowDigest(stmt,0,NULL,NULL,binding) ||
        cmeColumnRenameSelectorOpen(value,key,binding,document) ||
        cmeGetProtectDBLookupValue("documentId",document,key,&lookup) || !lookup ||
        strlen(lookup)!=64 || CRYPTO_memcmp(stored,lookup,64)) goto done;
    *plain=strdup(document);
    result=(*plain==NULL);
done:
    OPENSSL_cleanse(document,sizeof(document)); free(lookup);
    return(result);
}

static int cmeRegDecode(sqlite3_stmt *stmt, int column, const char *key, const char *profile, char **plain)
{
    const char *value=cmeRegSQLText(stmt,column),*saltText=cmeRegSQLText(stmt,3);
    char *salt=NULL,*tag=NULL;
    int written=0,result=1;
    *plain=NULL;
    if (column==7 && value && !strncmp(value,cmeRenameSelectorPrefix,sizeof(cmeRenameSelectorPrefix)-1))
        return(cmeRegDocumentColumns(stmt) || cmeRegDecodeRenameSelector(stmt,value,key,plain));
    if (!value || strlen(value)<=64 || !saltText || strlen(saltText)!=32 || strspn(saltText,"0123456789abcdefABCDEF")!=32 ||
        !(salt=strdup(saltText)) || cmeHMACByteString((const unsigned char *)value+64,(unsigned char **)&tag,strlen(value+64),
        &written,"sha256",&salt,key) || written!=64 || CRYPTO_memcmp(value,tag,64)) goto done;
    result=cmeContextColumnLegacyDecode(value+64,saltText,key,profile,plain);
done:
    free(salt); free(tag); return(result);
}

static void cmeRegPlainFree(char **plain)
{
    size_t i;
    for (i=0;i<18;i++) if (plain[i]) { OPENSSL_cleanse(plain[i],strlen(plain[i])); free(plain[i]); plain[i]=NULL; }
}

static int cmeRegLookup(sqlite3_stmt *stmt, const char *key, char **plain)
{
    static const char *fields[]={"documentId","storageId","orgResourceId"};
    char *expected=NULL;
    const char *stored;
    int i,result=1;
    for (i=0;i<3;i++)
    {
        stored=cmeRegSQLText(stmt,15+i);
        if (!stored || strlen(stored)!=64 || cmeGetProtectDBLookupValue(fields[i],plain[7+i],key,&expected) ||
            !expected || strlen(expected)!=64 || CRYPTO_memcmp(stored,expected,64)) goto done;
        free(expected); expected=NULL;
    }
    result=0;
done:
    free(expected); return(result);
}

static int cmeRegDocumentColumns(sqlite3_stmt *stmt)
{
    static const char *names[]={"id","userId","orgId","salt","resourceInfo","columnFile","type","documentId",
        "storageId","orgResourceId","partMAC","totalParts","partId","lastModified","columnId",
        "documentIdLookup","storageIdLookup","orgResourceIdLookup"};
    int i;
    if (sqlite3_column_count(stmt)!=18) return(1);
    for (i=0;i<18;i++)
    {
        const char *name=sqlite3_column_name(stmt,i);
        if (!name || strcmp(name,names[i])) return(1);
    }
    return(0);
}

static int cmeRegPayloadMAC(sqlite3_stmt *stmt, const unsigned char *bytes, size_t length,
    const char *key, const char *expected)
{
    const char *saltText=cmeRegSQLText(stmt,3);
    char *salt=NULL,*tag=NULL;
    int written=0,result=1;
    if (!bytes || !length || length>INT_MAX || !saltText || !(salt=strdup(saltText))) goto done;
    result=(cmeHMACByteString(bytes,(unsigned char **)&tag,(int)length,&written,"sha256",&salt,key) ||
        written!=64 || strlen(expected)!=64 || CRYPTO_memcmp(tag,expected,64));
done:
    free(salt); free(tag); return(result);
}

static int cmeRegRow(sqlite3 *db, int destination, const cmeContextColumnRegistrationApproval *a,
    const cmeContextColumnRegistrationInputs *in, char **plain)
{
    sqlite3_stmt *stmt=NULL;
    const char *saltText;
    int result=1,i;
    int64_t row=destination ? a->destinationRow : a->sourceRow;
    if (sqlite3_prepare_v2(db,"SELECT * FROM documents WHERE id=?1",-1,&stmt,NULL)!=SQLITE_OK ||
        cmeRegDocumentColumns(stmt) || sqlite3_bind_int64(stmt,1,row)!=SQLITE_OK) goto done;
    if (sqlite3_step(stmt)!=SQLITE_ROW || sqlite3_column_type(stmt,0)!=SQLITE_INTEGER || sqlite3_column_int64(stmt,0)!=row) goto done;
    for (i=1;i<15;i++) if (i!=3 && cmeRegDecode(stmt,i,in->registrationKey,a->metadataProfile,&plain[i])) goto done;
    if (strcmp(plain[5],destination ? a->destinationFile : a->sourceFile) ||
        strcmp(plain[6],destination ? cmeContextColumnRegistrationType : "file.csv") ||
        strcmp(plain[7],destination ? a->destinationDocument : a->sourceDocument) ||
        strcmp(plain[8],a->storageId) || strcmp(plain[9],a->organizationResource) || strcmp(plain[14],a->columnId) ||
        strcmp(plain[11],"1") || strcmp(plain[12],"1") || cmeRegLookup(stmt,in->registrationKey,plain)) goto done;
    saltText=cmeRegSQLText(stmt,3);
    if (!saltText || !(plain[3]=strdup(saltText)) ||
        cmeRegPayloadMAC(stmt,destination ? in->candidate : in->source,
            destination ? in->candidateLength : in->sourceLength,in->registrationKey,plain[10]) ||
        sqlite3_step(stmt)!=SQLITE_DONE) goto done;
    result=0;
done:
    sqlite3_finalize(stmt); return(result);
}

static int cmeRegCell(sqlite3_stmt *a, sqlite3_stmt *b, int column)
{
    int type=sqlite3_column_type(a,column),n;
    const void *left,*right;
    if (type!=sqlite3_column_type(b,column)) return(1);
    if (type==SQLITE_NULL) return(0);
    if (type==SQLITE_INTEGER) return(sqlite3_column_int64(a,column)!=sqlite3_column_int64(b,column));
    if (type!=SQLITE_TEXT && type!=SQLITE_BLOB) return(1);
    left=sqlite3_column_blob(a,column); right=sqlite3_column_blob(b,column); n=sqlite3_column_bytes(a,column);
    return(n!=sqlite3_column_bytes(b,column) || (n && (!left || !right || memcmp(left,right,n))));
}

static int cmeRegFindLiveRow(sqlite3 *db, char **lookups, sqlite3_stmt **stmt)
{
    static const char sql[]="SELECT * FROM main.documents WHERE documentIdLookup COLLATE BINARY=?1 "
        "AND storageIdLookup COLLATE BINARY=?2 AND orgResourceIdLookup COLLATE BINARY=?3 "
        "AND EXISTS (SELECT 1 FROM pragma_table_list WHERE schema='main' AND name='documents' AND type='table') LIMIT 2";
    int i,step;
    if (sqlite3_prepare_v2(db,sql,-1,stmt,NULL)!=SQLITE_OK || cmeRegDocumentColumns(*stmt)) return(1);
    for (i=0;i<3;i++) if (sqlite3_bind_text(*stmt,i+1,lookups[i],-1,SQLITE_STATIC)!=SQLITE_OK) return(1);
    step=sqlite3_step(*stmt);
    if (step==SQLITE_DONE) return(cmeColumnCatalogMissing);
    return(step!=SQLITE_ROW || sqlite3_column_type(*stmt,0)!=SQLITE_INTEGER || sqlite3_column_int64(*stmt,0)<1);
}

static int cmeRegLiveIdentity(sqlite3_stmt *released, const cmeColumnCatalogSnapshot *snapshot,
    const cmeColumnCatalogQuery *query)
{
    static const int columns[]={5,6,7,8,9,11,12};
    const char *expected[]={snapshot->payload,cmeContextColumnRegistrationType,query->document,
        query->storage,query->organization,"1","1"};
    size_t i;
    int result;
    for (i=0;i<sizeof(columns)/sizeof(*columns);i++)
    {
        char *value=NULL;
        result=cmeRegDecode(released,columns[i],query->key,query->profile,&value);
        if (!result && strcmp(value,expected[i])) result=1;
        if (value) { OPENSSL_cleanse(value,strlen(value)); free(value); }
        if (result) return(result);
    }
    return(0);
}

typedef struct
{
    sqlite3 *db;
    sqlite3_stmt *row;
    unsigned char *copy;
    char *lookups[3];
    unsigned int budget;
} cmeRegApproved;

static int cmeRegApprovedOpen(const cmeColumnCatalogSnapshot *snapshot, const cmeColumnCatalogQuery *query,
    cmeRegApproved *approved)
{
    static const char *fields[]={"documentId","storageId","orgResourceId"};
    const char *selectors[]={query->document,query->storage,query->organization};
    int i,result;

    if (!query->key || !*query->key || strnlen(query->key,257)>256 ||
        (strcmp(query->profile,"aes-256-gcm") && strcmp(query->profile,"aes-256-cbc"))) return(1);
    for (i=0;i<3;i++)
        if (cmeRegText(selectors[i],128,0) ||
            cmeGetProtectDBLookupValue(fields[i],selectors[i],query->key,&approved->lookups[i]) ||
            !approved->lookups[i] || strlen(approved->lookups[i])!=64) return(1);
    approved->budget=20000;
    if (cmeRegOpen(snapshot->resources,snapshot->length,snapshot->digest,&approved->db,&approved->copy,
            &approved->budget)) return(1);
    result=cmeRegFindLiveRow(approved->db,approved->lookups,&approved->row);
    if (result) return(result);
    return(cmeRegLiveIdentity(approved->row,snapshot,query));
}

static void cmeRegApprovedClose(cmeRegApproved *approved, size_t length)
{
    int i;
    sqlite3_finalize(approved->row);
    sqlite3_close(approved->db);
    if (approved->copy) OPENSSL_cleanse(approved->copy,length);
    sqlite3_free(approved->copy);
    for (i=0;i<3;i++) free(approved->lookups[i]);
}

static int cmeRegMatchesApproved(sqlite3_stmt *approved, sqlite3_stmt *active)
{
    int i;
    /* SQLite assigns the local integer id independently of the release. */
    for (i=1;i<18;i++) if (cmeRegCell(approved,active,i)) return(1);
    return(0);
}

static int cmeRegActiveIdentity(const char *path, const cmeOfflineArtifact *active)
{
    struct stat parent,named,pathStatus;
    return(fstat(active->directory,&parent) || cmeCustodyPrivate(&parent) ||
        !cmeCustodyIdentity(&active->parent,&parent) ||
        fstatat(active->directory,active->name,&named,AT_SYMLINK_NOFOLLOW) ||
        !cmeCustodyIdentity(&active->status,&named) || named.st_mode!=active->status.st_mode ||
        named.st_uid!=active->status.st_uid || named.st_nlink!=1 || lstat(path,&pathStatus) ||
        !cmeCustodyIdentity(&named,&pathStatus));
}

static int cmeRegWritableDocuments(sqlite3 *db)
{
    sqlite3_stmt *stmt=NULL;
    int result=1,i;
    if (cmeCheckInternalDBSchema(db,cmeInternalDBSchemaClassResources,0) ||
        sqlite3_prepare_v2(db,"SELECT 1 FROM pragma_table_list "
            "WHERE schema='main' AND name='documents' AND type='table' AND wr=0 "
            "AND NOT EXISTS (SELECT 1 FROM main.sqlite_schema WHERE type='trigger' AND tbl_name='documents' COLLATE NOCASE)",
            -1,&stmt,NULL)!=SQLITE_OK || sqlite3_step(stmt)!=SQLITE_ROW) goto done;
    sqlite3_finalize(stmt); stmt=NULL;
    if (sqlite3_prepare_v2(db,"PRAGMA main.table_xinfo(documents)",-1,&stmt,NULL)!=SQLITE_OK) goto done;
    for (i=0;i<18;i++)
        if (sqlite3_step(stmt)!=SQLITE_ROW || sqlite3_column_int(stmt,6) ||
            sqlite3_column_int(stmt,5)!=(i==0) || (!i && (!sqlite3_column_text(stmt,2) ||
                strcmp((const char *)sqlite3_column_text(stmt,2),"INTEGER")))) goto done;
    result=(sqlite3_step(stmt)!=SQLITE_DONE);
done:
    sqlite3_finalize(stmt);
    return(result);
}

static int cmeRegActiveScope(sqlite3 *db, const cmeColumnCatalogQuery *query)
{
    static const char *sql[]={"SELECT * FROM main.organizations","SELECT * FROM main.storage"};
    static const int orgColumn[]={cmeIDDResourcesDBOrganizations_orgResourceId,cmeIDDResourcesDBStorage_orgResourceId};
    sqlite3_stmt *stmt=NULL;
    char *plain[18]={0};
    int scope,found,step,result=1;

    for (scope=0;scope<2;scope++)
    {
        found=0;
        if (sqlite3_prepare_v2(db,sql[scope],-1,&stmt,NULL)!=SQLITE_OK ||
            sqlite3_column_count(stmt)<=orgColumn[scope]) goto done;
        while ((step=sqlite3_step(stmt))==SQLITE_ROW)
        {
            cmeRegPlainFree(plain);
            if (cmeRegDecode(stmt,orgColumn[scope],query->key,query->profile,&plain[orgColumn[scope]]) ||
                strcmp(plain[orgColumn[scope]],query->organization)) continue;
            if (scope)
            {
                if (cmeRegDecode(stmt,cmeIDDResourcesDBStorage_storageId,query->key,query->profile,&plain[7])) goto done;
                if (strcmp(plain[7],query->storage)) continue;
                if (cmeRegDecode(stmt,cmeIDDResourcesDBStorage_type,query->key,query->profile,&plain[6]) ||
                    strcmp(plain[6],"local")) goto done;
            }
            if (++found!=1) goto done;
        }
        if (step!=SQLITE_DONE || found!=1) goto done;
        sqlite3_finalize(stmt); stmt=NULL;
    }
    result=0;
done:
    cmeRegPlainFree(plain);
    sqlite3_finalize(stmt);
    return(result);
}

static int cmeRegActiveConflicts(sqlite3 *db, const cmeRegApproved *approved,
    const cmeColumnCatalogSnapshot *snapshot, const cmeColumnCatalogQuery *query, sqlite3_int64 *matchingId,
    const char *destination, const char *destinationLookup, const cmeColumnRenameApply *renamed)
{
    sqlite3_stmt *stmt=NULL;
    char *plain[18]={0};
    int i,step,result=1;

    *matchingId=0;
    if (sqlite3_prepare_v2(db,"SELECT * FROM main.documents",-1,&stmt,NULL)!=SQLITE_OK ||
        cmeRegDocumentColumns(stmt)) goto done;
    while ((step=sqlite3_step(stmt))==SQLITE_ROW)
    {
        const char *orgLookup;
        cmeRegPlainFree(plain);
        if (renamed && sqlite3_column_type(stmt,0)==SQLITE_INTEGER && sqlite3_column_int64(stmt,0)==renamed->rowId)
        {
            unsigned char digest[32];
            if (*matchingId || cmeRegRenameRowDigest(stmt,renamed->rowId,NULL,NULL,digest) ||
                CRYPTO_memcmp(digest,renamed->evidence.newRow,32)) goto done;
            *matchingId=renamed->rowId;
            continue;
        }
        for (i=0;i<3;i++)
        {
            const char *lookup=cmeRegSQLText(stmt,15+i);
            if (!lookup || strcmp(lookup,approved->lookups[i])) break;
        }
        if (i==3)
        {
            if (renamed || *matchingId || sqlite3_column_type(stmt,0)!=SQLITE_INTEGER || sqlite3_column_int64(stmt,0)<1 ||
                cmeRegMatchesApproved(approved->row,stmt)) goto done;
            *matchingId=sqlite3_column_int64(stmt,0);
            continue;
        }
        if (destinationLookup)
        {
            const char *documentLookup=cmeRegSQLText(stmt,15),*storageLookup=cmeRegSQLText(stmt,16);
            orgLookup=cmeRegSQLText(stmt,17);
            if (documentLookup && !strcmp(documentLookup,destinationLookup) &&
                storageLookup && !strcmp(storageLookup,approved->lookups[1]) &&
                orgLookup && !strcmp(orgLookup,approved->lookups[2])) goto done;
        }
        /* Detect matching legacy rows even when their lookup cells are absent. */
        orgLookup=cmeRegSQLText(stmt,17);
        if (cmeRegDecode(stmt,9,query->key,query->profile,&plain[9]))
        {
            if (orgLookup && !strcmp(orgLookup,approved->lookups[2])) goto done;
            continue;
        }
        if (strcmp(plain[9],query->organization)) continue;
        if (cmeRegDecode(stmt,8,query->key,query->profile,&plain[8])) goto done;
        if (strcmp(plain[8],query->storage)) continue;
        if (cmeRegDecode(stmt,7,query->key,query->profile,&plain[7]) ||
            cmeRegDecode(stmt,5,query->key,query->profile,&plain[5]) ||
            !strcmp(plain[7],query->document) || (destination && !strcmp(plain[7],destination)) ||
            !strcmp(plain[5],snapshot->payload)) goto done;
    }
    result=(step!=SQLITE_DONE);
done:
    cmeRegPlainFree(plain);
    sqlite3_finalize(stmt);
    return(result);
}

/* The engine treats storage types other than https-archive as local paths. */
static int cmeRegExclusiveDirectory(sqlite3 *db, const cmeColumnCatalogQuery *query, const struct stat *directory)
{
    sqlite3_stmt *stmt=NULL;
    char *plain[18]={0};
    const int fields[]={6,7,8,11};
    struct stat resolved;
    int step,result=1,found=0,selected,alias;
    size_t i;

    if (sqlite3_prepare_v2(db,"SELECT * FROM main.storage",-1,&stmt,NULL)!=SQLITE_OK) goto done;
    while ((step=sqlite3_step(stmt))==SQLITE_ROW)
    {
        cmeRegPlainFree(plain);
        for (i=0;i<sizeof(fields)/sizeof(*fields);i++)
            if (cmeRegDecode(stmt,fields[i],query->key,query->profile,&plain[fields[i]])) goto done;
        selected=!strcmp(plain[7],query->storage) && !strcmp(plain[11],query->organization);
        if (!strcmp(plain[6],"https-archive"))
        {
            if (selected) goto done;
            continue;
        }
        if (plain[8][0]!='/' || stat(plain[8],&resolved) || !S_ISDIR(resolved.st_mode)) goto done;
        alias=cmeCustodyIdentity(directory,&resolved);
        if (selected!=alias || (selected && (strcmp(plain[6],"local") || ++found!=1))) goto done;
    }
    result=(step!=SQLITE_DONE || found!=1);
done:
    cmeRegPlainFree(plain);
    sqlite3_finalize(stmt);
    return(result);
}

static int cmeRegInsertApproved(sqlite3 *db, sqlite3_stmt *approved)
{
    static const char sql[]="INSERT OR ABORT INTO main.documents "
        "(userId,orgId,salt,resourceInfo,columnFile,type,documentId,storageId,orgResourceId,partMAC,"
        "totalParts,partId,lastModified,columnId,documentIdLookup,storageIdLookup,orgResourceIdLookup) "
        "VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)";
    sqlite3_stmt *stmt=NULL;
    int i,result=1;
    if (sqlite3_prepare_v2(db,sql,-1,&stmt,NULL)!=SQLITE_OK) goto done;
    for (i=1;i<18;i++) if (sqlite3_bind_value(stmt,i,sqlite3_column_value(approved,i))!=SQLITE_OK) goto done;
    result=(sqlite3_step(stmt)!=SQLITE_DONE || sqlite3_changes(db)!=1);
done:
    sqlite3_finalize(stmt);
    return(result);
}

static int cmeRegRemoveApproved(sqlite3 *db, sqlite3_int64 id)
{
    sqlite3_stmt *stmt=NULL;
    int result=1,previousChanges=sqlite3_total_changes(db);
    if (sqlite3_prepare_v2(db,"DELETE FROM main.documents WHERE id=?1",-1,&stmt,NULL)!=SQLITE_OK ||
        sqlite3_bind_int64(stmt,1,id)!=SQLITE_OK || sqlite3_step(stmt)!=SQLITE_DONE) goto done;
    /* SQLite includes foreign-key actions in the connection's total. */
    result=(sqlite3_changes(db)!=1 || sqlite3_total_changes(db)!=previousChanges+1);
done:
    sqlite3_finalize(stmt);
    return(result);
}

static int cmeRegClone(sqlite3 *source, sqlite3 *candidate, int64_t destinationRow)
{
    static const char *tables[]={"documents","users","organizations","storage","filterWhitelist","filterBlacklist","schema_meta"};
    static const int counts[]={18,12,8,12,12,12,2,4};
    sqlite3_stmt *a=NULL,*b=NULL;
    char *sql=NULL;
    size_t table,rows=0;
    int result=1,step,column;
    for (table=0;table<8;table++)
    {
        sql=table==7 ? sqlite3_mprintf("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY name COLLATE BINARY") :
            sqlite3_mprintf("SELECT * FROM \"%w\" ORDER BY %s",tables[table],table==6 ? "key COLLATE BINARY" : "id");
        if (!sql || sqlite3_prepare_v2(source,sql,-1,&a,NULL)!=SQLITE_OK) goto done;
        if (!table) { sqlite3_free(sql); sql=sqlite3_mprintf("SELECT * FROM documents WHERE id!=?1 ORDER BY id"); }
        if (!sql || sqlite3_prepare_v2(candidate,sql,-1,&b,NULL)!=SQLITE_OK ||
            (!table && sqlite3_bind_int64(b,1,destinationRow)!=SQLITE_OK) || sqlite3_column_count(a)!=counts[table] ||
            sqlite3_column_count(b)!=counts[table]) goto done;
        sqlite3_free(sql); sql=NULL;
        for (column=0;column<counts[table];column++) if (strcmp(sqlite3_column_name(a,column),sqlite3_column_name(b,column))) goto done;
        while ((step=sqlite3_step(a))==SQLITE_ROW)
        {
            if (++rows>cmeContextRegistryMaxEntries || sqlite3_step(b)!=SQLITE_ROW ||
                (!table && sqlite3_column_int64(a,0)==destinationRow) ||
                (table<6 && (sqlite3_column_type(a,0)!=SQLITE_INTEGER || sqlite3_column_int64(a,0)<1))) goto done;
            for (column=0;column<counts[table];column++) if (cmeRegCell(a,b,column)) goto done;
        }
        if (step!=SQLITE_DONE || sqlite3_step(b)!=SQLITE_DONE) goto done;
        sqlite3_finalize(a); a=NULL; sqlite3_finalize(b); b=NULL;
    }
    result=0;
done:
    sqlite3_free(sql); sqlite3_finalize(a); sqlite3_finalize(b); return(result);
}

static int cmeRegAssociations(sqlite3 *db, int destination, const cmeContextColumnRegistrationApproval *a, const char *key)
{
    sqlite3_stmt *stmt=NULL;
    char *plain[18]={0};
    static const int fields[]={5,7,8,9,14};
    size_t i,rows=0,source=0,target=0;
    int result=1,step;
    if (sqlite3_prepare_v2(db,"SELECT * FROM documents ORDER BY id",-1,&stmt,NULL)!=SQLITE_OK || sqlite3_column_count(stmt)!=18) goto done;
    while ((step=sqlite3_step(stmt))==SQLITE_ROW)
    {
        int64_t row=sqlite3_column_int64(stmt,0);
        if (sqlite3_column_type(stmt,0)!=SQLITE_INTEGER || row<1 || ++rows>cmeContextRegistryMaxEntries+1) goto done;
        for (i=0;i<5;i++) if (cmeRegDecode(stmt,fields[i],key,a->metadataProfile,&plain[fields[i]])) goto done;
        if (cmeRegLookup(stmt,key,plain)) goto done;
        if (!strcmp(plain[5],a->sourceFile) && row!=a->sourceRow) goto done;
        if (!strcmp(plain[7],a->sourceDocument) && !strcmp(plain[8],a->storageId) &&
            !strcmp(plain[9],a->organizationResource) && !strcmp(plain[14],a->columnId))
        { if (row!=a->sourceRow || ++source!=1) goto done; }
        if (!strcmp(plain[5],a->destinationFile) || !strcmp(plain[7],a->destinationDocument))
        { if (!destination || row!=a->destinationRow || ++target!=1) goto done; }
        cmeRegPlainFree(plain);
    }
    if (step!=SQLITE_DONE || source!=1 || target!=(destination ? 1U : 0U)) goto done;
    sqlite3_finalize(stmt); stmt=NULL;
    if (sqlite3_prepare_v2(db,"SELECT * FROM storage ORDER BY id",-1,&stmt,NULL)!=SQLITE_OK || sqlite3_column_count(stmt)!=12) goto done;
    rows=0; target=0;
    while ((step=sqlite3_step(stmt))==SQLITE_ROW)
    {
        if (++rows>cmeContextRegistryMaxEntries || cmeRegDecode(stmt,7,key,a->metadataProfile,&plain[7]) ||
            cmeRegDecode(stmt,11,key,a->metadataProfile,&plain[11])) goto done;
        if (!strcmp(plain[7],a->storageId) && !strcmp(plain[11],a->organizationResource))
        {
            if (++target!=1 || cmeRegDecode(stmt,6,key,a->metadataProfile,&plain[6]) || strcmp(plain[6],"local") ||
                cmeRegDecode(stmt,8,key,a->metadataProfile,&plain[8]) || strcmp(plain[8],a->storagePath)) goto done;
        }
        cmeRegPlainFree(plain);
    }
    if (step==SQLITE_DONE && target==1) result=0;
done:
    cmeRegPlainFree(plain); sqlite3_finalize(stmt); return(result);
}
#endif

static int cmeRegCatalogMatch(const cmeColumnCatalogSnapshot *snapshot, const cmeColumnCatalogQuery *query,
    const cmeOfflineArtifact *guard)
{
#if defined(HAVE_SQLITE3_DESERIALIZE)
    cmeRegApproved approved={0};
    sqlite3 *active=NULL;
    sqlite3_stmt *currentRow=NULL;
    sqlite3_int64 matchingId=0,approvedId;
    const char *selector;
    unsigned int activeBudget=20000;
    int result,renamed,flags=SQLITE_OPEN_READONLY|SQLITE_OPEN_FULLMUTEX;
#ifdef SQLITE_OPEN_NOFOLLOW
    flags|=SQLITE_OPEN_NOFOLLOW;
#endif
    result=cmeRegApprovedOpen(snapshot,query,&approved);
    if (result) goto done;
    result=1;
    if ((guard && cmeRegActiveIdentity(query->path,guard)) || sqlite3_open_v2(query->path,&active,flags,NULL)!=SQLITE_OK ||
        sqlite3_db_config(active,SQLITE_DBCONFIG_DEFENSIVE,1,NULL)!=SQLITE_OK ||
        sqlite3_exec(active,"PRAGMA trusted_schema=OFF",NULL,NULL,NULL)!=SQLITE_OK) goto done;
    sqlite3_limit(active,SQLITE_LIMIT_LENGTH,cmeContextColumnMaxCellBytes);
    sqlite3_progress_handler(active,1000,cmeRegBudget,&activeBudget);
    if (guard)
    {
        approvedId=sqlite3_column_int64(approved.row,0);
        selector=cmeRegSQLText(approved.row,7);
        renamed=selector && !strncmp(selector,cmeRenameSelectorPrefix,sizeof(cmeRenameSelectorPrefix)-1);
        if (sqlite3_exec(active,"BEGIN",NULL,NULL,NULL)!=SQLITE_OK || cmeRegWritableDocuments(active) ||
            cmeRegActiveScope(active,query) || cmeRegActiveConflicts(active,&approved,snapshot,query,&matchingId,NULL,NULL,NULL) ||
            (matchingId && renamed && matchingId!=approvedId) ||
            sqlite3_step(approved.row)!=SQLITE_DONE || cmeRegActiveIdentity(query->path,guard) ||
            cmeOfflineVerifyParent(query->path,guard)) goto done;
        result=matchingId ? 0 : cmeColumnCatalogMissing;
        goto done;
    }
    result=cmeRegFindLiveRow(active,approved.lookups,&currentRow);
    if (result) goto done;
    result=(cmeRegMatchesApproved(approved.row,currentRow) || sqlite3_step(approved.row)!=SQLITE_DONE ||
        sqlite3_step(currentRow)!=SQLITE_DONE);
done:
    sqlite3_finalize(currentRow);
    sqlite3_close(active);
    cmeRegApprovedClose(&approved,snapshot->length);
    return(result);
#else
    (void)snapshot;
    (void)query;
    (void)guard;
    return(3);
#endif
}

int cmeColumnCatalogMatch(const cmeColumnCatalogSnapshot *snapshot, const cmeColumnCatalogQuery *query)
{
    return(cmeRegCatalogMatch(snapshot,query,NULL));
}

int cmeColumnCatalogMatchScoped(const cmeColumnCatalogSnapshot *snapshot, const cmeColumnCatalogQuery *query,
    const cmeOfflineArtifact *active)
{
    return(cmeRegCatalogMatch(snapshot,query,active));
}

#if defined(HAVE_SQLITE3_DESERIALIZE)
static int cmeRegRenameRowDigest(sqlite3_stmt *row, sqlite3_int64 id, const char *selector,
    const char *lookup, unsigned char digest[32])
{
    static const unsigned char domain[]="CDSE-HKX-FLOOR2-RENAME-ROW-v1";
    static const unsigned char selectorDomain[]="CDSE-FLOOR2-RENAME-IMMUTABLE-ROW-v1";
    EVP_MD_CTX *hash=EVP_MD_CTX_new();
    unsigned char integer[8];
    unsigned int written=0;
    int column,i,result=1;

    for (i=0;i<8;i++) integer[i]=(unsigned char)((uint64_t)id>>(56-8*i));
    if (!hash || !EVP_DigestInit_ex(hash,EVP_sha256(),NULL) ||
        (id ? (!EVP_DigestUpdate(hash,domain,sizeof(domain)) || !EVP_DigestUpdate(hash,integer,sizeof(integer))) :
            !EVP_DigestUpdate(hash,selectorDomain,sizeof(selectorDomain)))) goto done;
    for (column=1;column<18;column++)
    {
        const char *value;
        uint32_t length;
        /* The payload identity is portable between the reviewed snapshot
           and active database. Exact row approvals pin the local ID separately. */
        if (!id && (column==7 || column==15)) continue;
        value=column==7 && selector ? selector : (column==15 && lookup ? lookup : cmeRegSQLText(row,column));
        if (!value) goto done;
        length=(uint32_t)strlen(value);
        for (i=0;i<4;i++) integer[i]=(unsigned char)(length>>(24-8*i));
        if (!EVP_DigestUpdate(hash,integer,4) || !EVP_DigestUpdate(hash,value,length)) goto done;
    }
    result=(!EVP_DigestFinal_ex(hash,digest,&written) || written!=32);
done:
    EVP_MD_CTX_free(hash);
    return(result);
}

static int cmeRegApprovedPayload(sqlite3_stmt *row, const cmeColumnCatalogQuery *query,
    const unsigned char *image, size_t length)
{
    char *plain[18]={0};
    int i,result=1;

    for (i=1;i<15;i++)
        if (i!=3 && cmeRegDecode(row,i,query->key,query->profile,&plain[i])) goto done;
    result=(cmeRegLookup(row,query->key,plain) || cmeRegPayloadMAC(row,image,length,query->key,plain[10]));
done:
    cmeRegPlainFree(plain);
    return(result);
}
#endif

static int cmeRegCatalogInspect(const cmeColumnCatalogSnapshot *snapshot, const cmeColumnCatalogSnapshot *active,
    const cmeColumnCatalogQuery *query, const unsigned char *image, size_t imageLength, int *present,
    const char *destination, const cmeColumnRenameApply *rename, cmeColumnRenamePreflight *proof)
{
    if (present) *present=0;
    if (proof) memset(proof,0,sizeof(*proof));
    if (!snapshot || !active || !query || !query->profile || !present ||
        cmeRegText(snapshot->payload,NAME_MAX,1) || imageLength>cmeContextColumnMaxImageBytes) return(1);
#if defined(HAVE_SQLITE3_DESERIALIZE)
    cmeRegApproved approved={0};
    sqlite3 *db=NULL;
    unsigned char *copy=NULL;
    cmeColumnRenamePreflight checked={0};
    char *destinationLookup=NULL;
    unsigned int budget=20000;
    sqlite3_int64 matchingId=0;
    int result=1;

    if (cmeRegApprovedOpen(snapshot,query,&approved)) goto done;
    if (destination && (cmeRegText(destination,128,0) || !strcmp(destination,query->document) ||
        cmeGetProtectDBLookupValue("documentId",destination,query->key,&destinationLookup) ||
        !destinationLookup || strlen(destinationLookup)!=64 ||
        !CRYPTO_memcmp(destinationLookup,approved.lookups[0],64) ||
        (rename && strcmp(rename->lookup,destinationLookup)))) goto done;
    if (cmeRegApprovedPayload(approved.row,query,image,imageLength) ||
        cmeRegOpen(active->resources,active->length,active->digest,&db,&copy,&budget) ||
        cmeRegWritableDocuments(db) || cmeRegActiveScope(db,query) ||
        cmeRegActiveConflicts(db,&approved,snapshot,query,&matchingId,destination,destinationLookup,rename) ||
        (proof && (!matchingId || cmeRegRenameRowDigest(approved.row,matchingId,NULL,NULL,checked.oldRow))) ||
        (destination && cmeRegRenameRowDigest(approved.row,0,NULL,NULL,checked.selectorBinding)) ||
        sqlite3_step(approved.row)!=SQLITE_DONE) goto done;
    if (proof)
    {
        checked.rowId=matchingId;
        if (destination) memcpy(checked.lookup,destinationLookup,sizeof(checked.lookup));
        *proof=checked;
    }
    *present=(matchingId!=0);
    result=0;
done:
    free(destinationLookup);
    sqlite3_close(db);
    if (copy) OPENSSL_cleanse(copy,active->length);
    sqlite3_free(copy);
    cmeRegApprovedClose(&approved,snapshot->length);
    return(result);
#else
    (void)image;
    (void)destination;
    (void)rename;
    return(3);
#endif
}

int cmeColumnCatalogPreview(const cmeColumnCatalogSnapshot *snapshot, const cmeColumnCatalogSnapshot *active,
    const cmeColumnCatalogQuery *query, const unsigned char *image, size_t imageLength, int *present)
{
    return(cmeRegCatalogInspect(snapshot,active,query,image,imageLength,present,NULL,NULL,NULL));
}

int cmeColumnCatalogRenamedDeleteInspect(const cmeColumnCatalogSnapshot *snapshot, const cmeColumnCatalogSnapshot *active,
    const cmeColumnCatalogQuery *query, const cmeContextV2Buffer *payload, const char *destination,
    const cmeColumnRenameApply *rename, int *present)
{
    if (!payload || !destination || !rename) return(1);
    return(cmeRegCatalogInspect(snapshot,active,query,payload->bytes,payload->length,present,destination,rename,NULL));
}

int cmeColumnCatalogRenamePreflight(const cmeColumnCatalogSnapshot *snapshot, const cmeColumnCatalogSnapshot *active,
    const cmeColumnCatalogQuery *query, const unsigned char *image, size_t imageLength,
    const char *destination, cmeColumnRenamePreflight *proof)
{
    int present;
    if (!destination || !proof) return(1);
    return(cmeRegCatalogInspect(snapshot,active,query,image,imageLength,&present,destination,NULL,proof));
}

int cmeColumnCatalogDeletePreflight(const cmeColumnCatalogSnapshot *snapshot, const cmeColumnCatalogSnapshot *active,
    const cmeColumnCatalogQuery *query, const unsigned char *image, size_t imageLength,
    sqlite3_int64 *rowId, unsigned char rowDigest[32])
{
    cmeColumnRenamePreflight proof;
    int present,result;

    result=cmeRegCatalogInspect(snapshot,active,query,image,imageLength,&present,NULL,NULL,&proof);
    *rowId=proof.rowId;
    memcpy(rowDigest,proof.oldRow,32);
    return(result);
}

int cmeColumnCatalogRenameReplacement(const cmeColumnCatalogSnapshot *snapshot, const cmeColumnCatalogQuery *query,
    const cmeColumnRenamePreflight *proof, const char *destination, const char *selector, unsigned char newRow[32])
{
    memset(newRow,0,32);
#if defined(HAVE_SQLITE3_DESERIALIZE)
    cmeRegApproved approved={0};
    unsigned char oldRow[32],binding[32],replacement[32];
    char document[129],*lookup=NULL;
    int result=1;

    if (proof->rowId<1 || cmeRegApprovedOpen(snapshot,query,&approved) ||
        cmeRegRenameRowDigest(approved.row,proof->rowId,NULL,NULL,oldRow) || CRYPTO_memcmp(oldRow,proof->oldRow,32) ||
        cmeRegRenameRowDigest(approved.row,0,NULL,NULL,binding) || CRYPTO_memcmp(binding,proof->selectorBinding,32) ||
        cmeColumnRenameSelectorOpen(selector,query->key,binding,document) || strcmp(document,destination) ||
        cmeGetProtectDBLookupValue("documentId",document,query->key,&lookup) || !lookup ||
        strlen(lookup)!=64 || CRYPTO_memcmp(lookup,proof->lookup,64) ||
        cmeRegRenameRowDigest(approved.row,proof->rowId,selector,lookup,replacement) ||
        sqlite3_step(approved.row)!=SQLITE_DONE) goto done;
    memcpy(newRow,replacement,32);
    result=0;
done:
    OPENSSL_cleanse(document,sizeof(document));
    free(lookup);
    cmeRegApprovedClose(&approved,snapshot->length);
    return(result);
#else
    (void)snapshot; (void)query; (void)proof; (void)destination; (void)selector;
    return(3);
#endif
}

int cmeColumnCatalogRenameApply(const cmeColumnCatalogSnapshot *snapshot, const cmeColumnCatalogQuery *query,
    const cmeOfflineArtifact *guard, const char *destination, const cmeColumnRenameApply *rename,
    const cmeContextV2Buffer *payload, int (*catalogStep)(void *, int), void *context)
{
#if defined(HAVE_SQLITE3_DESERIALIZE)
    cmeRegApproved approved={0};
    sqlite3 *db=NULL;
    sqlite3_stmt *stmt=NULL;
    sqlite3_int64 matchingId;
    unsigned char digest[32],binding[32];
    char document[129],*lookup=NULL;
    unsigned int budget=20000;
    int result=1,replaced,changes;
    int flags=SQLITE_OPEN_READWRITE|SQLITE_OPEN_FULLMUTEX;
#ifdef SQLITE_OPEN_NOFOLLOW
    flags|=SQLITE_OPEN_NOFOLLOW;
#endif
    if (!catalogStep || rename->rowId<1 || cmeRegApprovedOpen(snapshot,query,&approved) ||
        (payload && cmeRegApprovedPayload(approved.row,query,payload->bytes,payload->length)) ||
        cmeRegRenameRowDigest(approved.row,rename->rowId,NULL,NULL,digest) ||
        CRYPTO_memcmp(digest,rename->evidence.oldRow,32) ||
        cmeRegRenameRowDigest(approved.row,0,NULL,NULL,binding) ||
        cmeColumnRenameSelectorOpen(rename->selector,query->key,binding,document) || strcmp(document,destination) ||
        cmeGetProtectDBLookupValue("documentId",document,query->key,&lookup) || !lookup ||
        strcmp(lookup,rename->lookup) || !strcmp(lookup,approved.lookups[0]) ||
        cmeRegRenameRowDigest(approved.row,rename->rowId,rename->selector,lookup,digest) ||
        CRYPTO_memcmp(digest,rename->evidence.newRow,32) || cmeRegActiveIdentity(query->path,guard)) goto done;
    if (sqlite3_open_v2(query->path,&db,flags,NULL)!=SQLITE_OK ||
        sqlite3_db_config(db,SQLITE_DBCONFIG_DEFENSIVE,1,NULL)!=SQLITE_OK) goto done;
    sqlite3_limit(db,SQLITE_LIMIT_LENGTH,cmeContextColumnMaxCellBytes);
    sqlite3_progress_handler(db,1000,cmeRegBudget,&budget);
    if (sqlite3_exec(db,"PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA synchronous=EXTRA;"
            "PRAGMA cache_spill=OFF; BEGIN IMMEDIATE",NULL,NULL,NULL)!=SQLITE_OK ||
        cmeOfflineVerify(guard) || cmeRegWritableDocuments(db) || cmeRegActiveScope(db,query) ||
        sqlite3_prepare_v2(db,"SELECT * FROM main.documents WHERE id=?1",-1,&stmt,NULL)!=SQLITE_OK ||
        cmeRegDocumentColumns(stmt) || sqlite3_bind_int64(stmt,1,rename->rowId)!=SQLITE_OK ||
        sqlite3_step(stmt)!=SQLITE_ROW || cmeRegRenameRowDigest(stmt,rename->rowId,NULL,NULL,digest) ||
        sqlite3_step(stmt)!=SQLITE_DONE) goto done;
    sqlite3_finalize(stmt); stmt=NULL;
    replaced=!CRYPTO_memcmp(digest,rename->evidence.newRow,32);
    if ((!replaced && (CRYPTO_memcmp(digest,rename->evidence.oldRow,32) ||
            CRYPTO_memcmp(guard->digest,rename->oldDatabase,32))) ||
        cmeRegActiveConflicts(db,&approved,snapshot,query,&matchingId,destination,lookup,replaced ? rename : NULL) ||
        matchingId!=rename->rowId) goto done;
    result=catalogStep(context,replaced);
    if (result) goto done;
    result=1;
    if (!replaced)
    {
        changes=sqlite3_total_changes(db);
        if (sqlite3_prepare_v2(db,"UPDATE OR ABORT main.documents SET documentId=?1,documentIdLookup=?2 WHERE id=?3",
                -1,&stmt,NULL)!=SQLITE_OK || sqlite3_bind_text(stmt,1,rename->selector,-1,SQLITE_STATIC)!=SQLITE_OK ||
            sqlite3_bind_text(stmt,2,lookup,-1,SQLITE_STATIC)!=SQLITE_OK ||
            sqlite3_bind_int64(stmt,3,rename->rowId)!=SQLITE_OK || sqlite3_step(stmt)!=SQLITE_DONE ||
            sqlite3_changes(db)!=1 || sqlite3_total_changes(db)-changes!=1 ||
            cmeRegActiveConflicts(db,&approved,snapshot,query,&matchingId,destination,lookup,rename) ||
            matchingId!=rename->rowId) goto done;
        sqlite3_finalize(stmt); stmt=NULL;
    }
    result=(cmeRegActiveIdentity(query->path,guard) || cmeOfflineVerifyFile(guard) ||
        sqlite3_exec(db,"COMMIT",NULL,NULL,NULL)!=SQLITE_OK);
done:
    sqlite3_finalize(stmt);
    if (db && !sqlite3_get_autocommit(db)) sqlite3_exec(db,"ROLLBACK",NULL,NULL,NULL);
    sqlite3_close(db);
    OPENSSL_cleanse(document,sizeof(document)); free(lookup);
    cmeRegApprovedClose(&approved,snapshot->length);
    return(result);
#else
    (void)snapshot; (void)query; (void)guard; (void)destination; (void)rename; (void)payload;
    (void)catalogStep; (void)context;
    return(3);
#endif
}

static int cmeRegCatalogUpdate(const cmeColumnCatalogSnapshot *snapshot, const cmeColumnCatalogQuery *query,
    const cmeOfflineArtifact *guard, cmeColumnCatalogAction action, const int *expectedPresent,
    const cmeColumnDeleteRow *retirement, const struct stat *directory,
    const char *destination, const cmeColumnRenameApply *rename, int (*recheck)(void *), void *context)
{
#if defined(HAVE_SQLITE3_DESERIALIZE)
    cmeRegApproved approved={0};
    sqlite3 *active=NULL;
    sqlite3_stmt *currentRow=NULL;
    unsigned char digest[32];
    unsigned int budget=20000;
    sqlite3_int64 matchingId;
    int result=1,flags=SQLITE_OPEN_READWRITE|SQLITE_OPEN_FULLMUTEX;
#ifdef SQLITE_OPEN_NOFOLLOW
    flags|=SQLITE_OPEN_NOFOLLOW;
#endif
    if (!recheck || (action!=cmeColumnCatalogRegister && action!=cmeColumnCatalogUnregister) ||
        cmeRegApprovedOpen(snapshot,query,&approved) || cmeOfflineVerify(guard) ||
        cmeRegActiveIdentity(query->path,guard) || sqlite3_open_v2(query->path,&active,flags,NULL)!=SQLITE_OK ||
        sqlite3_db_config(active,SQLITE_DBCONFIG_DEFENSIVE,1,NULL)!=SQLITE_OK) goto done;
    sqlite3_limit(active,SQLITE_LIMIT_LENGTH,cmeContextColumnMaxCellBytes);
    sqlite3_progress_handler(active,1000,cmeRegBudget,&budget);
    /* Keep modified pages in memory until the final proof check. */
    if (expectedPresent && sqlite3_exec(active,"PRAGMA cache_spill=OFF",NULL,NULL,NULL)!=SQLITE_OK) goto done;
    if (sqlite3_exec(active,"PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA synchronous=EXTRA; BEGIN IMMEDIATE",
            NULL,NULL,NULL)!=SQLITE_OK || cmeRegActiveIdentity(query->path,guard) ||
        (expectedPresent && cmeOfflineVerify(guard)) ||
        cmeRegWritableDocuments(active) || cmeRegActiveScope(active,query) ||
        cmeRegActiveConflicts(active,&approved,snapshot,query,&matchingId,destination,rename ? rename->lookup : NULL,rename) ||
        (expectedPresent && *expectedPresent!=(matchingId!=0)) ||
        (directory && cmeRegExclusiveDirectory(active,query,directory))) goto done;
    if (retirement)
    {
        if (cmeRegRenameRowDigest(approved.row,retirement->rowId,rename ? rename->selector : NULL,
                rename ? rename->lookup : NULL,digest) ||
            CRYPTO_memcmp(digest,retirement->rowDigest,32)) goto done;
        if (matchingId)
        {
            if (matchingId!=retirement->rowId || CRYPTO_memcmp(guard->digest,retirement->oldDatabase,32)) goto done;
        }
        else
        {
            if (sqlite3_prepare_v2(active,"SELECT 1 FROM main.documents WHERE id=?1",-1,&currentRow,NULL)!=SQLITE_OK ||
                sqlite3_bind_int64(currentRow,1,retirement->rowId)!=SQLITE_OK ||
                sqlite3_step(currentRow)!=SQLITE_DONE) goto done;
            sqlite3_finalize(currentRow); currentRow=NULL;
        }
    }
    if (action==cmeColumnCatalogUnregister)
    {
        if ((matchingId && cmeRegRemoveApproved(active,matchingId)) ||
            cmeRegFindLiveRow(active,approved.lookups,&currentRow)!=cmeColumnCatalogMissing) goto done;
    }
    else if ((!matchingId && cmeRegInsertApproved(active,approved.row)) ||
        cmeRegFindLiveRow(active,approved.lookups,&currentRow) ||
        cmeRegMatchesApproved(approved.row,currentRow) || sqlite3_step(currentRow)!=SQLITE_DONE) goto done;
    if (sqlite3_step(approved.row)!=SQLITE_DONE) goto done;
    sqlite3_finalize(currentRow); currentRow=NULL;
    result=recheck(context);
    if (result) goto done;
    result=(cmeRegActiveIdentity(query->path,guard) || (expectedPresent && cmeOfflineVerifyFile(guard)) ||
        sqlite3_exec(active,"COMMIT",NULL,NULL,NULL)!=SQLITE_OK);
done:
    sqlite3_finalize(currentRow);
    if (active && !sqlite3_get_autocommit(active)) sqlite3_exec(active,"ROLLBACK",NULL,NULL,NULL);
    sqlite3_close(active);
    cmeRegApprovedClose(&approved,snapshot->length);
    return(result);
#else
    (void)snapshot;
    (void)query;
    (void)guard;
    (void)action;
    (void)expectedPresent;
    (void)retirement;
    (void)directory;
    (void)destination;
    (void)rename;
    (void)recheck;
    (void)context;
    return(3);
#endif
}

int cmeColumnCatalogUpdate(const cmeColumnCatalogSnapshot *snapshot, const cmeColumnCatalogQuery *query,
    const cmeOfflineArtifact *guard, cmeColumnCatalogAction action, const int *expectedPresent,
    int (*recheck)(void *), void *context)
{
    return(cmeRegCatalogUpdate(snapshot,query,guard,action,expectedPresent,NULL,NULL,NULL,NULL,recheck,context));
}

int cmeColumnCatalogDeleteRow(const cmeColumnCatalogSnapshot *snapshot, const cmeColumnCatalogQuery *query,
    const cmeOfflineArtifact *active, const cmeColumnDeleteRow *row, int present, const struct stat *directory,
    const char *destination, const cmeColumnRenameApply *rename, int (*recheck)(void *), void *context)
{
    if (!row || row->rowId<1 || (!!destination!=!!rename)) return(1);
    return(cmeRegCatalogUpdate(snapshot,query,active,cmeColumnCatalogUnregister,&present,row,directory,
        destination,rename,recheck,context));
}

static int cmeRegCheck(cmeContextManager *manager, const cmeContextCopyTarget *target,
    const cmeContextColumnTransformApproval *transform, const cmeContextColumnRegistrationApproval *approval,
    const cmeContextColumnRegistrationInputs *in)
{
    unsigned char digest[32];
    int result=1;
    if (!in || !in->source || in->sourceLength<100 || in->sourceLength>cmeContextColumnMaxBytes || !in->candidate ||
        in->candidateLength<4096 || in->candidateLength>cmeContextColumnMaxImageBytes || !in->registrationKey ||
        !*in->registrationKey || strnlen(in->registrationKey,257)>256 ||
        cmeContextColumnRegistrationDigest(transform,approval,digest) || CRYPTO_memcmp(digest,transform->registrationEvidenceDigest,32)) return(1);
    result=cmeContextCopyTargetCheck(manager,target); if (result) return(result);
#if defined(HAVE_SQLITE3_DESERIALIZE)
    {
        sqlite3 *db[2]={NULL,NULL}; unsigned char *copy[2]={NULL,NULL};
        unsigned int budgets[2]={20000,20000};
        char *source[18]={0},*destination[18]={0};
        static const int preserved[]={1,2,4,8,9,11,12,13,14};
        size_t i;
        result=1;
        if (cmeRegHash(in->source,in->sourceLength,transform->sourceDigest) || cmeRegHash(in->candidate,in->candidateLength,transform->candidateDigest) ||
            cmeRegOpen(in->sourceResources,in->sourceResourcesLength,approval->sourceResourcesDigest,&db[0],&copy[0],&budgets[0]) ||
            cmeRegOpen(in->candidateResources,in->candidateResourcesLength,approval->candidateResourcesDigest,&db[1],&copy[1],&budgets[1]) ||
            cmeRegClone(db[0],db[1],approval->destinationRow) || cmeRegRow(db[0],0,approval,in,source) ||
            cmeRegRow(db[1],1,approval,in,destination) || cmeRegAssociations(db[0],0,approval,in->registrationKey) ||
            cmeRegAssociations(db[1],1,approval,in->registrationKey)) goto done;
        for (i=0;i<sizeof(preserved)/sizeof(*preserved);i++) if (strcmp(source[preserved[i]],destination[preserved[i]])) goto done;
        result=cmeContextCopyTargetCheck(manager,target);
done:
        cmeRegPlainFree(source); cmeRegPlainFree(destination);
        for (i=0;i<2;i++)
        {
            sqlite3_close(db[i]);
            if (copy[i]) OPENSSL_cleanse(copy[i],i ? in->candidateResourcesLength : in->sourceResourcesLength);
            sqlite3_free(copy[i]);
        }
    }
#else
    result=3;
#endif
    return(result);
}

int cmeContextColumnRegisteredPrepare(cmeContextManager *manager, const cmeContextCopyTarget *target,
    const cmeContextColumnTransformApproval *transform, const cmeContextColumnRegistrationApproval *approval,
    const cmeContextColumnRegistrationInputs *inputs, cmeContextV2Buffer *receipt, unsigned char receiptDigest[32])
{
    int result;
    if (receipt) memset(receipt,0,sizeof(*receipt));
    if (receiptDigest) memset(receiptDigest,0,32);
    if (!receipt || !receiptDigest) return(1);
    result=cmeRegCheck(manager,target,transform,approval,inputs); if (result) return(result);
    result=cmeContextColumnTransformPrepare(manager,target,transform,inputs->source,inputs->sourceLength,inputs->sourceKey,
        inputs->candidate,inputs->candidateLength,inputs->password,inputs->passwordLength,receipt,receiptDigest);
    if (!result) result=cmeContextCopyTargetCheck(manager,target);
    if (result) { cmeContextV2BufferFree(receipt); memset(receiptDigest,0,32); }
    return(result);
}

int cmeContextColumnRegisteredVerify(cmeContextManager *manager, const cmeContextCopyTarget *target,
    const cmeContextColumnTransformApproval *transform, const cmeContextColumnRegistrationApproval *approval,
    const cmeContextColumnRegistrationInputs *inputs,
    const unsigned char *receipt, size_t receiptLength, const unsigned char receiptDigest[32])
{
    int result=cmeRegCheck(manager,target,transform,approval,inputs);
    if (!result) result=cmeContextColumnTransformVerify(manager,target,transform,inputs->source,inputs->sourceLength,inputs->sourceKey,
        inputs->candidate,inputs->candidateLength,inputs->password,inputs->passwordLength,receipt,receiptLength,receiptDigest);
    if (!result) result=cmeContextCopyTargetCheck(manager,target);
    return(result);
}

int cmeContextColumnExportDigest(const cmeContextColumnTransformApproval *transform,
    const cmeContextColumnRegistrationApproval *registration,
    const cmeContextColumnExportArtifact *companions, size_t count, unsigned char digest[32])
{
    static const unsigned char domain[]="CDSE-HKX-COLUMN-EXPORT-v1";
    static const unsigned char profiledDomain[]="CDSE-HKX-COLUMN-EXPORT-v2";
    EVP_MD_CTX *hash=NULL;
    unsigned char pin[32],number[8];
    unsigned int written=0;
    size_t i,j,n,total=0,roles=0,logs=0;
    int result=1,profiled=0,selected=0;
    if (digest) memset(digest,0,32);
    if (!digest || !companions || count<3 || count>cmeContextRegistryMaxEntries+2 ||
        cmeContextColumnRegistrationDigest(transform,registration,pin)) goto done;
    for (i=0;i<count;i++) if (companions[i].legacyProfile) { profiled=1; break; }
    hash=EVP_MD_CTX_new();
    if (!hash || !EVP_DigestInit_ex(hash,EVP_sha256(),NULL) ||
        !EVP_DigestUpdate(hash,profiled ? profiledDomain : domain,sizeof(domain)) ||
        !EVP_DigestUpdate(hash,pin,32)) goto done;
    for (j=0;j<8;j++) number[j]=(unsigned char)((uint64_t)count>>(8*(7-j)));
    if (!EVP_DigestUpdate(hash,number,8)) goto done;
    for (i=0;i<count;i++)
    {
        const cmeContextColumnExportArtifact *entry=&companions[i];
        int internal=entry->name && (!strcmp(entry->name,"RolesDB") || !strcmp(entry->name,"LogsDB"));
        unsigned char profile=0;
        if (!entry->name || (!internal && cmeRegText(entry->name,255,1)) ||
            (i && strcmp(companions[i-1].name,entry->name)>=0) ||
            entry->length>cmeContextColumnMaxImageBytes || (internal && entry->length>cmeContextColumnMaxBytes) ||
            entry->length>cmeContextColumnExportMaxBytes-total) goto done;
        if (entry->legacyProfile)
        {
            if (internal || !entry->length || entry->length>cmeContextColumnMaxBytes) goto done;
            if (!strcmp(entry->legacyProfile,"aes-256-gcm")) profile=1;
            else if (!strcmp(entry->legacyProfile,"aes-256-cbc")) profile=2;
            else goto done;
        }
        if (profiled && !internal && !profile) goto done;
        if (!strcmp(entry->name,registration->sourceFile))
        {
            if (profiled && strcmp(entry->legacyProfile,transform->sourceProfile)) goto done;
            selected=1;
        }
        total+=entry->length; n=strlen(entry->name);
        roles+=!strcmp(entry->name,"RolesDB"); logs+=!strcmp(entry->name,"LogsDB");
        number[0]=(unsigned char)(n>>8); number[1]=(unsigned char)n;
        if (!EVP_DigestUpdate(hash,number,2) || !EVP_DigestUpdate(hash,entry->name,n)) goto done;
        for (j=0;j<8;j++) number[j]=(unsigned char)((uint64_t)entry->length>>(8*(7-j)));
        if (!EVP_DigestUpdate(hash,number,8) || !EVP_DigestUpdate(hash,entry->digest,32)) goto done;
        if (profiled && !EVP_DigestUpdate(hash,&profile,1)) goto done;
    }
    if (roles!=1 || logs!=1 || (profiled && !selected) || !EVP_DigestFinal_ex(hash,pin,&written) || written!=32) goto done;
    memcpy(digest,pin,32); result=0;
done:
    EVP_MD_CTX_free(hash); OPENSSL_cleanse(pin,sizeof(pin)); return(result);
}

#if defined(HAVE_SQLITE3_DESERIALIZE)
static const cmeContextColumnExportArtifact *cmeExportFind(const cmeContextColumnExportInputs *export, const char *name)
{
    size_t left=0,right=export->count;
    while (left<right)
    {
        size_t middle=left+(right-left)/2;
        int order=strcmp(export->companions[middle].name,name);
        if (!order) return(&export->companions[middle]);
        if (order<0) left=middle+1; else right=middle;
    }
    return(NULL);
}

static int cmeExportInternal(const cmeContextColumnExportArtifact *entry)
{
    sqlite3 *db=NULL;
    sqlite3_stmt *stmt=NULL;
    unsigned char *copy=NULL;
    unsigned int budget=20000;
    int result=1;
    if (entry->length<100 || !entry->source || !(copy=sqlite3_malloc64(entry->length))) goto done;
    memcpy(copy,entry->source,entry->length);
    if (memcmp(copy,"SQLite format 3",16) || copy[18]!=1 || copy[19]!=1 || sqlite3_open(":memory:",&db)!=SQLITE_OK ||
        sqlite3_deserialize(db,"main",copy,entry->length,entry->length,SQLITE_DESERIALIZE_READONLY)!=SQLITE_OK) goto done;
    sqlite3_limit(db,SQLITE_LIMIT_LENGTH,cmeContextColumnMaxCellBytes); sqlite3_limit(db,SQLITE_LIMIT_COLUMN,32);
    sqlite3_limit(db,SQLITE_LIMIT_SQL_LENGTH,65536); sqlite3_progress_handler(db,1000,cmeRegBudget,&budget);
    if (sqlite3_db_config(db,SQLITE_DBCONFIG_DEFENSIVE,1,NULL)!=SQLITE_OK ||
        sqlite3_exec(db,"PRAGMA trusted_schema=OFF; PRAGMA query_only=ON",NULL,NULL,NULL)!=SQLITE_OK ||
        cmeCheckInternalDBSchema(db,entry->name,0) || sqlite3_prepare_v2(db,
        "SELECT 1 FROM sqlite_master WHERE type NOT IN ('table','index') UNION ALL "
        "SELECT 1 FROM pragma_table_list WHERE schema='main' AND type IN ('virtual','shadow')",-1,&stmt,NULL)!=SQLITE_OK ||
        sqlite3_step(stmt)!=SQLITE_DONE) goto done;
    sqlite3_finalize(stmt); stmt=NULL;
    if (sqlite3_prepare_v2(db,"PRAGMA integrity_check",-1,&stmt,NULL)!=SQLITE_OK || sqlite3_step(stmt)!=SQLITE_ROW ||
        !sqlite3_column_text(stmt,0) || strcmp((const char *)sqlite3_column_text(stmt,0),"ok") || sqlite3_step(stmt)!=SQLITE_DONE) goto done;
    result=0;
done:
    sqlite3_finalize(stmt); sqlite3_close(db);
    if (copy) OPENSSL_cleanse(copy,entry->length);
    sqlite3_free(copy); return(result);
}

static int cmeExportPartNumber(const char *text)
{
    char *end;
    long number;
    if (*text<'1' || *text>'9') return(0);
    number=strtol(text,&end,10);
    return(*end || number<1 || number>cmeContextRegistryMaxEntries ? 0 : (int)number);
}

static int cmeExportRawCheck(const cmeContextColumnExportArtifact *entry, const char *key, const char *rowSalt)
{
    EVP_ENCODE_CTX *decoder=NULL;
    unsigned char *ciphertext=NULL,*plaintext=NULL;
    char *salt=NULL;
    int ciphertextLength=0,tail=0,plaintextLength=0,result=1;
    /* EVP_DecodeUpdate permits 80 bytes of output headroom. */
    if (!key || !*key || strnlen(key,257)>256 || !rowSalt || !(salt=strdup(rowSalt)) ||
        !(decoder=EVP_ENCODE_CTX_new()) || !(ciphertext=malloc(entry->length+80))) goto done;
    EVP_DecodeInit(decoder);
    if (EVP_DecodeUpdate(decoder,ciphertext,&ciphertextLength,entry->source,(int)entry->length)<0 ||
        EVP_DecodeFinal(decoder,ciphertext+ciphertextLength,&tail)<0) goto done;
    ciphertextLength+=tail;
    if (ciphertextLength>0 && (ciphertextLength<cmeHerraduraKExFrameMagicLen-1 ||
        memcmp(ciphertext,cmeHerraduraKExFrameMagic,cmeHerraduraKExFrameMagicLen-1)) &&
        !cmeCipherByteString(ciphertext,&plaintext,(unsigned char **)&salt,ciphertextLength,&plaintextLength,
            entry->legacyProfile,key,'d') && plaintext && plaintextLength>0) result=0;
done:
    if (plaintext && plaintextLength>0) OPENSSL_cleanse(plaintext,(size_t)plaintextLength);
    free(plaintext); free(ciphertext); free(salt); EVP_ENCODE_CTX_free(decoder); return(result);
}
#endif

int cmeContextColumnExportCheck(const cmeContextColumnTransformApproval *transform,
    const cmeContextColumnRegistrationApproval *registration,
    const cmeContextColumnRegistrationInputs *inputs, const cmeContextColumnExportInputs *export)
{
    unsigned char digest[32];
    size_t i;
    if (!inputs || !inputs->registrationKey || !*inputs->registrationKey || strnlen(inputs->registrationKey,257)>256 ||
        !export || cmeContextColumnExportDigest(transform,registration,export->companions,export->count,digest) ||
        CRYPTO_memcmp(digest,export->approvalDigest,32)) return(1);
#if defined(HAVE_SQLITE3_DESERIALIZE)
    {
        sqlite3 *db=NULL,*inventory=NULL;
        sqlite3_stmt *read=NULL,*insert=NULL,*check=NULL;
        unsigned char *copy=NULL;
        char *plain[18]={0};
        unsigned int budget=20000,inventoryBudget=20000;
        size_t rows=0;
        int result=1,step;
        for (i=0;i<export->count;i++)
        {
            const cmeContextColumnExportArtifact *entry=&export->companions[i];
            if (!entry->source || !entry->candidate || cmeRegHash(entry->source,entry->length,entry->digest) ||
                cmeRegHash(entry->candidate,entry->length,entry->digest) ||
                ((!strcmp(entry->name,"RolesDB") || !strcmp(entry->name,"LogsDB")) && cmeExportInternal(entry))) goto done;
        }
        if (cmeRegOpen(inputs->sourceResources,inputs->sourceResourcesLength,registration->sourceResourcesDigest,&db,&copy,&budget) ||
            sqlite3_open(":memory:",&inventory)!=SQLITE_OK) goto done;
        sqlite3_limit(inventory,SQLITE_LIMIT_LENGTH,cmeContextColumnMaxCellBytes);
        sqlite3_progress_handler(inventory,1000,cmeRegBudget,&inventoryBudget);
        if (sqlite3_exec(inventory,"PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;"
            "CREATE TABLE parts(name TEXT PRIMARY KEY,doc TEXT,storage TEXT,org TEXT,col TEXT,part INTEGER,"
            "total INTEGER,kind TEXT,profile TEXT,UNIQUE(doc,storage,org,col,part));"
            "CREATE TABLE stores(storage TEXT,org TEXT,PRIMARY KEY(storage,org));",NULL,NULL,NULL)!=SQLITE_OK ||
            sqlite3_prepare_v2(db,"SELECT * FROM documents ORDER BY id",-1,&read,NULL)!=SQLITE_OK ||
            sqlite3_prepare_v2(inventory,"INSERT INTO parts VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",-1,&insert,NULL)!=SQLITE_OK) goto done;
        while ((step=sqlite3_step(read))==SQLITE_ROW)
        {
            static const int fields[]={5,7,8,9,14};
            const cmeContextColumnExportArtifact *entry;
            int part,total,raw;
            if (++rows>cmeContextRegistryMaxEntries) goto done;
            for (i=1;i<15;i++) if (i!=3 && cmeRegDecode(read,(int)i,inputs->registrationKey,registration->metadataProfile,&plain[i])) goto done;
            raw=!strcmp(plain[6],"file.raw");
            total=cmeExportPartNumber(plain[11]); part=cmeExportPartNumber(plain[12]);
            if (cmeRegText(plain[5],255,1) || (!raw && strcmp(plain[6],"file.csv")) || !part || part>total ||
                cmeRegLookup(read,inputs->registrationKey,plain) || !(entry=cmeExportFind(export,plain[5]))) goto done;
            for (i=1;i<5;i++) if (cmeRegText(plain[fields[i]],128,0)) goto done;
            if ((raw && (total!=1 || strcmp(plain[14],"1"))) ||
                (total>1 && !cmeExportPartNumber(plain[14])) ||
                ((raw || total>1) && !entry->legacyProfile) ||
                ((raw || total>1) && !strcmp(entry->name,registration->sourceFile)) ||
                cmeRegPayloadMAC(read,entry->source,entry->length,inputs->registrationKey,plain[10])) goto done;
            if (raw && cmeExportRawCheck(entry,inputs->sourceKey,cmeRegSQLText(read,3))) goto done;
            if (!raw && entry->legacyProfile && strcmp(entry->name,registration->sourceFile) &&
                cmeContextColumnLegacyCheck(entry->source,entry->length,entry->digest,inputs->sourceKey,entry->legacyProfile))
                goto done;
            for (i=0;i<5;i++) if (sqlite3_bind_text(insert,(int)i+1,plain[fields[i]],-1,SQLITE_TRANSIENT)!=SQLITE_OK) goto done;
            if (sqlite3_bind_int(insert,6,part)!=SQLITE_OK || sqlite3_bind_int(insert,7,total)!=SQLITE_OK ||
                sqlite3_bind_text(insert,8,plain[6],-1,SQLITE_TRANSIENT)!=SQLITE_OK ||
                sqlite3_bind_text(insert,9,entry->legacyProfile,-1,SQLITE_TRANSIENT)!=SQLITE_OK ||
                sqlite3_step(insert)!=SQLITE_DONE || sqlite3_reset(insert)!=SQLITE_OK) goto done;
            cmeRegPlainFree(plain);
        }
        if (step!=SQLITE_DONE || rows+2!=export->count) goto done;
        sqlite3_finalize(read); read=NULL; sqlite3_finalize(insert); insert=NULL;
        if (sqlite3_prepare_v2(inventory,"SELECT 1 FROM parts GROUP BY doc,storage,org "
            "HAVING min(kind)<>max(kind) OR min(total)<>max(total) OR (max(total)>1 AND "
            "(min(profile)<>max(profile) OR count(*)<>max(total)*max(CAST(col AS INTEGER))))",
            -1,&check,NULL)!=SQLITE_OK || sqlite3_step(check)!=SQLITE_DONE) goto done;
        sqlite3_finalize(check); check=NULL;
        if (sqlite3_prepare_v2(db,"SELECT * FROM storage ORDER BY id",-1,&read,NULL)!=SQLITE_OK ||
            sqlite3_prepare_v2(inventory,"INSERT INTO stores VALUES(?1,?2)",-1,&insert,NULL)!=SQLITE_OK) goto done;
        rows=0;
        while ((step=sqlite3_step(read))==SQLITE_ROW)
        {
            static const int fields[]={6,7,8,11};
            if (++rows>cmeContextRegistryMaxEntries) goto done;
            for (i=0;i<4;i++) if (cmeRegDecode(read,fields[i],inputs->registrationKey,registration->metadataProfile,&plain[fields[i]])) goto done;
            if (strcmp(plain[6],"local") || strcmp(plain[8],registration->storagePath) ||
                cmeRegText(plain[7],128,0) || cmeRegText(plain[11],128,0) ||
                sqlite3_bind_text(insert,1,plain[7],-1,SQLITE_TRANSIENT)!=SQLITE_OK ||
                sqlite3_bind_text(insert,2,plain[11],-1,SQLITE_TRANSIENT)!=SQLITE_OK ||
                sqlite3_step(insert)!=SQLITE_DONE || sqlite3_reset(insert)!=SQLITE_OK) goto done;
            cmeRegPlainFree(plain);
        }
        if (step!=SQLITE_DONE || sqlite3_prepare_v2(inventory,
            "SELECT 1 FROM parts p WHERE NOT EXISTS (SELECT 1 FROM stores s WHERE s.storage=p.storage AND s.org=p.org)",
            -1,&check,NULL)!=SQLITE_OK || sqlite3_step(check)!=SQLITE_DONE) goto done;
        result=0;
    done:
        cmeRegPlainFree(plain);
        sqlite3_finalize(read); sqlite3_finalize(insert); sqlite3_finalize(check);
        sqlite3_close(inventory); sqlite3_close(db);
        if (copy) OPENSSL_cleanse(copy,inputs->sourceResourcesLength);
        sqlite3_free(copy); return(result);
    }
#else
    (void)i; return(3);
#endif
}
