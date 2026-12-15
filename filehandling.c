/***
Copyright 2010-2026 by Omar Alejandro Herrera Reyna

    Caume Data Security Engine, also known as CaumeDSE is released under the
    GNU General Public License by the Copyright holder, with the additional
    exemption that compiling, linking, and/or using OpenSSL is allowed.

    LICENSE

    This file is part of Caume Data Security Engine, also called CaumeDSE.

    CaumeDSE is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    CaumeDSE is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with CaumeDSE.  If not, see <http://www.gnu.org/licenses/>.

    INCLUDED SOFTWARE

    This product includes software developed by the OpenSSL Project
    for use in the OpenSSL Toolkit (http://www.openssl.org/).
    This product includes cryptographic software written by
    Eric Young (eay@cryptsoft.com).
    This product includes software written by
    Tim Hudson (tjh@cryptsoft.com).

    This product includes software from the SQLite library that is in
    the public domain (http://www.sqlite.org/copyright.html).

    This product includes software from the GNU Libmicrohttpd project, Copyright
    © 1996, 1997, 1998, 1999, 2000, 2001, 2002, 2003, 2004, 2005, 2006, 2007,
    2008, 2009, 2010 , 2011, 2012 Free Software Foundation, Inc.

    This product includes software from Perl5, which is Copyright (C) 1993-2005,
    by Larry Wall and others.

***/
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "common.h"
#include "context_offline.h"
#include <time.h>
#ifdef CDSE_ENABLE_HTTPS_STORAGE
#include <curl/curl.h>
#include <signal.h>
#ifdef DEBUG
#include <expat.h>
#include <sys/file.h>
#endif
#endif

typedef struct
{
    const char *name,*version,*sealedDigest;
} cmeArchiveReceipt;

struct cmeHTTPSStorageScope
{
    const char *organization,*storage,*base,*ca,*certificate,*key;
    int write;
    const char *s3Region,*s3Owner,*cloudCredentials;
    cmeArchiveProvider provider;
    int managedS3,managedAzure,managedGCS;
    char *receiptBody;
    cmeArchiveReceipt *receipts;
    size_t receiptCount;
};

enum { cmeHTTPSStorageMaxScopes=64, cmeHTTPSStorageMaxConfigBytes=128*1024,
       cmeArchiveMaxReceiptBytes=256*1024, cmeArchiveMaxReceipts=4096, cmeArchiveMaxVersionBytes=1024 };
static cmeHTTPSStorageScope cmeHTTPSStorageScopes[cmeHTTPSStorageMaxScopes];
static size_t cmeHTTPSStorageScopeCount;
static pthread_once_t cmeHTTPSStorageOnce=PTHREAD_ONCE_INIT;

static void cmeS3FormatSHA256(const unsigned char *bytes, char *hex)
{
    static const char digits[]="0123456789abcdef";
    size_t i;
    for (i=0;i<32;i++)
    {
        hex[2*i]=digits[bytes[i]>>4];
        hex[2*i+1]=digits[bytes[i]&15];
    }
    hex[64]=0;
}

static int cmeArchiveVersionValid(const char *version)
{
    size_t length=strlen(version),i;
    if (!length || length>cmeArchiveMaxVersionBytes || !strcmp(version,"null")) return(0);
    for (i=0;i<length;i++) if ((unsigned char)version[i]<33 || (unsigned char)version[i]>126) return(0);
    return(1);
}

static int cmeGCSGenerationValid(const char *version)
{
    static const char maxGeneration[]="9223372036854775807";
    size_t length=strspn(version,"0123456789");

    return(length && *version!='0' && !version[length] &&
        (length<sizeof(maxGeneration)-1 ||
         (length==sizeof(maxGeneration)-1 && strcmp(version,maxGeneration)<=0)));
}

static int cmeArchiveParseReceipts(cmeHTTPSStorageScope *scope, char *body,
                                  const char *const *expected, size_t fields, int requireDigest)
{
    char *cursor=body,*line,*field,*name,*version,*digest;
    cmeArchiveReceipt *receipts=NULL;
    size_t i,count=0;

    line=strsep(&cursor,"\n");
    for (i=0;i<fields;i++)
    {
        field=strsep(&line,"\t");
        if (!field || strcmp(field,expected[i])) goto invalid;
    }
    if (line || !cursor || !(receipts=calloc(cmeArchiveMaxReceipts,sizeof(*receipts)))) goto invalid;
    while (cursor && *cursor)
    {
        line=strsep(&cursor,"\n");
        name=strsep(&line,"\t");
        version=requireDigest ? strsep(&line,"\t") : line;
        digest=requireDigest ? line : NULL;
        if (count==cmeArchiveMaxReceipts || !cmeHTTPSStoragePartNameValid(name) || !version || !cmeArchiveVersionValid(version) ||
            (scope->provider==cmeArchiveGCS && !cmeGCSGenerationValid(version)) ||
            (requireDigest && (!digest || strlen(digest)!=64 || strspn(digest,"0123456789abcdef")!=64)) ||
            (count && strcmp(receipts[count-1].name,name)>=0)) goto invalid;
        receipts[count++]=(cmeArchiveReceipt){name,version,digest};
    }
    if (!count) goto invalid;
    scope->receiptBody=body;
    scope->receipts=receipts;
    scope->receiptCount=count;
    return(0);
invalid:
    free(receipts);
    free(body);
    return(1);
}

static int cmeArchiveLoadReceipts(cmeHTTPSStorageScope *scope, const char *path)
{
    const char *s3[]={"S3-RECEIPTS-1",scope->organization,scope->storage,scope->base,scope->s3Region,scope->s3Owner};
    const char *bearer[]={scope->provider==cmeArchiveAzure ? "AZURE-RECEIPTS-1" : "GCS-RECEIPTS-1",
                          scope->organization,scope->storage,scope->base};
    char *body=NULL;
    if (cmeOfflineReadPrivate(path,cmeArchiveMaxReceiptBytes,&body,NULL,cmeOfflineTextFile)) return(1);
    if (scope->provider!=cmeArchiveS3)
        return(cmeArchiveParseReceipts(scope,body,bearer,sizeof(bearer)/sizeof(bearer[0]),1));
    return(cmeArchiveParseReceipts(scope,body,s3,sizeof(s3)/sizeof(s3[0]),0));
}

static int cmeArchiveScopeHash(const cmeHTTPSStorageScope *scope, char *hash)
{
    char *identity=NULL;
    unsigned char digest[32];
    unsigned int length;
    int result=cmeStrConstrAppend(&identity,"%s\t%s\t%s\t%s\t%s",scope->organization,scope->storage,
                                 scope->base,scope->s3Region ? scope->s3Region : "",
                                 scope->s3Owner ? scope->s3Owner : "") ||
        !EVP_Digest(identity,strlen(identity),digest,&length,EVP_sha256(),NULL) || length!=32;
    if (!result) cmeS3FormatSHA256(digest,hash);
    cmeFree(identity);
    return(result);
}

static int cmeArchiveOpenCatalog(sqlite3 **db)
{
    char path[PATH_MAX];
    int length=snprintf(path,sizeof(path),"%s%s",cmeDefaultFilePath,cmeDefaultResourcesDBName);
    return(length<0 || length>=(int)sizeof(path) || sqlite3_open_v2(path,db,SQLITE_OPEN_READONLY,NULL)!=SQLITE_OK ||
        sqlite3_exec(*db,"PRAGMA trusted_schema=OFF;",NULL,NULL,NULL)!=SQLITE_OK);
}

static int cmeS3LoadCatalogReceipts(cmeHTTPSStorageScope *scope, const char *operation)
{
    char scopeHash[65],*body=NULL;
    const char *expected[]={"S3-CATALOG-RECEIPTS-1",scopeHash,operation};
    const void *stored;
    sqlite3 *db=NULL;
    sqlite3_stmt *query=NULL;
    int length,result=1;

    if (strlen(operation)!=32 || strspn(operation,"0123456789abcdef")!=32 ||
        cmeArchiveScopeHash(scope,scopeHash) || cmeArchiveOpenCatalog(&db) ||
        sqlite3_prepare_v2(db,"SELECT receipts FROM archive_s3_receipt_batches WHERE scope=?1 AND operation=?2",
                           -1,&query,NULL)!=SQLITE_OK || sqlite3_bind_text(query,1,scopeHash,-1,SQLITE_STATIC)!=SQLITE_OK ||
        sqlite3_bind_text(query,2,operation,-1,SQLITE_STATIC)!=SQLITE_OK || sqlite3_step(query)!=SQLITE_ROW ||
        sqlite3_column_type(query,0)!=SQLITE_BLOB) goto done;
    stored=sqlite3_column_blob(query,0);
    length=sqlite3_column_bytes(query,0);
    if (!stored || length<1 || length>cmeArchiveMaxReceiptBytes || memchr(stored,0,(size_t)length) ||
        !(body=malloc((size_t)length+1))) goto done;
    memcpy(body,stored,(size_t)length);
    body[length]=0;
    if (sqlite3_step(query)!=SQLITE_DONE) goto done;
    result=cmeArchiveParseReceipts(scope,body,expected,sizeof(expected)/sizeof(expected[0]),1);
    body=NULL; /* The parser owns the buffer on both outcomes. */
done:
    free(body);
    sqlite3_finalize(query);
    if (db) sqlite3_close(db);
    return(result);
}

static int cmeCloudStoragePrefixValid(const char *path)
{
    static const char *prefix="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-/";
    size_t length=strlen(path);
    return(length>1 && length<=896 && path[length-1]=='/' && strspn(path,prefix)==length && !strstr(path,"//"));
}

static int cmeS3StorageScopeValid(const cmeHTTPSStorageScope *scope)
{
    static const char *dns="abcdefghijklmnopqrstuvwxyz0123456789-";
    const char *bucket,*path;
    size_t length;

    if (strncmp(scope->base,"s3://",5)) return(0);
    bucket=scope->base+5;
    if (!(path=strchr(bucket,'/'))) return(0);
    length=(size_t)(path-bucket);
    if (length<3 || length>63 || *bucket=='-' || path[-1]=='-' || strspn(bucket,dns)!=length) return(0);
    length=strlen(scope->s3Region);
    return(cmeCloudStoragePrefixValid(path) &&
        length && length<=32 && scope->s3Region[0]!='-' && scope->s3Region[length-1]!='-' &&
        strspn(scope->s3Region,dns)==length &&
        strlen(scope->s3Owner)==12 && strspn(scope->s3Owner,"0123456789")==12 && *scope->cloudCredentials=='/');
}

static int cmeAzureStorageScopeValid(const cmeHTTPSStorageScope *scope)
{
    static const char accountChars[]="abcdefghijklmnopqrstuvwxyz0123456789";
    const char *account,*container,*prefix,*separator;
    size_t length;

    if (strncmp(scope->base,"azblob://",9) || *scope->cloudCredentials!='/') return(0);
    account=scope->base+9;
    if (!(separator=strchr(account,'/'))) return(0);
    length=(size_t)(separator-account);
    if (length<3 || length>24 || strspn(account,accountChars)!=length) return(0);
    container=separator+1;
    if (!(prefix=strchr(container,'/'))) return(0);
    length=(size_t)(prefix-container);
    if (length<3 || length>63 || *container=='-' || prefix[-1]=='-' ||
        strspn(container,"abcdefghijklmnopqrstuvwxyz0123456789-")!=length) return(0);
    separator=strstr(container,"--");
    return((!separator || separator>=prefix) && cmeCloudStoragePrefixValid(prefix));
}

static int cmeGCSStorageScopeValid(const cmeHTTPSStorageScope *scope)
{
    const char *bucket,*prefix;
    size_t length;

    if (strncmp(scope->base,"gs://",5) || *scope->cloudCredentials!='/') return(0);
    bucket=scope->base+5;
    if (!(prefix=strchr(bucket,'/'))) return(0);
    length=(size_t)(prefix-bucket);
    return(length>=3 && length<=63 && *bucket!='-' && prefix[-1]!='-' &&
        strspn(bucket,"abcdefghijklmnopqrstuvwxyz0123456789-")==length && cmeCloudStoragePrefixValid(prefix));
}

static int cmeHTTPSStorageScopeValid(const cmeHTTPSStorageScope *scope)
{
    const char *base=scope->base;
    if (!scope->organization || !*scope->organization || !scope->storage || !*scope->storage || !base) return(0);
    if (scope->provider==cmeArchiveS3) return(cmeS3StorageScopeValid(scope));
    if (scope->provider==cmeArchiveAzure) return(cmeAzureStorageScopeValid(scope));
    if (scope->provider==cmeArchiveGCS) return(cmeGCSStorageScopeValid(scope));
    return(!strncmp(base,"https://",8) && base[8] && base[8]!='/' && strlen(base)<=2048 &&
        base[strlen(base)-1]=='/' && !strpbrk(base,"@?#\\ \t\r\n") &&
        (!scope->ca || *scope->ca) &&
        ((scope->certificate && *scope->certificate && scope->key && *scope->key) ||
         (!scope->certificate && !scope->key)));
}

static int cmeHTTPSStorageLoadScopes(const char *path)
{
    cmeHTTPSStorageScope scopes[cmeHTTPSStorageMaxScopes];
    char *body=NULL,*cursor,*line,*fields[6];
    const char *receiptPath,*catalogOperation;
    size_t count=0,i;
    int managedS3,managedAzure,managedGCS;

    if (cmeOfflineReadPrivate(path,cmeHTTPSStorageMaxConfigBytes,&body,NULL,cmeOfflineTextFile)) return(1);
    cursor=body;
    while (cursor && *cursor)
    {
        line=strsep(&cursor,"\n");
        receiptPath=NULL;
        catalogOperation=NULL;
        if (count==cmeHTTPSStorageMaxScopes || strchr(line,'\r')) goto invalid;
        for (i=0;i<6;i++)
        {
            fields[i]=strsep(&line,"\t");
            if (!fields[i]) goto invalid;
        }
        if (strchr(fields[0],'/') || strchr(fields[1],'/')) goto invalid;
        managedS3=managedAzure=managedGCS=0;
#if defined(DEBUG) && defined(CDSE_ENABLE_HTTPS_STORAGE)
        managedS3=line && !strcmp(line,"s3-managed");
        managedAzure=line && !strcmp(line,"azure-managed");
        managedGCS=line && !strcmp(line,"gcs-managed");
#endif
        if (line && (managedS3 || !strcmp(line,"s3") || !strncmp(line,"s3-pinned\t",10) || !strncmp(line,"s3-catalog\t",11)))
        {
            if (line[2]=='-' && line[3]=='p')
            {
                receiptPath=line+10;
                if (*receiptPath!='/' || strchr(receiptPath,'\t')) goto invalid;
            }
            else if (line[2]=='-' && !managedS3) catalogOperation=line+11;
            scopes[count]=(cmeHTTPSStorageScope){.organization=fields[0],.storage=fields[1],.base=fields[2],
                .s3Region=fields[3],.s3Owner=fields[4],.cloudCredentials=fields[5],.provider=cmeArchiveS3,.managedS3=managedS3};
        }
        else if (line && (managedAzure || !strcmp(line,"azure") || !strncmp(line,"azure-pinned\t",13) ||
                         managedGCS || !strcmp(line,"gcs") || !strncmp(line,"gcs-pinned\t",11)))
        {
            if (*fields[3] || *fields[4]) goto invalid;
            scopes[count]=(cmeHTTPSStorageScope){.organization=fields[0],.storage=fields[1],.base=fields[2],
                .cloudCredentials=fields[5],.provider=line[0]=='g' ? cmeArchiveGCS : cmeArchiveAzure,
                .managedAzure=managedAzure,.managedGCS=managedGCS};
            receiptPath=strchr(line,'\t');
            if (receiptPath)
            {
                receiptPath++;
                if (*receiptPath!='/' || strchr(receiptPath,'\t')) goto invalid;
            }
        }
        else
        {
            if (line && strcmp(line,"write")) goto invalid;
            for (i=3;i<6;i++)
            {
                if (!*fields[i]) fields[i]=NULL;
                else if (*fields[i]!='/') goto invalid;
            }
            scopes[count]=(cmeHTTPSStorageScope){.organization=fields[0],.storage=fields[1],.base=fields[2],
                .ca=fields[3],.certificate=fields[4],.key=fields[5],.write=line!=NULL};
        }
        if (!cmeHTTPSStorageScopeValid(&scopes[count])) goto invalid;
        for (i=0;i<count;i++)
            if (!strcmp(scopes[i].organization,fields[0]) && !strcmp(scopes[i].storage,fields[1])) goto invalid;
        if (receiptPath && cmeArchiveLoadReceipts(&scopes[count],receiptPath)) goto invalid;
        if (catalogOperation && cmeS3LoadCatalogReceipts(&scopes[count],catalogOperation)) goto invalid;
        count++;
    }
    if (!count) goto invalid;
    /* Scope strings point into the retained manifest buffer for the process lifetime. */
    memcpy(cmeHTTPSStorageScopes,scopes,count*sizeof(*scopes));
    cmeHTTPSStorageScopeCount=count;
    return(0);
invalid:
    for (i=0;i<count;i++)
    {
        free(scopes[i].receipts);
        free(scopes[i].receiptBody);
    }
    free(body);
    return(1);
}

#ifdef CDSE_ENABLE_HTTPS_STORAGE

typedef struct
{
    char *bytes;
    size_t capacity,used;
} cmeHTTPSStorageBuffer;

static int cmeHTTPSStorageReady;
static unsigned int cmeHTTPSStorageCurlVersion;

static void cmeHTTPSStorageSetupCurl(void)
{
    const curl_version_info_data *version;
    /* Keep TLS peer disconnects as transfer errors in the server process. */
    if (signal(SIGPIPE,SIG_IGN)==SIG_ERR || curl_global_init(CURL_GLOBAL_DEFAULT)!=CURLE_OK) return;
    version=curl_version_info(CURLVERSION_NOW);
    if (version) cmeHTTPSStorageCurlVersion=version->version_num;
    cmeHTTPSStorageReady=version && version->version_num>=0x075500 &&
        (version->features&CURL_VERSION_SSL) && (version->features&CURL_VERSION_ASYNCHDNS);
}

static size_t cmeHTTPSStorageReceive(char *bytes, size_t size, size_t count, void *context)
{
    cmeHTTPSStorageBuffer *buffer=context;
    if (size!=1 || count>buffer->capacity-buffer->used) return(0);
    memcpy(buffer->bytes+buffer->used,bytes,count);
    buffer->used+=count;
    return(count);
}
#endif

static void cmeHTTPSStorageSetup(void)
{
    const char *manifest=getenv("CDSE_HTTPS_STORAGE_SCOPES_FILE");
    const char *write=getenv("CDSE_HTTPS_STORAGE_WRITE");
    cmeHTTPSStorageScope legacy={.organization=getenv("CDSE_HTTPS_STORAGE_ORG"),.storage=getenv("CDSE_HTTPS_STORAGE_ID"),
        .base=getenv("CDSE_HTTPS_STORAGE_BASE_URL"),.ca=getenv("CDSE_HTTPS_STORAGE_CA_FILE"),
        .certificate=getenv("CDSE_HTTPS_STORAGE_CLIENT_CERT"),.key=getenv("CDSE_HTTPS_STORAGE_CLIENT_KEY"),.write=write!=NULL};
    int legacyConfigured=legacy.organization || legacy.storage || legacy.base || legacy.ca || legacy.certificate || legacy.key || write;

    if (manifest)
    {
        if (legacyConfigured || cmeHTTPSStorageLoadScopes(manifest)) goto invalid;
    }
    else if (legacyConfigured)
    {
        if ((write && strcmp(write,"1")) || !cmeHTTPSStorageScopeValid(&legacy)) goto invalid;
        cmeHTTPSStorageScopes[0]=legacy;
        cmeHTTPSStorageScopeCount=1;
    }
#ifdef CDSE_ENABLE_HTTPS_STORAGE
    if (cmeHTTPSStorageScopeCount) cmeHTTPSStorageSetupCurl();
#endif
    return;
invalid:
    fprintf(stderr,"CaumeDSE Error: invalid HTTPS archive configuration. Archive scopes are disabled.\n");
}

void cmeHTTPSStorageInit(void)
{
    pthread_once(&cmeHTTPSStorageOnce,cmeHTTPSStorageSetup);
}

const cmeHTTPSStorageScope *cmeHTTPSStorageResolve(const char *organization, const char *storage, const char *path)
{
    size_t i;

    if (!organization || !storage || !path) return(NULL);
    for (i=0;i<cmeHTTPSStorageScopeCount;i++)
    {
        const cmeHTTPSStorageScope *scope=&cmeHTTPSStorageScopes[i];
        if (!strcmp(scope->organization,organization) && !strcmp(scope->storage,storage) &&
            !strcmp(scope->base,path)) return(scope);
    }
    return(NULL);
}

int cmeHTTPSStoragePartNameValid(const char *name)
{
    return(name && *name && strlen(name)<=128 && strspn(name,"0123456789abcdefABCDEF")==strlen(name));
}

int cmeHTTPSStorageAllowsWrite(const cmeHTTPSStorageScope *scope)
{
    return(scope && scope->write);
}

static long cmeArchiveInventoryNumber(const char *value)
{
    char *end;
    long number;
    if (!value || *value<'1' || *value>'9') return(0);
    number=strtol(value,&end,10);
    return(*end || number<1 || number>cmeHTTPSArchiveMaxParts ? 0 : number);
}

int cmeHTTPSStorageInventory(char **rows, int ncols, int nrows, char ***parts, int columnFiles)
{
    int i,j;
    long height;

    if (nrows<1 || nrows>cmeHTTPSArchiveMaxParts || ncols!=cmeIDDResourcesDBDocumentsNumCols) return(1);
    height=cmeArchiveInventoryNumber(rows[ncols+cmeIDDResourcesDBDocuments_totalParts]);
    if (!height || nrows%height || (!columnFiles && height!=nrows)) return(1);
    for (i=1;i<=nrows;i++)
    {
        char **row=rows+i*ncols;
        const char *name=row[cmeIDDResourcesDBDocuments_columnFile],*salt=row[cmeIDDanydb_salt];
        const char *tag=row[cmeIDDResourcesDBDocuments_partMAC],*id=row[cmeIDDResourcesDBDocuments_partId];
        const char *total=row[cmeIDDResourcesDBDocuments_totalParts],*column=row[cmeIDDResourcesDBDocuments_columnId];
        long part=cmeArchiveInventoryNumber(id),col=cmeArchiveInventoryNumber(column),index;

        if (cmeArchiveInventoryNumber(total)!=height || !col || col>nrows/height || !part || part>height ||
            !salt || strlen(salt)!=cmeDefaultValueSaltCharLen || !cmeIsHexString(salt) ||
            !tag || strlen(tag)!=64 || !cmeIsHexString(tag) || !cmeHTTPSStoragePartNameValid(name)) return(1);
        index=(col-1)*height+part-1;
        if (parts[index]) return(1);
        for (j=0;j<nrows;j++)
            if (parts[j] && !strcmp(parts[j][cmeIDDResourcesDBDocuments_columnFile],name)) return(1);
        parts[index]=row;
    }
    return(0);
}

int64_t cmeHTTPSStorageClockMs(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC,&now)) return(-1);
    return((int64_t)now.tv_sec*1000+now.tv_nsec/1000000);
}

#ifdef DEBUG
typedef struct
{
    char connect[32];
    const char *ca;
} cmeCloudStorageTestOrigin;
static cmeCloudStorageTestOrigin cmeCloudTestOrigins[cmeArchiveGCS+1];

int cmeCloudStorageSetTestOrigin(const char *port, const char *ca, cmeArchiveProvider provider)
{
    cmeCloudStorageTestOrigin *origin;
    if (!port && !ca) return(0);
    if (provider<cmeArchiveS3 || provider>cmeArchiveGCS ||
        !port || !*port || strlen(port)>5 || strspn(port,"0123456789")!=strlen(port) ||
        atoi(port)<1 || atoi(port)>65535 || !ca || *ca!='/') return(1);
    origin=&cmeCloudTestOrigins[provider];
    snprintf(origin->connect,sizeof(origin->connect),"::127.0.0.1:%s",port);
    origin->ca=ca;
    return(0);
}
#endif

#ifdef CDSE_ENABLE_HTTPS_STORAGE
#ifdef DEBUG
static const char *cmeS3SandboxScope,*cmeAzureSandboxScope,*cmeGCSSandboxScope;

static int cmeCloudSandboxPathValid(const char *path)
{
    static const char prefix[]="/caumedse-acceptance/";
    const char *run;
    if (!path || strncmp(path,prefix,sizeof(prefix)-1)) return(0);
    run=path+sizeof(prefix)-1;
    return(strlen(run)==33 && run[32]=='/' && strspn(run,"0123456789abcdef")==32);
}

int cmeCloudStorageSetS3Sandbox(const char *base)
{
    if (!base) return(0);
    if (cmeCloudTestOrigins[cmeArchiveS3].ca || strncmp(base,"s3://",5) ||
        !cmeCloudSandboxPathValid(strchr(base+5,'/'))) return(1);
    cmeS3SandboxScope=base;
    return(0);
}

static int cmeS3DebugScopeAllowed(const cmeHTTPSStorageScope *scope)
{
    return(scope->provider==cmeArchiveS3 && (cmeCloudTestOrigins[cmeArchiveS3].ca ||
        (scope->managedS3 && cmeS3SandboxScope && !strcmp(cmeS3SandboxScope,scope->base))));
}

int cmeCloudStorageSetAzureSandbox(const char *base)
{
    const cmeHTTPSStorageScope candidate={.base=base,.cloudCredentials="/"};
    const char *container;

    if (!base) return(0);
    if (cmeCloudTestOrigins[cmeArchiveAzure].ca || !cmeAzureStorageScopeValid(&candidate)) return(1);
    container=strchr(base+9,'/')+1;
    if (!cmeCloudSandboxPathValid(strchr(container,'/'))) return(1);
    cmeAzureSandboxScope=base;
    return(0);
}

static int cmeAzureDebugScopeAllowed(const cmeHTTPSStorageScope *scope)
{
    return(scope->provider==cmeArchiveAzure && (cmeCloudTestOrigins[cmeArchiveAzure].ca ||
        (scope->managedAzure && cmeAzureSandboxScope && !strcmp(cmeAzureSandboxScope,scope->base))));
}

int cmeCloudStorageSetGCSSandbox(const char *base)
{
    const cmeHTTPSStorageScope candidate={.base=base,.cloudCredentials="/"};
    if (!base) return(0);
    if (cmeCloudTestOrigins[cmeArchiveGCS].ca || !cmeGCSStorageScopeValid(&candidate) ||
        !cmeCloudSandboxPathValid(strchr(base+5,'/'))) return(1);
    cmeGCSSandboxScope=base;
    return(0);
}

static int cmeGCSDebugScopeAllowed(const cmeHTTPSStorageScope *scope)
{
    return(scope->provider==cmeArchiveGCS && (cmeCloudTestOrigins[cmeArchiveGCS].ca ||
        (scope->managedGCS && cmeGCSSandboxScope && !strcmp(cmeGCSSandboxScope,scope->base))));
}
#endif

static int cmeS3SignQueryRequest(const cmeHTTPSStorageScope *scope, const char *url, const char *method,
                                 const char *id, const char *secret, const char *token, struct curl_slist **headers)
{
    static const char signedHeaders[]="host;x-amz-content-sha256;x-amz-date;x-amz-expected-bucket-owner;x-amz-security-token";
    const char *host=url+8,*path=strchr(host,'/'),*query=path ? strchr(path,'?') : NULL;
    const char *steps[4];
    char stamp[17],dateHeader[36],digest[65],signature[65],message[160];
    char *canonical=NULL,*seed=NULL,*authorization=NULL;
    unsigned char keys[2][32];
    unsigned int length;
    const void *hmacKey;
    size_t keyLength,i;
    size_t canonicalCapacity=strlen(url)+strlen(token)+512,seedCapacity=strlen(secret)+5;
    size_t authorizationCapacity=strlen(id)+512;
    struct tm utc;
    time_t now=time(NULL);
    struct curl_slist *next;
    int written,result=1;

    /* Sign the exact escaped query. Some libcurl releases sign %2B as a space. */
    if (!query || now==(time_t)-1 || !gmtime_r(&now,&utc) ||
        strftime(stamp,sizeof(stamp),"%Y%m%dT%H%M%SZ",&utc)!=16 ||
        !(canonical=calloc(1,canonicalCapacity)) || !(seed=calloc(1,seedCapacity)) ||
        !(authorization=calloc(1,authorizationCapacity))) goto done;
    written=snprintf(canonical,canonicalCapacity,"%s\n%.*s\n%s\nhost:%.*s\nx-amz-content-sha256:UNSIGNED-PAYLOAD\n"
                     "x-amz-date:%s\nx-amz-expected-bucket-owner:%s\nx-amz-security-token:%s\n\n%s\nUNSIGNED-PAYLOAD",
                     method,(int)(query-path),path,query+1,(int)(path-host),host,stamp,scope->s3Owner,token,signedHeaders);
    if (written<0 || (size_t)written>=canonicalCapacity ||
        !EVP_Digest(canonical,(size_t)written,keys[0],&length,EVP_sha256(),NULL) || length!=32) goto done;
    cmeS3FormatSHA256(keys[0],digest);
    written=snprintf(message,sizeof(message),"AWS4-HMAC-SHA256\n%s\n%.8s/%s/s3/aws4_request\n%s",
                     stamp,stamp,scope->s3Region,digest);
    if (written<0 || (size_t)written>=sizeof(message)) goto done;
    memcpy(seed,"AWS4",4);
    memcpy(seed+4,secret,seedCapacity-4);
    steps[0]=stamp;
    steps[1]=scope->s3Region;
    steps[2]="s3";
    steps[3]="aws4_request";
    hmacKey=seed;
    keyLength=strlen(seed);
    for (i=0;i<4;i++)
    {
        if (!HMAC(EVP_sha256(),hmacKey,(int)keyLength,(const unsigned char *)steps[i],
                  i ? strlen(steps[i]) : 8,keys[i%2],&length) || length!=32) goto done;
        hmacKey=keys[i%2];
        keyLength=32;
    }
    if (!HMAC(EVP_sha256(),keys[1],32,(const unsigned char *)message,strlen(message),keys[0],&length) ||
        length!=32) goto done;
    cmeS3FormatSHA256(keys[0],signature);
    written=snprintf(authorization,authorizationCapacity,"Authorization: AWS4-HMAC-SHA256 Credential=%s/%.8s/%s/s3/aws4_request, "
                     "SignedHeaders=%s, Signature=%s",id,stamp,scope->s3Region,signedHeaders,signature);
    if (written<0 || (size_t)written>=authorizationCapacity) goto done;
    snprintf(dateHeader,sizeof(dateHeader),"x-amz-date: %s",stamp);
    if (!(next=curl_slist_append(*headers,dateHeader))) goto done;
    *headers=next;
    if (!(next=curl_slist_append(*headers,authorization))) goto done;
    *headers=next;
    result=0;
done:
    OPENSSL_cleanse(keys,sizeof(keys));
    OPENSSL_cleanse(signature,sizeof(signature));
    cmeSecureFreeStr(canonical);
    cmeSecureFreeStr(seed);
    cmeSecureFreeStr(authorization);
    return(result);
}

enum { cmeS3MaxETagBytes=128 };
enum { cmeS3ListPageEntries=32 };

static int cmeS3ETagValid(const char *value)
{
    size_t i,length=strlen(value);
    if (length<3 || length>cmeS3MaxETagBytes || value[0]!='"' || value[length-1]!='"') return(0);
    for (i=1;i+1<length;i++)
        if ((unsigned char)value[i]<33 || (unsigned char)value[i]>126 || value[i]=='"') return(0);
    return(1);
}

typedef struct
{
    const char *version,*digest,*tag,*metageneration,*matchMetageneration;
    char returnedVersion[cmeArchiveMaxVersionBytes+1];
    char returnedMetageneration[20];
    int reservation;
    char returnedTag[65],returnedETag[cmeS3MaxETagBytes+1];
    int deleteVersion,checkAbsence,versionAbsent,bucketVersioning,blobAbsent;
    const char *listPrefix,*listKeyMarker,*listVersionMarker;
} cmeArchiveTransfer;

static int cmeS3StorageAuthorize(CURL *request, const cmeHTTPSStorageScope *scope, struct curl_slist **headers,
                                 const char *pinnedUrl, const cmeArchiveTransfer *transfer)
{
    enum { maxCredentials=16384 };
    static const char tokenPrefix[]="x-amz-security-token: ";
    char *body=NULL,*id,*secret,*token,*tokenHeader=NULL;
    char signing[48],owner[48],digestHeader[96],tagHeader[96];
    size_t length,tokenLength=0,i;
    struct curl_slist *next;
    int result=1;

    if (cmeOfflineReadPrivate(scope->cloudCredentials,maxCredentials,&body,&length,cmeOfflineTextFile)) return(1);
    token=body;
    if (body[length-1]=='\n') body[length-1]=0;
    id=strsep(&token,"\t");
    secret=strsep(&token,"\t");
    if (!*id || strspn(id,"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")!=strlen(id) ||
        !secret || !*secret || strspn(secret,"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")!=strlen(secret) ||
        !token || !*token) goto done;
    for (i=0;token[i];i++) if ((unsigned char)token[i]<33 || (unsigned char)token[i]>126) goto done;
    tokenLength=sizeof(tokenPrefix)+i;
    tokenHeader=malloc(tokenLength);
    if (!tokenHeader) goto done;
    memcpy(tokenHeader,tokenPrefix,sizeof(tokenPrefix)-1);
    memcpy(tokenHeader+sizeof(tokenPrefix)-1,token,i+1);
    snprintf(signing,sizeof(signing),"aws:amz:%s:s3",scope->s3Region);
    snprintf(owner,sizeof(owner),"x-amz-expected-bucket-owner: %s",scope->s3Owner);
    if (!(*headers=curl_slist_append(NULL,owner))) goto done;
    snprintf(digestHeader,sizeof(digestHeader),"x-amz-content-sha256: %s",
             transfer && transfer->digest ? transfer->digest : "UNSIGNED-PAYLOAD");
    if (!(next=curl_slist_append(*headers,digestHeader))) goto done;
    *headers=next;
    if (transfer && transfer->digest)
    {
        snprintf(tagHeader,sizeof(tagHeader),"x-amz-meta-cdse-upload: %s",transfer->tag);
        if (!(next=curl_slist_append(*headers,tagHeader))) goto done;
        *headers=next;
    }
    if (!(next=curl_slist_append(*headers,tokenHeader))) goto done;
    *headers=next;
    if (pinnedUrl)
    {
        if (cmeS3SignQueryRequest(scope,pinnedUrl,transfer->deleteVersion ? "DELETE" : "GET",id,secret,token,headers))
            goto done;
    }
    else if (curl_easy_setopt(request,CURLOPT_AWS_SIGV4,signing)!=CURLE_OK ||
             curl_easy_setopt(request,CURLOPT_USERNAME,id)!=CURLE_OK ||
             curl_easy_setopt(request,CURLOPT_PASSWORD,secret)!=CURLE_OK) goto done;
    result=(curl_easy_setopt(request,CURLOPT_HTTPHEADER,*headers)!=CURLE_OK);
done:
    if (tokenHeader) OPENSSL_cleanse(tokenHeader,tokenLength);
    free(tokenHeader);
    OPENSSL_cleanse(body,length);
    free(body);
    return(result);
}

static int cmeCloudStorageDateHeader(struct curl_slist **headers, const char *name)
{
    static const char *weekdays[]={"Sun","Mon","Tue","Wed","Thu","Fri","Sat"};
    static const char *months[]={"Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"};
    char date[64];
    int written;
    struct tm utc;
    time_t now=time(NULL);
    struct curl_slist *next;

    if (now==(time_t)-1 || !gmtime_r(&now,&utc)) return(1);
    written=snprintf(date,sizeof(date),"%s: %s, %02d %s %04d %02d:%02d:%02d GMT",
                     name,weekdays[utc.tm_wday],utc.tm_mday,months[utc.tm_mon],utc.tm_year+1900,
                     utc.tm_hour,utc.tm_min,utc.tm_sec);
    if (written<0 || written>=(int)sizeof(date) ||
        !(next=curl_slist_append(*headers,date))) return(1);
    *headers=next;
    return(0);
}

static int cmeBearerStorageAuthorize(CURL *request, const cmeHTTPSStorageScope *scope, struct curl_slist **headers)
{
    static const char tokenChars[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/=";
    static const char authPrefix[]="Authorization: Bearer ";
    char *token=NULL,*authorization=NULL;
    size_t length,tokenLength;
    int result=1;
    struct curl_slist *next;

    if (cmeOfflineReadPrivate(scope->cloudCredentials,16384,&token,&length,cmeOfflineTextFile)) return(1);
    tokenLength=length;
    if (token[tokenLength-1]=='\n') token[--tokenLength]=0;
    if (!tokenLength || strspn(token,tokenChars)!=tokenLength ||
        !(authorization=malloc(sizeof(authPrefix)+tokenLength))) goto done;
    memcpy(authorization,authPrefix,sizeof(authPrefix)-1);
    memcpy(authorization+sizeof(authPrefix)-1,token,tokenLength+1);
    if (scope->provider==cmeArchiveAzure &&
        (!(*headers=curl_slist_append(NULL,"x-ms-version: 2023-11-03")) ||
         cmeCloudStorageDateHeader(headers,"x-ms-date"))) goto done;
    if (!(next=curl_slist_append(*headers,authorization))) goto done;
    *headers=next;
    result=(curl_easy_setopt(request,CURLOPT_HTTPHEADER,*headers)!=CURLE_OK);
done:
    if (authorization) OPENSSL_cleanse(authorization,strlen(authorization));
    free(authorization);
    OPENSSL_cleanse(token,length);
    free(token);
    return(result);
}

static int cmeArchiveMissingObject(const cmeHTTPSStorageBuffer *buffer, const char *code)
{
    static const char error[]="<Error>";
    static const char end[]="</Error>";
    size_t codeLength=strlen(code);
    const char *body=buffer->bytes,*limit=body+buffer->used,*declaration;

    while (body<limit && isspace((unsigned char)*body)) body++;
    if (limit-body>=6 && !memcmp(body,"<?xml ",6))
    {
        declaration=memmem(body,(size_t)(limit-body),"?>",2);
        if (!declaration) return(0);
        body=declaration+2;
        while (body<limit && isspace((unsigned char)*body)) body++;
    }
    if ((size_t)(limit-body)<sizeof(error)-1 || memcmp(body,error,sizeof(error)-1)) return(0);
    body+=sizeof(error)-1;
    while (body<limit && isspace((unsigned char)*body)) body++;
    while (limit>body && isspace((unsigned char)limit[-1])) limit--;
    return((size_t)(limit-body)>=codeLength+sizeof(end)-1 &&
        !memcmp(body,code,codeLength) && !memcmp(limit-(sizeof(end)-1),end,sizeof(end)-1));
}

static const char cmeGCSGenerationCondition[]="x-goog-if-generation-match: ";

static int cmeHTTPSStorageTransfer(const cmeHTTPSStorageScope *scope, const char *name, cmeHTTPSStorageBuffer *buffer,
                                   long remainingMs, const char *upload, int uploadLength, const char *condition,
                                   cmeArchiveTransfer *s3)
{
    char url[2304+6*cmeArchiveMaxVersionBytes],*escaped=NULL,*escapedKey=NULL;
    CURL *request=NULL;
    struct curl_slist *headers=NULL,*next;
    struct curl_header *header;
    const char *version=s3 ? s3->version : NULL;
    const char *listPrefix=s3 ? s3->listPrefix : NULL;
    int bucketVersioning=s3 && s3->bucketVersioning;
    int bucketQuery=listPrefix || bucketVersioning;
    int deleteVersion=s3 && s3->deleteVersion;
    int azure=scope && scope->provider==cmeArchiveAzure;
    int gcs=scope && scope->provider==cmeArchiveGCS;
    const char *tagHeaderName=azure ? "x-ms-meta-cdse-upload" :
        (gcs ? "x-goog-meta-cdse-upload" : "x-amz-meta-cdse-upload");
#ifdef DEBUG
    struct curl_slist *connect=NULL;
    const cmeCloudStorageTestOrigin *testOrigin;
#endif
    int urlLength;
    long status=0;
    long timeoutMs=remainingMs<5000L ? remainingMs : 5000L;

    if (s3)
    {
        s3->returnedVersion[0]=s3->returnedTag[0]=s3->returnedETag[0]=s3->returnedMetageneration[0]=0;
        s3->versionAbsent=s3->blobAbsent=0;
    }
    if (!cmeHTTPSStorageReady || !scope || timeoutMs<=0 ||
        (!bucketVersioning && !cmeHTTPSStoragePartNameValid(name))) return(0);
    if (deleteVersion || bucketQuery)
    {
#ifdef DEBUG
        if (!scope->cloudCredentials || upload ||
            (deleteVersion && (!version || !cmeArchiveVersionValid(version)))) return(0);
        if (azure)
        {
            if (!deleteVersion || bucketQuery || !scope->managedAzure || scope->receipts ||
                !cmeAzureDebugScopeAllowed(scope) || !condition || strncmp(condition,"If-Match: ",10) ||
                !cmeS3ETagValid(condition+10)) return(0);
        }
        else if (gcs)
        {
            size_t prefixLength=sizeof(cmeGCSGenerationCondition)-1;
            if (!deleteVersion || bucketQuery || !scope->managedGCS || scope->receipts ||
                !cmeGCSDebugScopeAllowed(scope) || !cmeGCSGenerationValid(version) ||
                !condition || strncmp(condition,cmeGCSGenerationCondition,prefixLength) ||
                strcmp(condition+prefixLength,version) ||
                !s3->matchMetageneration || !cmeGCSGenerationValid(s3->matchMetageneration)) return(0);
        }
        else if (!cmeS3DebugScopeAllowed(scope) || (!bucketVersioning && !scope->managedS3) || condition) return(0);
#else
        return(0);
#endif
    }
    if (scope->cloudCredentials && !deleteVersion && (condition || upload))
    {
#ifdef DEBUG
        if (!upload || !s3 || !s3->digest || !s3->tag || !condition || version) return(0);
        if (azure)
        {
            if (!cmeAzureDebugScopeAllowed(scope) || scope->receipts || (strcmp(condition,"If-None-Match: *") &&
                (!scope->managedAzure || !s3->reservation || strncmp(condition,"If-Match: ",10) ||
                 !cmeS3ETagValid(condition+10)))) return(0);
        }
        else if (gcs)
        {
            size_t prefixLength=sizeof(cmeGCSGenerationCondition)-1;
            if (scope->receipts || !cmeGCSDebugScopeAllowed(scope) ||
                strncmp(condition,cmeGCSGenerationCondition,prefixLength)) return(0);
            if (!strcmp(condition+prefixLength,"0"))
            {
                if (s3->matchMetageneration) return(0);
            }
            else if (!scope->managedGCS || !s3->reservation || !cmeGCSGenerationValid(condition+prefixLength) ||
                !s3->matchMetageneration || !cmeGCSGenerationValid(s3->matchMetageneration)) return(0);
        }
        else if (!cmeS3DebugScopeAllowed(scope) || (strcmp(condition,"If-None-Match: *") &&
             (!scope->managedS3 || !s3->reservation || strncmp(condition,"If-Match: ",10) ||
              !cmeS3ETagValid(condition+10)))) return(0);
#else
        return(0);
#endif
    }
    if (scope->provider==cmeArchiveS3)
    {
        const char *bucket=scope->base+5,*path=strchr(bucket,'/');
        /* Older libcurl releases do not sign custom S3 headers. */
        if (cmeHTTPSStorageCurlVersion<0x080500) return(0);
        urlLength=snprintf(url,sizeof(url),"https://%.*s.s3.%s.amazonaws.com%s%s",
                           (int)(path-bucket),bucket,scope->s3Region,bucketQuery ? "/" : path,bucketQuery ? "" : name);
    }
    else if (scope->provider==cmeArchiveAzure)
    {
        const char *account=scope->base+9,*path=strchr(account,'/');
        urlLength=snprintf(url,sizeof(url),"https://%.*s.blob.core.windows.net%s%s",
                           (int)(path-account),account,path,name);
    }
    else if (scope->provider==cmeArchiveGCS)
    {
        const char *bucket=scope->base+5,*path=strchr(bucket,'/');
        urlLength=snprintf(url,sizeof(url),"https://%.*s.storage.googleapis.com%s%s",
                           (int)(path-bucket),bucket,path,name);
    }
    else urlLength=snprintf(url,sizeof(url),"%s%s",scope->base,name);
    if (urlLength<0 || urlLength>=(int)sizeof(url)) return(0);
    request=curl_easy_init();
    if (!request) return(0);
    if (version)
    {
        const char *parameter=scope->provider==cmeArchiveGCS ? "generation" :
            (scope->provider==cmeArchiveAzure ? "versionid" : "versionId");
        if (!(escaped=curl_easy_escape(request,version,0))) goto done;
        int written=snprintf(url+urlLength,sizeof(url)-(size_t)urlLength,"?%s=%s",
                             parameter,escaped);
        if (written<0 || (size_t)written>=sizeof(url)-(size_t)urlLength) goto done;
    }
    else if (bucketVersioning)
    {
        int written=snprintf(url+urlLength,sizeof(url)-(size_t)urlLength,"?versioning=");
        if (written<0 || (size_t)written>=sizeof(url)-(size_t)urlLength) goto done;
    }
    else if (listPrefix)
    {
        /* Query parameters are already in SigV4 sort order. The prefix uses unreserved bytes and slashes. */
        char *prefix=curl_easy_escape(request,listPrefix,0);
        int written=-1;
        if (!prefix) goto done;
        if (!s3->listKeyMarker)
            written=snprintf(url+urlLength,sizeof(url)-(size_t)urlLength,
                             "?max-keys=%d&prefix=%s&versions=",cmeS3ListPageEntries,prefix);
        else if ((escapedKey=curl_easy_escape(request,s3->listKeyMarker,0)) &&
                 (escaped=curl_easy_escape(request,s3->listVersionMarker,0)))
            written=snprintf(url+urlLength,sizeof(url)-(size_t)urlLength,
                             "?key-marker=%s&max-keys=%d&prefix=%s&version-id-marker=%s&versions=",
                             escapedKey,cmeS3ListPageEntries,prefix,escaped);
        curl_free(prefix);
        if (written<0 || (size_t)written>=sizeof(url)-(size_t)urlLength) goto done;
    }
    if (curl_easy_setopt(request,CURLOPT_URL,url)!=CURLE_OK ||
        curl_easy_setopt(request,CURLOPT_PROTOCOLS_STR,"https")!=CURLE_OK ||
        curl_easy_setopt(request,CURLOPT_DISALLOW_USERNAME_IN_URL,1L)!=CURLE_OK ||
        curl_easy_setopt(request,CURLOPT_FOLLOWLOCATION,0L)!=CURLE_OK ||
        curl_easy_setopt(request,CURLOPT_PROXY,"")!=CURLE_OK ||
        curl_easy_setopt(request,CURLOPT_NOSIGNAL,1L)!=CURLE_OK ||
        curl_easy_setopt(request,CURLOPT_CONNECTTIMEOUT_MS,2000L)!=CURLE_OK ||
        curl_easy_setopt(request,CURLOPT_TIMEOUT_MS,timeoutMs)!=CURLE_OK ||
        curl_easy_setopt(request,CURLOPT_SSL_VERIFYPEER,1L)!=CURLE_OK ||
        curl_easy_setopt(request,CURLOPT_SSL_VERIFYHOST,2L)!=CURLE_OK ||
        curl_easy_setopt(request,CURLOPT_MAXFILESIZE_LARGE,(curl_off_t)buffer->capacity)!=CURLE_OK ||
        curl_easy_setopt(request,CURLOPT_WRITEFUNCTION,cmeHTTPSStorageReceive)!=CURLE_OK ||
        curl_easy_setopt(request,CURLOPT_WRITEDATA,buffer)!=CURLE_OK ||
        (scope->ca && curl_easy_setopt(request,CURLOPT_CAINFO,scope->ca)!=CURLE_OK) ||
        (scope->certificate && (curl_easy_setopt(request,CURLOPT_SSLCERT,scope->certificate)!=CURLE_OK ||
                                curl_easy_setopt(request,CURLOPT_SSLKEY,scope->key)!=CURLE_OK))) goto done;
    if (scope->cloudCredentials && (scope->provider==cmeArchiveS3 ? cmeS3StorageAuthorize(request,scope,&headers,(version || bucketQuery) ? url : NULL,s3) :
                                     cmeBearerStorageAuthorize(request,scope,&headers))) goto done;
#ifdef DEBUG
    testOrigin=&cmeCloudTestOrigins[scope->provider];
    if (scope->cloudCredentials && testOrigin->ca)
    {
        connect=curl_slist_append(NULL,testOrigin->connect);
        if (!connect || curl_easy_setopt(request,CURLOPT_CONNECT_TO,connect)!=CURLE_OK ||
            curl_easy_setopt(request,CURLOPT_CAINFO,testOrigin->ca)!=CURLE_OK) goto done;
    }
#endif
    if (condition)
    {
        if (!(next=curl_slist_append(headers,condition))) goto done;
        headers=next;
        if (gcs)
        {
            if (cmeCloudStorageDateHeader(&headers,"Date")) goto done;
            if (deleteVersion)
            {
                if (!(next=curl_slist_append(headers,"Content-Length: 0"))) goto done;
                headers=next;
            }
            if (s3->matchMetageneration)
            {
                char match[64];
                snprintf(match,sizeof(match),"x-goog-if-metageneration-match: %s",s3->matchMetageneration);
                if (!(next=curl_slist_append(headers,match))) goto done;
                headers=next;
            }
        }
        if (upload)
        {
            if (azure || gcs)
            {
                char tagHeader[96];
                if (azure)
                {
                    if (!(next=curl_slist_append(headers,"x-ms-blob-type: BlockBlob"))) goto done;
                    headers=next;
                }
                snprintf(tagHeader,sizeof(tagHeader),"%s: %s",tagHeaderName,s3->tag);
                if (!(next=curl_slist_append(headers,tagHeader))) goto done;
                headers=next;
            }
            if (!(next=curl_slist_append(headers,"Content-Type: application/octet-stream"))) goto done;
            headers=next;
            if (curl_easy_setopt(request,CURLOPT_POSTFIELDS,upload)!=CURLE_OK ||
                curl_easy_setopt(request,CURLOPT_POSTFIELDSIZE,(long)uploadLength)!=CURLE_OK) goto done;
        }
        if (curl_easy_setopt(request,CURLOPT_HTTPHEADER,headers)!=CURLE_OK ||
            curl_easy_setopt(request,CURLOPT_CUSTOMREQUEST,upload ? "PUT" : "DELETE")!=CURLE_OK) goto done;
    }
    if (deleteVersion && curl_easy_setopt(request,CURLOPT_CUSTOMREQUEST,"DELETE")!=CURLE_OK) goto done;
    if (curl_easy_perform(request)!=CURLE_OK || curl_easy_getinfo(request,CURLINFO_RESPONSE_CODE,&status)!=CURLE_OK) status=0;
    if (!azure && !gcs && status==204 && deleteVersion &&
        (curl_easy_header(request,"x-amz-delete-marker",0,CURLH_HEADER,-1,&header)==CURLHE_OK ||
         (curl_easy_header(request,"x-amz-version-id",0,CURLH_HEADER,-1,&header)==CURLHE_OK &&
          (header->amount!=1 || strcmp(header->value,version))))) status=502;
    if (!azure && !gcs && status==404 && version && s3->checkAbsence && !deleteVersion &&
        curl_easy_header(request,"x-amz-delete-marker",0,CURLH_HEADER,-1,&header)==CURLHE_MISSING &&
        cmeArchiveMissingObject(buffer,"<Code>NoSuchVersion</Code>")) s3->versionAbsent=1;
    if (gcs && status==404 && s3 && !deleteVersion && !upload &&
        cmeArchiveMissingObject(buffer,"<Code>NoSuchKey</Code>"))
    {
        if (version && s3->checkAbsence) s3->versionAbsent=1;
        if (!version && s3->reservation) s3->blobAbsent=1;
    }
    if (azure && status==404 && s3 && !deleteVersion && !upload &&
        curl_easy_header(request,"x-ms-error-code",0,CURLH_HEADER,-1,&header)==CURLHE_OK &&
        header->amount==1 && !strcmp(header->value,"BlobNotFound"))
    {
        if (version && s3->checkAbsence) s3->versionAbsent=1;
        if (!version && s3->reservation) s3->blobAbsent=1;
    }
    if ((status==200 || (azure && upload && status==201)) && s3 && !bucketQuery)
    {
        const char *versionHeader=scope->provider==cmeArchiveGCS ? "x-goog-generation" :
            (scope->provider==cmeArchiveAzure ? "x-ms-version-id" : "x-amz-version-id");
        if (curl_easy_header(request,versionHeader,0,CURLH_HEADER,-1,&header)!=CURLHE_OK ||
            header->amount!=1 || !cmeArchiveVersionValid(header->value) ||
            (gcs && !cmeGCSGenerationValid(header->value)) || (version && strcmp(header->value,version))) goto done;
        if (gcs && (s3->tag || s3->metageneration || s3->reservation))
        {
            CURLHcode metadata=curl_easy_header(request,"x-goog-metageneration",0,CURLH_HEADER,-1,&header);
            if (metadata==CURLHE_MISSING && upload) strcpy(s3->returnedMetageneration,"1");
            else
            {
                if (metadata!=CURLHE_OK || header->amount!=1 || !cmeGCSGenerationValid(header->value)) goto done;
                strcpy(s3->returnedMetageneration,header->value);
            }
            if ((s3->metageneration && strcmp(s3->metageneration,s3->returnedMetageneration)) ||
                curl_easy_header(request,versionHeader,0,CURLH_HEADER,-1,&header)!=CURLHE_OK) goto done;
        }
        strcpy(s3->returnedVersion,header->value);
        if (s3->tag && !upload &&
            (curl_easy_header(request,tagHeaderName,0,CURLH_HEADER,-1,&header)!=CURLHE_OK ||
             header->amount!=1 || strcmp(header->value,s3->tag))) s3->returnedVersion[0]=0;
        if (s3->reservation && !upload)
        {
            if (curl_easy_header(request,tagHeaderName,
                                 0,CURLH_HEADER,-1,&header)==CURLHE_OK &&
                header->amount==1 && strlen(header->value)==64 && cmeIsHexString(header->value))
                strcpy(s3->returnedTag,header->value);
        }
        if (((s3->reservation && !upload) || azure) &&
            curl_easy_header(request,"ETag",0,CURLH_HEADER,-1,&header)==CURLHE_OK &&
            header->amount==1 && cmeS3ETagValid(header->value))
            strcpy(s3->returnedETag,header->value);
    }
done:
    curl_free(escaped);
    curl_free(escapedKey);
    curl_easy_cleanup(request);
    if (scope->cloudCredentials)
        for (next=headers;next;next=next->next) OPENSSL_cleanse(next->data,strlen(next->data));
    curl_slist_free_all(headers);
#ifdef DEBUG
    curl_slist_free_all(connect);
#endif
    return((status==200 || (azure && upload && status==201)) && s3 && !bucketQuery && !*s3->returnedVersion ? 502 : (int)status);
}

#ifdef DEBUG
#define CME_S3_XML_NS "http://s3.amazonaws.com/doc/2006-03-01/|"
enum { cmeS3VersioningStatus=1, cmeS3VersioningMFA=2 };

typedef struct
{
    int depth,field,seen;
    char value[sizeof("Disabled")];
    size_t length;
} cmeS3VersioningResponse;

static void XMLCALL cmeS3RejectDoctype(void *context, const XML_Char *name, const XML_Char *system,
                                       const XML_Char *publicId, int internal)
{
    (void)name;
    (void)system;
    (void)publicId;
    (void)internal;
    XML_StopParser(context,XML_FALSE);
}

static void XMLCALL cmeS3VersioningStart(void *context, const XML_Char *name, const XML_Char **attributes)
{
    cmeS3VersioningResponse *reply=XML_GetUserData(context);
    if (*attributes || ++reply->depth>2) goto invalid;
    if (reply->depth==1 && !strcmp(name,CME_S3_XML_NS "VersioningConfiguration")) return;
    if (reply->depth!=2) goto invalid;
    if (!strcmp(name,CME_S3_XML_NS "Status")) reply->field=cmeS3VersioningStatus;
    else if (!strcmp(name,CME_S3_XML_NS "MfaDelete") || !strcmp(name,CME_S3_XML_NS "MFADelete"))
        reply->field=cmeS3VersioningMFA;
    else goto invalid;
    if (reply->seen&reply->field) goto invalid;
    reply->seen|=reply->field;
    reply->length=0;
    reply->value[0]=0;
    return;
invalid:
    XML_StopParser(context,XML_FALSE);
}

static void XMLCALL cmeS3VersioningText(void *context, const XML_Char *bytes, int length)
{
    cmeS3VersioningResponse *reply=XML_GetUserData(context);
    int i;

    if (reply->depth==2)
    {
        if ((size_t)length>=sizeof(reply->value)-reply->length) goto invalid;
        memcpy(reply->value+reply->length,bytes,(size_t)length);
        reply->length+=(size_t)length;
        reply->value[reply->length]=0;
        return;
    }
    for (i=0;i<length;i++)
        if (!isspace((unsigned char)bytes[i])) goto invalid;
    return;
invalid:
    XML_StopParser(context,XML_FALSE);
}

static void XMLCALL cmeS3VersioningEnd(void *context, const XML_Char *name)
{
    cmeS3VersioningResponse *reply=XML_GetUserData(context);

    if (reply->depth--==2 && strcmp(reply->value,"Enabled") &&
        (reply->field==cmeS3VersioningStatus || strcmp(reply->value,"Disabled"))) XML_StopParser(context,XML_FALSE);
    (void)name;
}

static int cmeArchiveS3VersioningEnabled(const cmeHTTPSStorageScope *scope, long remainingMs)
{
    char bytes[4096];
    cmeHTTPSStorageBuffer buffer={bytes,sizeof(bytes),0};
    cmeS3VersioningResponse reply={0};
    cmeArchiveTransfer request={.bucketVersioning=1};
    XML_Parser parser;
    int enabled;

    if (scope->provider!=cmeArchiveS3) return(1);
    if (cmeHTTPSStorageTransfer(scope,NULL,&buffer,remainingMs,NULL,0,NULL,&request)!=200 ||
        !(parser=XML_ParserCreateNS(NULL,'|'))) return(0);
    XML_SetUserData(parser,&reply);
    XML_UseParserAsHandlerArg(parser);
    XML_SetElementHandler(parser,cmeS3VersioningStart,cmeS3VersioningEnd);
    XML_SetCharacterDataHandler(parser,cmeS3VersioningText);
    XML_SetStartDoctypeDeclHandler(parser,cmeS3RejectDoctype);
    enabled=XML_Parse(parser,bytes,(int)buffer.used,XML_TRUE)==XML_STATUS_OK && (reply.seen&cmeS3VersioningStatus);
    XML_ParserFree(parser);
    return(enabled);
}
#endif
#endif

#ifdef CDSE_ENABLE_HTTPS_STORAGE
static const cmeArchiveReceipt *cmeArchiveFindReceipt(const cmeHTTPSStorageScope *scope, const char *name)
{
    size_t first=0,end=scope->receiptCount;
    while (first<end)
    {
        size_t middle=first+(end-first)/2;
        int order=strcmp(name,scope->receipts[middle].name);
        if (!order) return(&scope->receipts[middle]);
        if (order<0) end=middle;
        else first=middle+1;
    }
    return(NULL);
}
#ifdef DEBUG
int cmeCloudArchiveLock(const cmeHTTPSStorageScope *scope, int exclusive, int *fd)
{
    int directory;

    *fd=-1;
    if (!scope->managedS3 && !scope->managedAzure && !scope->managedGCS) return(0);
    /* Share a lock across the DEBUG web worker and cleanup processes. */
    directory=open(cmeDefaultFilePath,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (directory<0) return(1);
    if (flock(directory,(exclusive ? LOCK_EX : LOCK_SH)|LOCK_NB))
    {
        close(directory);
        return(1);
    }
    *fd=directory;
    return(0);
}

static const char *cmeS3CatalogText(sqlite3_stmt *query, int column, int maxLength)
{
    const char *value;
    int length;
    if (sqlite3_column_type(query,column)!=SQLITE_TEXT) return(NULL);
    value=(const char *)sqlite3_column_text(query,column);
    length=sqlite3_column_bytes(query,column);
    if (!value || length<1 || length>maxLength || memchr(value,0,(size_t)length)) return(NULL);
    return(value);
}

static int cmeArchiveLoadPublishedPart(const cmeHTTPSStorageScope *scope, const char *name,
                                       char *version, char *digest, char *metadata)
{
    char scopeHash[65];
    const char *storedVersion,*storedDigest,*storedMetadata;
    sqlite3 *db=NULL;
    sqlite3_stmt *query=NULL;
    int result=1;

    if (!(scope->managedGCS ? cmeGCSDebugScopeAllowed(scope) :
          (scope->managedAzure ? cmeAzureDebugScopeAllowed(scope) : cmeS3DebugScopeAllowed(scope))) ||
        cmeArchiveScopeHash(scope,scopeHash) || cmeArchiveOpenCatalog(&db) ||
        sqlite3_prepare_v2(db,scope->managedGCS ?
                           "SELECT generation,digest,metageneration FROM archive_gcs_published_parts WHERE scope=?1 AND name=?2" :
                           scope->managedAzure ?
                           "SELECT version,digest,etag FROM archive_azure_published_parts WHERE scope=?1 AND name=?2" :
                           "SELECT version,digest FROM archive_s3_published_parts WHERE scope=?1 AND name=?2",
                           -1,&query,NULL)!=SQLITE_OK ||
        sqlite3_bind_text(query,1,scopeHash,-1,SQLITE_STATIC)!=SQLITE_OK ||
        sqlite3_bind_text(query,2,name,-1,SQLITE_STATIC)!=SQLITE_OK ||
        sqlite3_step(query)!=SQLITE_ROW) goto done;
    storedVersion=cmeS3CatalogText(query,0,cmeArchiveMaxVersionBytes);
    storedDigest=cmeS3CatalogText(query,1,64);
    if (!storedVersion || !cmeArchiveVersionValid(storedVersion) || !storedDigest ||
        strspn(storedDigest,"0123456789abcdef")!=64) goto done;
    if (scope->managedAzure || scope->managedGCS)
    {
        storedMetadata=cmeS3CatalogText(query,2,cmeS3MaxETagBytes);
        if (!storedMetadata || (scope->managedAzure && !cmeS3ETagValid(storedMetadata)) ||
            (scope->managedGCS && (!cmeGCSGenerationValid(storedVersion) ||
                                    !cmeGCSGenerationValid(storedMetadata)))) goto done;
        strcpy(metadata,storedMetadata);
    }
    strcpy(version,storedVersion);
    strcpy(digest,storedDigest);
    result=0;
done:
    sqlite3_finalize(query);
    if (db) sqlite3_close(db);
    return(result);
}
#endif
#endif

int cmeHTTPSStorageReadPart(const cmeHTTPSStorageScope *scope, const char *name, char *bytes, size_t capacity,
                          long remainingMs, int *length)
{
    *length=0;
#ifdef CDSE_ENABLE_HTTPS_STORAGE
    cmeHTTPSStorageBuffer buffer={bytes,capacity,0};
    const cmeArchiveReceipt *receipt=NULL;
    unsigned char digest[32];
    unsigned int digestLength;
    char hex[65];
    cmeArchiveTransfer s3={0};
#ifdef DEBUG
    char managedVersion[cmeArchiveMaxVersionBytes+1],managedDigest[65],managedMetadata[cmeS3MaxETagBytes+1];
    cmeArchiveReceipt managedReceipt={name,managedVersion,managedDigest};
#endif
    if (!scope || !capacity || capacity>INT_MAX || !cmeHTTPSStoragePartNameValid(name)) return(1);
    if (scope->receipts && !(receipt=cmeArchiveFindReceipt(scope,name))) return(1);
#ifdef DEBUG
    if (scope->managedS3 || scope->managedAzure || scope->managedGCS)
    {
        if (cmeArchiveLoadPublishedPart(scope,name,managedVersion,managedDigest,managedMetadata)) return(1);
        receipt=&managedReceipt;
        if (scope->managedGCS) s3.metageneration=managedMetadata;
    }
#endif
    if (receipt) s3.version=receipt->version;
    if (cmeHTTPSStorageTransfer(scope,name,&buffer,remainingMs,NULL,0,NULL,receipt ? &s3 : NULL)!=200 ||
        !buffer.used) return(1);
#ifdef DEBUG
    if (scope->managedAzure && strcmp(s3.returnedETag,managedMetadata)) return(1);
#endif
    if (receipt && receipt->sealedDigest)
    {
        if (!EVP_Digest(bytes,buffer.used,digest,&digestLength,EVP_sha256(),NULL) || digestLength!=32) return(1);
        cmeS3FormatSHA256(digest,hex);
        if (CRYPTO_memcmp(hex,receipt->sealedDigest,64)) return(1);
    }
    *length=(int)buffer.used;
    return(0);
#else
    (void)scope; (void)name; (void)bytes; (void)capacity; (void)remainingMs;
    return(1);
#endif
}

#ifdef CDSE_ENABLE_HTTPS_STORAGE

enum { cmeArchivePending, cmeArchivePublished, cmeArchiveCancelling, cmeArchiveCancelled };
enum { cmeArchiveWriteTimeoutMs=20000 };
enum { cmeArchiveRunPublic, cmeArchiveRunCloudStage, cmeArchiveRunCloudPublish, cmeArchiveRunCloudReserve,
       cmeArchiveRunCloudCleanup, cmeArchiveRunCloudDeleteIntent };

typedef struct
{
    const cmeHTTPSStorageScope *scope;
    const char *document,*user,*key,*operation;
    cmeHTTPSArchiveAction action;
    char *slot,*owner,*fingerprint;
    unsigned char *data;
    int length;
} cmeArchiveWrite;

typedef struct
{
    char **data;
    int columns,count;
} cmeArchiveRows;

static void cmeArchiveRowsFree(cmeArchiveRows *rows)
{
    int i;
    if (!rows->data) return;
    for (i=0;i<rows->columns*(rows->count+1);i++) cmeFree(rows->data[i]);
    cmeFree(rows->data);
}

static int cmeArchiveLookup(sqlite3 *db, const char *table, const char **columns, const char **values,
                           int count, const char *key, cmeArchiveRows *rows)
{
    int result=cmeGetUnprotectDBRegisters(db,table,columns,values,count,&rows->data,&rows->columns,&rows->count,key);
    if (result==2) rows->count--; // Growth failed before allocating the next scratch row.
    return(result);
}

static int cmeArchiveStorageMatches(sqlite3 *db, const cmeArchiveWrite *write)
{
    const char *columns[]={"orgResourceId","storageId"};
    const char *values[]={write->scope->organization,write->scope->storage};
    cmeArchiveRows rows={0};
    char **row;
    int matches=0;

    if (!cmeArchiveLookup(db,"storage",columns,values,2,write->key,&rows) &&
        rows.count==1 && rows.columns==cmeIDDResourcesDBStorageNumCols)
    {
        row=rows.data+rows.columns;
        matches=row[cmeIDDResourcesDBStorage_type] && row[cmeIDDResourcesDBStorage_accessPath] &&
            !strcmp(row[cmeIDDResourcesDBStorage_type],"https-archive") &&
            !strcmp(row[cmeIDDResourcesDBStorage_accessPath],write->scope->base);
    }
    cmeArchiveRowsFree(&rows);
    return(matches);
}

static int cmeArchiveCompareNames(const void *left, const void *right)
{
    return(strcmp(*(const char *const *)left,*(const char *const *)right));
}

static int cmeArchiveCurrent(sqlite3 *db, const cmeArchiveWrite *write, cmeArchiveRows *rows, char **revision)
{
    const char *columns[]={"orgResourceId","storageId","type","documentId"};
    const char *values[]={write->scope->organization,write->scope->storage,"file.raw",write->document};
    const char *names[cmeHTTPSArchiveMaxParts];
    char *serialized=NULL;
    int i,result=1;

    if (cmeArchiveLookup(db,"documents",columns,values,4,write->key,rows) ||
        rows->count>cmeHTTPSArchiveMaxParts ||
        (rows->count && rows->columns<=cmeIDDResourcesDBDocuments_columnId)) return(1);
    for (i=0;i<rows->count;i++)
    {
        names[i]=rows->data[(i+1)*rows->columns+cmeIDDResourcesDBDocuments_columnFile];
        if (!cmeHTTPSStoragePartNameValid(names[i])) return(1);
    }
    qsort(names,(size_t)rows->count,sizeof(*names),cmeArchiveCompareNames);
    if (cmeStrConstrAppend(&serialized,"%d",rows->count)) goto done;
    for (i=0;i<rows->count;i++)
        if (cmeStrConstrAppend(&serialized,":%zu:%s",strlen(names[i]),names[i])) goto done;
    result=cmeGetProtectDBLookupValue("archiveRevision",serialized,write->key,revision);
done:
    cmeFree(serialized);
    return(result);
}

static int cmeArchivePrepareRequest(cmeArchiveWrite *write, const char *file)
{
    char *input=NULL;
    const char *org=write->scope->organization,*storage=write->scope->storage,*base=write->scope->base;
    unsigned char *digest=NULL;
    struct stat status;
    FILE *stream=NULL;
    int fd=-1,length,result=503;

    if (cmeStrConstrAppend(&input,"%zu:%s%zu:%s%zu:%s",
            strlen(org),org,strlen(storage),storage,strlen(write->document),write->document) ||
        cmeGetProtectDBLookupValue("archiveSlot",input,write->key,&write->slot)) goto done;
    cmeFree(input);
    if (cmeStrConstrAppend(&input,"%zu:%s%zu:%s",strlen(base),base,strlen(write->user),write->user) ||
        (write->scope->provider==cmeArchiveS3 && cmeStrConstrAppend(&input,":%s:%s",write->scope->s3Region,write->scope->s3Owner)) ||
        cmeGetProtectDBLookupValue("archiveOwner",input,write->key,&write->owner)) goto done;
    if (write->action==cmeHTTPSArchiveCancel)
    {
        result=0;
        goto done;
    }
    if (write->action==cmeHTTPSArchiveDelete)
    {
        if ((write->fingerprint=strdup("delete"))) result=0;
        goto done;
    }
    fd=open(file,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0 || fstat(fd,&status) || !S_ISREG(status.st_mode) || status.st_uid!=geteuid() ||
        (status.st_mode&07777)!=0600 || status.st_nlink!=1) goto done;
    if (status.st_size>cmeHTTPSArchiveMaxBytes) { result=413; goto done; }
    if (status.st_size<=0) { result=400; goto done; }
    write->length=(int)status.st_size;
    if (!(write->data=malloc((size_t)write->length)) || !(stream=fdopen(fd,"rb"))) goto done;
    fd=-1;
    if (fread(write->data,1,(size_t)write->length,stream)!=(size_t)write->length ||
        fgetc(stream)!=EOF || ferror(stream) ||
        cmeDigestByteString(write->data,&digest,write->length,&length,"sha256") || length!=64) goto done;
    cmeFree(input);
    if (cmeStrConstrAppend(&input,"%d:%s:%s",write->action,cmeDefaultEncAlg,digest) ||
        cmeGetProtectDBLookupValue("archiveRequest",input,write->key,&write->fingerprint)) goto done;
    result=0;
done:
    if (stream) fclose(stream);
    if (fd>=0) close(fd);
    cmeFree(input);
    cmeFree(digest);
    return(result);
}

static int cmeArchiveBindOperation(sqlite3_stmt *statement, const cmeArchiveWrite *write)
{
    return(sqlite3_bind_text(statement,1,write->slot,-1,SQLITE_STATIC)!=SQLITE_OK ||
        sqlite3_bind_text(statement,2,write->operation,-1,SQLITE_STATIC)!=SQLITE_OK);
}

static int cmeArchiveFindOperation(sqlite3 *db, const cmeArchiveWrite *write, int *state, char **revision)
{
    sqlite3_stmt *statement=NULL;
    const char *owner,*fingerprint,*previous;
    int step,result=503,deletedOperation;

    *state=-1;
    if (sqlite3_prepare_v2(db,"SELECT owner,fingerprint,state,previous FROM archive_writes WHERE slot=?1 AND operation=?2",
            -1,&statement,NULL)!=SQLITE_OK || cmeArchiveBindOperation(statement,write)) goto done;
    step=sqlite3_step(statement);
    if (step==SQLITE_DONE) { result=0; goto done; }
    if (step!=SQLITE_ROW) goto done;
    owner=(const char *)sqlite3_column_text(statement,0);
    fingerprint=(const char *)sqlite3_column_text(statement,1);
    previous=(const char *)sqlite3_column_text(statement,3);
    if (!owner || !fingerprint || !previous || strlen(owner)!=64 || strlen(previous)!=64) goto done;
    deletedOperation=!strcmp(fingerprint,"delete");
    if (!deletedOperation && strlen(fingerprint)!=64) goto done;
    if (CRYPTO_memcmp(owner,write->owner,64) ||
        (write->action==cmeHTTPSArchiveDelete)!=deletedOperation ||
        (!deletedOperation && write->fingerprint && CRYPTO_memcmp(fingerprint,write->fingerprint,64)))
    {
        result=409;
        goto done;
    }
    *state=sqlite3_column_int(statement,2);
    if (*state<cmeArchivePending || *state>cmeArchiveCancelled) goto done;
    if (revision && !(*revision=strdup(previous))) goto done;
    result=0;
done:
    sqlite3_finalize(statement);
    return(result);
}

static int cmeArchiveCloudProof(const cmeArchiveWrite *write, const char *name, const char *sealed, int length,
                             char *digest, char **tag)
{
    const char *domain=write->scope->provider==cmeArchiveGCS ? "archiveGCSPart" :
        (write->scope->provider==cmeArchiveAzure ? "archiveAzurePart" : "archiveS3Part");
    unsigned char bytes[32];
    unsigned int size;
    char context[289];
    if (!EVP_Digest(sealed,(size_t)length,bytes,&size,EVP_sha256(),NULL) || size!=32) return(1);
    cmeS3FormatSHA256(bytes,digest);
    if (snprintf(context,sizeof(context),"%s%s%s%s%s",write->owner,write->slot,write->operation,name,digest)!=288) return(1);
    return(cmeGetProtectDBLookupValue(domain,context,write->key,tag));
}

static int cmeArchiveSeal(sqlite3 *db, const cmeArchiveWrite *write)
{
    sqlite3_stmt *insert=NULL,*receipt=NULL;
    unsigned char random[32+cmeDefaultValueSaltLen];
    char *name=NULL,*salt=NULL,*sealed=NULL,*mac=NULL,*tag=NULL,digest[65];
    int offset,index=0,length,encryptedLength=0,macLength=0,result=1;

    if (sqlite3_prepare_v2(db,"INSERT INTO archive_write_parts VALUES(?1,?2,?3,?4,?5,?6,?7)",
            -1,&insert,NULL)!=SQLITE_OK || cmeArchiveBindOperation(insert,write)) goto done;
    if (write->scope->provider!=cmeArchiveHTTPS &&
        (sqlite3_prepare_v2(db,write->scope->provider==cmeArchiveGCS ?
                           "INSERT INTO archive_gcs_upload_receipts (slot,operation,part,digest,tag) VALUES(?1,?2,?3,?4,?5)" :
                           write->scope->provider==cmeArchiveAzure ?
                           "INSERT INTO archive_azure_upload_receipts (slot,operation,part,digest,tag) VALUES(?1,?2,?3,?4,?5)" :
                           "INSERT INTO archive_s3_upload_receipts (slot,operation,part,digest,tag) VALUES(?1,?2,?3,?4,?5)",
                           -1,&receipt,NULL)!=SQLITE_OK || cmeArchiveBindOperation(receipt,write))) goto done;
    for (offset=0;offset<write->length;offset+=length)
    {
        length=write->length-offset;
        if (length>cmeMaxRAWDataInPart) length=cmeMaxRAWDataInPart;
        if (RAND_bytes(random,sizeof(random))!=1 ||
            cmeBytesToHexstr(random,(unsigned char **)&name,32) ||
            cmeBytesToHexstr(random+32,(unsigned char **)&salt,cmeDefaultValueSaltLen) ||
            !name || !salt || cmeProtectByteString((const char *)write->data+offset,&sealed,cmeDefaultEncAlg,
                &salt,write->key,&encryptedLength,length) || !sealed ||
            encryptedLength<1 || encryptedLength>cmeHTTPSArchiveMaxPartBytes ||
            cmeHMACByteString((const unsigned char *)sealed,(unsigned char **)&mac,encryptedLength,
                &macLength,cmeDefaultHshAlg,&salt,write->key) || !mac || macLength!=64 ||
            sqlite3_bind_int(insert,3,++index)!=SQLITE_OK ||
            sqlite3_bind_text(insert,4,name,-1,SQLITE_TRANSIENT)!=SQLITE_OK ||
            sqlite3_bind_text(insert,5,salt,-1,SQLITE_TRANSIENT)!=SQLITE_OK ||
            sqlite3_bind_text(insert,6,mac,-1,SQLITE_TRANSIENT)!=SQLITE_OK ||
            sqlite3_bind_blob(insert,7,sealed,encryptedLength,SQLITE_TRANSIENT)!=SQLITE_OK ||
            sqlite3_step(insert)!=SQLITE_DONE || sqlite3_reset(insert)!=SQLITE_OK) goto done;
        if (receipt && (cmeArchiveCloudProof(write,name,sealed,encryptedLength,digest,&tag) || !tag ||
            sqlite3_bind_int(receipt,3,index)!=SQLITE_OK || sqlite3_bind_text(receipt,4,digest,-1,SQLITE_TRANSIENT)!=SQLITE_OK ||
            sqlite3_bind_text(receipt,5,tag,-1,SQLITE_TRANSIENT)!=SQLITE_OK ||
            sqlite3_step(receipt)!=SQLITE_DONE || sqlite3_reset(receipt)!=SQLITE_OK)) goto done;
        cmeFree(tag);
        cmeFree(name); cmeFree(salt); cmeFree(mac); cmeFree(sealed);
    }
    result=0;
done:
    sqlite3_finalize(insert);
    sqlite3_finalize(receipt);
    cmeFree(tag);
    cmeFree(name); cmeFree(salt); cmeFree(mac); cmeFree(sealed);
    return(result);
}

static int cmeArchiveChangeState(sqlite3 *db, const cmeArchiveWrite *write, int state, int clearParts)
{
    sqlite3_stmt *statement=NULL;
    int result=1;
    if (sqlite3_prepare_v2(db,"UPDATE archive_writes SET state=?3 WHERE slot=?1 AND operation=?2",
            -1,&statement,NULL)!=SQLITE_OK || cmeArchiveBindOperation(statement,write) ||
        sqlite3_bind_int(statement,3,state)!=SQLITE_OK || sqlite3_step(statement)!=SQLITE_DONE ||
        sqlite3_changes(db)!=1) goto done;
    if (clearParts)
    {
        sqlite3_finalize(statement); statement=NULL;
        if (sqlite3_prepare_v2(db,"DELETE FROM archive_write_parts WHERE slot=?1 AND operation=?2",
                -1,&statement,NULL)!=SQLITE_OK || cmeArchiveBindOperation(statement,write) ||
            sqlite3_step(statement)!=SQLITE_DONE) goto done;
    }
    result=0;
done:
    sqlite3_finalize(statement);
    return(result);
}

static int cmeArchiveRemoveRegistration(sqlite3 *db, const cmeArchiveRows *rows);
static int cmeArchiveStageDeletion(sqlite3 *db, const cmeArchiveWrite *write, const cmeArchiveRows *rows);

static int cmeArchiveStart(sqlite3 *db, const cmeArchiveWrite *write)
{
    sqlite3_stmt *statement=NULL;
    cmeArchiveRows rows={0};
    char *revision=NULL;
    int state,step,result,deleting=write->action==cmeHTTPSArchiveDelete;

    if (!cmeArchiveStorageMatches(db,write)) return(503);
    result=cmeArchiveFindOperation(db,write,&state,NULL);
    if (result) return(result);
    if (write->action==cmeHTTPSArchiveCancel)
    {
        if (state<0) return(404);
        if (state==cmeArchivePublished) return(409);
        if (state==cmeArchiveCancelled) return(204);
#ifdef DEBUG
        if (!cmeArchiveS3VersioningEnabled(write->scope,cmeArchiveWriteTimeoutMs)) return(503);
#endif
        return(cmeArchiveChangeState(db,write,cmeArchiveCancelling,0) ? 503 : 0);
    }
    if (deleting && state>=0) return(state==cmeArchiveCancelled ? 204 : (state==cmeArchiveCancelling ? 0 : 409));
    if (state==cmeArchivePublished) return(write->action==cmeHTTPSArchiveCreate ? 201 : 200);
    if (state==cmeArchivePending)
    {
#ifdef DEBUG
        if (!cmeArchiveS3VersioningEnabled(write->scope,cmeArchiveWriteTimeoutMs)) return(503);
#endif
        return(0);
    }
    if (state>=0) return(409);

    result=503;
    if (cmeArchiveCurrent(db,write,&rows,&revision)) goto done;
    if ((deleting || write->action==cmeHTTPSArchiveReplace)!=(rows.count>0))
    {
        result=rows.count ? 409 : 404;
        goto done;
    }
#ifdef DEBUG
    if (!cmeArchiveS3VersioningEnabled(write->scope,cmeArchiveWriteTimeoutMs)) goto done;
#endif
    if (sqlite3_prepare_v2(db,"INSERT OR IGNORE INTO archive_writes "
        "SELECT ?1,?2,?3,?4,?5,?6 WHERE (SELECT count(*) FROM archive_writes WHERE state IN (0,2))<32",
        -1,&statement,NULL)!=SQLITE_OK || cmeArchiveBindOperation(statement,write) ||
        sqlite3_bind_text(statement,3,write->owner,-1,SQLITE_STATIC)!=SQLITE_OK ||
        sqlite3_bind_text(statement,4,write->fingerprint,-1,SQLITE_STATIC)!=SQLITE_OK ||
        sqlite3_bind_text(statement,5,revision,-1,SQLITE_STATIC)!=SQLITE_OK ||
        sqlite3_bind_int(statement,6,deleting ? cmeArchiveCancelling : cmeArchivePending)!=SQLITE_OK) goto done;
    step=sqlite3_step(statement);
    if (step!=SQLITE_DONE) goto done;
    if (!sqlite3_changes(db)) { result=409; goto done; }
    if (deleting)
    {
        if (!cmeArchiveStageDeletion(db,write,&rows) && !cmeArchiveRemoveRegistration(db,&rows)) result=0;
    }
    else if (!cmeArchiveSeal(db,write)) result=0;
done:
    sqlite3_finalize(statement);
    cmeArchiveRowsFree(&rows);
    cmeFree(revision);
    return(result);
}

static long cmeArchiveTimeLeft(int64_t deadline)
{
    int64_t now=cmeHTTPSStorageClockMs();
    return(now<0 || now>=deadline ? 0 : (long)(deadline-now));
}

static int cmeArchiveExclusivePrefix(const cmeHTTPSStorageScope *scope)
{
    size_t i,length=strlen(scope->base);
    for (i=0;i<cmeHTTPSStorageScopeCount;i++)
    {
        const cmeHTTPSStorageScope *other=&cmeHTTPSStorageScopes[i];
        size_t otherLength=strlen(other->base);
        if (other!=scope && !strncasecmp(other->base,scope->base,length<otherLength ? length : otherLength)) return(0);
    }
    return(1);
}

static int cmeArchivePartReferences(sqlite3 *db, const cmeArchiveWrite *write, const char **names, int count, int expected)
{
    const char *columns[]={"orgResourceId","storageId"};
    const char *values[]={write->scope->organization,write->scope->storage};
    cmeArchiveRows rows={0};
    const char *name;
    int i,j,result=1,seen[cmeHTTPSArchiveMaxParts]={0};
    if (cmeArchiveLookup(db,"documents",columns,values,2,write->key,&rows) ||
        (rows.count && rows.columns!=cmeIDDResourcesDBDocumentsNumCols)) goto done;
    for (i=1;i<=rows.count;i++)
    {
        name=rows.data[i*rows.columns+cmeIDDResourcesDBDocuments_columnFile];
        if (!name) goto done;
        for (j=0;j<count;j++)
            if (!strcmp(name,names[j]) && ++seen[j]>expected) goto done;
    }
    for (j=0;j<count;j++) if (seen[j]!=expected) goto done;
    result=0;
done:
    cmeArchiveRowsFree(&rows);
    return(result);
}

#ifdef DEBUG
static int cmeArchiveStageCloudDeletePart(sqlite3 *db, const cmeArchiveWrite *write, const char *scopeHash,
                                      char *sourceOperation, const char *name, int part, int count,
                                      cmeHTTPSStorageBuffer *buffer, int64_t deadline)
{
    sqlite3_stmt *pin=NULL,*receipt=NULL;
    cmeArchiveWrite source=*write;
    const char *version,*digest,*tag,*metadata;
    char calculatedDigest[65],*calculatedTag=NULL;
    cmeArchiveTransfer read={.reservation=1};
    int result=1,azure=write->scope->managedAzure,gcs=write->scope->managedGCS;

    if (sqlite3_prepare_v2(db,gcs ?
            "SELECT p.operation,p.generation,p.digest,u.tag,p.metageneration "
            "FROM archive_gcs_published_parts p JOIN archive_gcs_upload_receipts u USING(slot,operation,part) "
            "JOIN archive_writes w USING(slot,operation) "
            "WHERE p.scope=?1 AND p.slot=?2 AND p.name=?3 AND p.part=?4 AND w.owner=?5 AND w.state=?6 "
            "AND p.generation=u.generation AND p.digest=u.digest AND p.metageneration=u.metageneration "
            "AND ?7=(SELECT count(*) FROM archive_gcs_published_parts "
            "WHERE slot=p.slot AND operation=p.operation AND scope=p.scope)" :
            azure ?
            "SELECT p.operation,p.version,p.digest,u.tag,p.etag "
            "FROM archive_azure_published_parts p JOIN archive_azure_upload_receipts u USING(slot,operation,part) "
            "JOIN archive_writes w USING(slot,operation) "
            "WHERE p.scope=?1 AND p.slot=?2 AND p.name=?3 AND p.part=?4 AND w.owner=?5 AND w.state=?6 "
            "AND p.version=u.version AND p.digest=u.digest AND p.etag=u.etag "
            "AND ?7=(SELECT count(*) FROM archive_azure_published_parts "
            "WHERE slot=p.slot AND operation=p.operation AND scope=p.scope)" :
            "SELECT p.operation,p.version,p.digest,u.tag "
            "FROM archive_s3_published_parts p JOIN archive_s3_upload_receipts u USING(slot,operation,part) "
            "JOIN archive_writes w USING(slot,operation) "
            "WHERE p.scope=?1 AND p.slot=?2 AND p.name=?3 AND p.part=?4 AND w.owner=?5 AND w.state=?6 "
            "AND p.version=u.version AND p.digest=u.digest AND ?7=(SELECT count(*) FROM archive_s3_published_parts "
            "WHERE slot=p.slot AND operation=p.operation AND scope=p.scope)",-1,&pin,NULL)!=SQLITE_OK ||
        sqlite3_bind_text(pin,1,scopeHash,-1,SQLITE_STATIC)!=SQLITE_OK ||
        sqlite3_bind_text(pin,2,write->slot,-1,SQLITE_STATIC)!=SQLITE_OK ||
        sqlite3_bind_text(pin,3,name,-1,SQLITE_STATIC)!=SQLITE_OK ||
        sqlite3_bind_int(pin,4,part)!=SQLITE_OK ||
        sqlite3_bind_text(pin,5,write->owner,-1,SQLITE_STATIC)!=SQLITE_OK ||
        sqlite3_bind_int(pin,6,cmeArchivePublished)!=SQLITE_OK ||
        sqlite3_bind_int(pin,7,count)!=SQLITE_OK || sqlite3_step(pin)!=SQLITE_ROW) goto done;
    source.operation=cmeS3CatalogText(pin,0,32);
    version=cmeS3CatalogText(pin,1,cmeArchiveMaxVersionBytes);
    digest=cmeS3CatalogText(pin,2,64);
    tag=cmeS3CatalogText(pin,3,64);
    metadata=(azure || gcs) ? cmeS3CatalogText(pin,4,cmeS3MaxETagBytes) : NULL;
    if (!source.operation || strspn(source.operation,"0123456789abcdef")!=32 ||
        (*sourceOperation && strcmp(sourceOperation,source.operation)) ||
        !version || !cmeArchiveVersionValid(version) || !digest || strlen(digest)!=64 || !tag || strlen(tag)!=64 ||
        (azure && (!metadata || !cmeS3ETagValid(metadata))) ||
        (gcs && (!cmeGCSGenerationValid(version) || !metadata || !cmeGCSGenerationValid(metadata)))) goto done;
    read.version=version;
    read.tag=tag;
    read.metageneration=gcs ? metadata : NULL;
    if (cmeHTTPSStorageTransfer(write->scope,name,buffer,cmeArchiveTimeLeft(deadline),NULL,0,NULL,&read)!=200 ||
        !buffer->used || (!gcs && !*read.returnedETag) || (azure && strcmp(metadata,read.returnedETag)) ||
        cmeArchiveCloudProof(&source,name,buffer->bytes,(int)buffer->used,calculatedDigest,&calculatedTag) ||
        !calculatedTag || CRYPTO_memcmp(calculatedDigest,digest,64) || CRYPTO_memcmp(calculatedTag,tag,64)) goto done;
    if (sqlite3_prepare_v2(db,gcs ? "INSERT INTO archive_gcs_delete_parts "
            "(slot,operation,part,source_operation,generation,metageneration,digest,tag) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)" :
            azure ? "INSERT INTO archive_azure_delete_parts "
            "(slot,operation,part,source_operation,version,etag,digest,tag) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)" :
            "INSERT INTO archive_s3_delete_parts "
            "(slot,operation,part,source_operation,version,etag,digest,tag) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            -1,&receipt,NULL)!=SQLITE_OK || cmeArchiveBindOperation(receipt,write) ||
        sqlite3_bind_int(receipt,3,part)!=SQLITE_OK ||
        sqlite3_bind_text(receipt,4,source.operation,-1,SQLITE_STATIC)!=SQLITE_OK ||
        sqlite3_bind_text(receipt,5,version,-1,SQLITE_STATIC)!=SQLITE_OK ||
        sqlite3_bind_text(receipt,6,gcs ? read.returnedMetageneration : read.returnedETag,-1,SQLITE_STATIC)!=SQLITE_OK ||
        sqlite3_bind_text(receipt,7,digest,-1,SQLITE_STATIC)!=SQLITE_OK ||
        sqlite3_bind_text(receipt,8,tag,-1,SQLITE_STATIC)!=SQLITE_OK || sqlite3_step(receipt)!=SQLITE_DONE) goto done;
    strcpy(sourceOperation,source.operation);
    result=0;
done:
    sqlite3_finalize(receipt);
    sqlite3_finalize(pin);
    cmeFree(calculatedTag);
    return(result);
}
#endif

static int cmeArchiveStageDeletion(sqlite3 *db, const cmeArchiveWrite *write, const cmeArchiveRows *rows)
{
    char **parts[cmeHTTPSArchiveMaxParts]={0},ciphertext[cmeHTTPSArchiveMaxPartBytes];
    const char *names[cmeHTTPSArchiveMaxParts];
    sqlite3_stmt *insert=NULL;
    unsigned char *digest=NULL;
    const char *name,*mac;
    char *salt;
    int64_t deadline=cmeHTTPSStorageClockMs();
    int i,size,length,result=1;
#ifdef DEBUG
    char scopeHash[65],sourceOperation[33]={0};
    int managedCloud=write->scope->managedS3 || write->scope->managedAzure || write->scope->managedGCS;
    if (managedCloud && cmeArchiveScopeHash(write->scope,scopeHash)) return(1);
#endif

    if (deadline<0 || cmeHTTPSStorageInventory(rows->data,rows->columns,rows->count,parts,0)) return(1);
    for (i=0;i<rows->count;i++) names[i]=parts[i][cmeIDDResourcesDBDocuments_columnFile];
    if (cmeArchivePartReferences(db,write,names,rows->count,1)) return(1);
    deadline+=cmeArchiveWriteTimeoutMs;
    if (sqlite3_prepare_v2(db,"INSERT INTO archive_write_parts VALUES(?1,?2,?3,?4,?5,?6,?7)",
            -1,&insert,NULL)!=SQLITE_OK || cmeArchiveBindOperation(insert,write)) goto done;
    for (i=0;i<rows->count;i++)
    {
        name=parts[i][cmeIDDResourcesDBDocuments_columnFile];
        salt=parts[i][cmeIDDanydb_salt];
        mac=parts[i][cmeIDDResourcesDBDocuments_partMAC];
#ifdef DEBUG
        if (managedCloud)
        {
            cmeHTTPSStorageBuffer buffer={ciphertext,sizeof(ciphertext),0};
            if (cmeArchiveStageCloudDeletePart(db,write,scopeHash,sourceOperation,name,i+1,rows->count,&buffer,deadline)) goto done;
            size=(int)buffer.used;
        }
        else
#endif
        if (cmeHTTPSStorageReadPart(write->scope,name,ciphertext,sizeof(ciphertext),cmeArchiveTimeLeft(deadline),&size)) goto done;
        if (cmeHMACByteString((const unsigned char *)ciphertext,&digest,size,&length,cmeDefaultHshAlg,&salt,write->key) ||
            !digest || length!=64 || CRYPTO_memcmp(digest,mac,64) ||
            sqlite3_bind_int(insert,3,i+1)!=SQLITE_OK ||
            sqlite3_bind_text(insert,4,name,-1,SQLITE_TRANSIENT)!=SQLITE_OK ||
            sqlite3_bind_text(insert,5,salt,-1,SQLITE_TRANSIENT)!=SQLITE_OK ||
            sqlite3_bind_text(insert,6,mac,-1,SQLITE_TRANSIENT)!=SQLITE_OK ||
            sqlite3_bind_blob(insert,7,ciphertext,size,SQLITE_TRANSIENT)!=SQLITE_OK ||
            sqlite3_step(insert)!=SQLITE_DONE || sqlite3_reset(insert)!=SQLITE_OK) goto done;
        cmeFree(digest);
    }
    if (cmeArchiveTimeLeft(deadline)) result=0;
done:
    cmeFree(digest);
    sqlite3_finalize(insert);
    return(result);
}

static int cmeArchiveTransferPart(const cmeArchiveWrite *write, const char *name, const char *sealed, int length,
                                  int64_t deadline)
{
    char response[cmeHTTPSArchiveMaxPartBytes],match[96];
    cmeHTTPSStorageBuffer buffer={response,sizeof(response),0};
    unsigned char *digest=NULL;
    int i,size,result,status;

    if (write->action==cmeHTTPSArchiveCancel || write->action==cmeHTTPSArchiveDelete)
    {
        if (cmeDigestByteString((const unsigned char *)sealed,&digest,length,&size,"sha256") || size!=64)
        {
            cmeFree(digest);
            return(1);
        }
        for (i=0;i<size;i++) digest[i]=(unsigned char)tolower(digest[i]);
        snprintf(match,sizeof(match),"If-Match: \"%s\"",digest);
        cmeFree(digest);
        return(cmeHTTPSStorageTransfer(write->scope,name,&buffer,cmeArchiveTimeLeft(deadline),NULL,0,match,NULL)!=204);
    }

    status=cmeHTTPSStorageTransfer(write->scope,name,&buffer,cmeArchiveTimeLeft(deadline),sealed,length,"If-None-Match: *",NULL);
    if (status && status!=201 && status!=204 && status!=412) return(1);
    result=cmeHTTPSStorageReadPart(write->scope,name,response,sizeof(response),cmeArchiveTimeLeft(deadline),&size);
    return(result || size!=length || CRYPTO_memcmp(response,sealed,(size_t)length));
}

static int cmeArchiveRemoveRegistration(sqlite3 *db, const cmeArchiveRows *rows)
{
    sqlite3_stmt *statement=NULL;
    int i,result=1;
    if (sqlite3_prepare_v2(db,"DELETE FROM documents WHERE id=?",-1,&statement,NULL)!=SQLITE_OK) goto done;
    for (i=1;i<=rows->count;i++)
        if (sqlite3_bind_text(statement,1,rows->data[i*rows->columns+cmeIDDanydb_id],-1,SQLITE_STATIC)!=SQLITE_OK ||
            sqlite3_step(statement)!=SQLITE_DONE || sqlite3_changes(db)!=1 || sqlite3_reset(statement)!=SQLITE_OK) goto done;
    result=0;
done:
    sqlite3_finalize(statement);
    return(result);
}

#ifdef DEBUG
static int cmeArchivePublishCloudPart(sqlite3_stmt *query, sqlite3_stmt *insert, const cmeArchiveWrite *write,
                                  const char *name, const char *sealed, int length, int64_t deadline)
{
    const char *digest=cmeS3CatalogText(query,5,64),*tag=cmeS3CatalogText(query,6,64);
    const char *version=cmeS3CatalogText(query,7,cmeArchiveMaxVersionBytes);
    int azure=write->scope->managedAzure,gcs=write->scope->managedGCS;
    const char *metadata=(azure || gcs) ? cmeS3CatalogText(query,8,cmeS3MaxETagBytes) : NULL;
    char expectedDigest[65],*expectedTag=NULL,response[cmeHTTPSArchiveMaxPartBytes];
    cmeHTTPSStorageBuffer buffer={response,sizeof(response),0};
    cmeArchiveTransfer confirm={.version=version,.tag=tag,.metageneration=gcs ? metadata : NULL};
    int result=1;

    if (!digest || strlen(digest)!=64 || !tag || strlen(tag)!=64 || !version || !cmeArchiveVersionValid(version) ||
        (azure && (!metadata || !cmeS3ETagValid(metadata))) ||
        (gcs && (!cmeGCSGenerationValid(version) || !metadata || !cmeGCSGenerationValid(metadata))) ||
        cmeArchiveCloudProof(write,name,sealed,length,expectedDigest,&expectedTag) || !expectedTag ||
        CRYPTO_memcmp(digest,expectedDigest,64) || CRYPTO_memcmp(tag,expectedTag,64) ||
        cmeHTTPSStorageTransfer(write->scope,name,&buffer,cmeArchiveTimeLeft(deadline),NULL,0,NULL,&confirm)!=200 ||
        buffer.used!=(size_t)length || CRYPTO_memcmp(response,sealed,(size_t)length) ||
        (azure && strcmp(metadata,confirm.returnedETag)) ||
        sqlite3_bind_text(insert,4,name,-1,SQLITE_TRANSIENT)!=SQLITE_OK ||
        sqlite3_bind_text(insert,5,version,-1,SQLITE_TRANSIENT)!=SQLITE_OK ||
        sqlite3_bind_text(insert,6,digest,-1,SQLITE_TRANSIENT)!=SQLITE_OK ||
        sqlite3_bind_int(insert,7,sqlite3_column_int(query,0))!=SQLITE_OK ||
        (metadata && sqlite3_bind_text(insert,8,metadata,-1,SQLITE_TRANSIENT)!=SQLITE_OK) || sqlite3_step(insert)!=SQLITE_DONE ||
        sqlite3_reset(insert)!=SQLITE_OK) goto done;
    result=0;
done:
    cmeFree(expectedTag);
    return(result);
}
#endif

static int cmeArchiveFinish(sqlite3 *db, const cmeArchiveWrite *write)
{
    struct { char name[65],salt[cmeDefaultValueSaltCharLen+1],mac[65]; } parts[cmeHTTPSArchiveMaxParts];
    const char *names[cmeHTTPSArchiveMaxParts],*salts[cmeHTTPSArchiveMaxParts],*macs[cmeHTTPSArchiveMaxParts];
    sqlite3_stmt *query=NULL;
    cmeArchiveRows rows={0};
    char *previous=NULL,*revision=NULL,*partSalt;
    unsigned char *verified=NULL;
    const char *name,*salt,*mac,*sealed;
    int state,step,count=0,length,result,failed=0,macLength;
    int cancel=write->action==cmeHTTPSArchiveCancel || write->action==cmeHTTPSArchiveDelete;
    int64_t deadline=cmeHTTPSStorageClockMs();
    const char *partsQuery="SELECT part,name,salt,mac,sealed FROM archive_write_parts "
                           "WHERE slot=?1 AND operation=?2 ORDER BY part";
#ifdef DEBUG
    sqlite3_stmt *pins=NULL;
    char scopeHash[65];
#endif

    if (deadline<0 || !cmeArchiveStorageMatches(db,write)) return(503);
    deadline+=cmeArchiveWriteTimeoutMs;
    result=cmeArchiveFindOperation(db,write,&state,&previous);
    if (result) goto done;
    if (state==cmeArchivePublished && !cancel) { result=write->action==cmeHTTPSArchiveCreate ? 201 : 200; goto done; }
    if (state==cmeArchiveCancelled && cancel) { result=204; goto done; }
    if (state!=(cancel ? cmeArchiveCancelling : cmeArchivePending)) { result=409; goto done; }

    result=503;
    if (!cancel)
    {
        if (cmeArchiveCurrent(db,write,&rows,&revision)) goto done;
        if (strcmp(previous,revision)) { result=409; goto done; }
    }
#ifdef DEBUG
    if (write->scope->managedS3 || write->scope->managedAzure || write->scope->managedGCS)
    {
        int azure=write->scope->managedAzure,gcs=write->scope->managedGCS;
        partsQuery=gcs ? "SELECT p.part,p.name,p.salt,p.mac,p.sealed,r.digest,r.tag,r.generation,r.metageneration "
                         "FROM archive_write_parts p LEFT JOIN archive_gcs_upload_receipts r USING(slot,operation,part) "
                         "WHERE p.slot=?1 AND p.operation=?2 ORDER BY p.part" :
                         azure ? "SELECT p.part,p.name,p.salt,p.mac,p.sealed,r.digest,r.tag,r.version,r.etag "
                           "FROM archive_write_parts p LEFT JOIN archive_azure_upload_receipts r USING(slot,operation,part) "
                           "WHERE p.slot=?1 AND p.operation=?2 ORDER BY p.part" :
                           "SELECT p.part,p.name,p.salt,p.mac,p.sealed,r.digest,r.tag,r.version "
                           "FROM archive_write_parts p LEFT JOIN archive_s3_upload_receipts r USING(slot,operation,part) "
                           "WHERE p.slot=?1 AND p.operation=?2 ORDER BY p.part";
        if ((write->scope->managedS3 && !cmeArchiveS3VersioningEnabled(write->scope,cmeArchiveTimeLeft(deadline))) ||
            cmeArchiveScopeHash(write->scope,scopeHash) ||
            sqlite3_prepare_v2(db,gcs ?
                               "INSERT INTO archive_gcs_published_parts (slot,operation,scope,name,generation,digest,part,metageneration) "
                               "VALUES(?1,?2,?3,?4,?5,?6,?7,?8)" :
                               azure ?
                               "INSERT INTO archive_azure_published_parts (slot,operation,scope,name,version,digest,part,etag) "
                               "VALUES(?1,?2,?3,?4,?5,?6,?7,?8)" :
                               "INSERT INTO archive_s3_published_parts (slot,operation,scope,name,version,digest,part) "
                               "VALUES(?1,?2,?3,?4,?5,?6,?7)",-1,&pins,NULL)!=SQLITE_OK ||
            cmeArchiveBindOperation(pins,write) || sqlite3_bind_text(pins,3,scopeHash,-1,SQLITE_STATIC)!=SQLITE_OK) goto done;
    }
#endif
    if (sqlite3_prepare_v2(db,partsQuery,-1,&query,NULL)!=SQLITE_OK ||
        cmeArchiveBindOperation(query,write)) goto done;
    while ((step=sqlite3_step(query))==SQLITE_ROW)
    {
        name=(const char *)sqlite3_column_text(query,1);
        salt=(const char *)sqlite3_column_text(query,2);
        mac=(const char *)sqlite3_column_text(query,3);
        sealed=sqlite3_column_blob(query,4);
        length=sqlite3_column_bytes(query,4);
        if (count==cmeHTTPSArchiveMaxParts || sqlite3_column_int(query,0)!=count+1 ||
            !cmeHTTPSStoragePartNameValid(name) || (!cancel && strlen(name)!=64) ||
            !salt || strlen(salt)!=cmeDefaultValueSaltCharLen || !cmeIsHexString(salt) ||
            !mac || strlen(mac)!=64 || !cmeIsHexString(mac) || !sealed ||
            length<1 || length>cmeHTTPSArchiveMaxPartBytes) goto done;
        if (write->action==cmeHTTPSArchiveDelete || write->scope->managedS3 || write->scope->managedAzure ||
            write->scope->managedGCS)
        {
            partSalt=(char *)salt;
            if (cmeHMACByteString((const unsigned char *)sealed,&verified,length,&macLength,cmeDefaultHshAlg,
                    &partSalt,write->key) || !verified || macLength!=64 || CRYPTO_memcmp(verified,mac,64)) goto done;
            cmeFree(verified);
        }
#ifdef DEBUG
        if (pins)
        {
            if (cmeArchivePublishCloudPart(query,pins,write,name,sealed,length,deadline)) goto done;
        }
        else
#endif
        if (cmeArchiveTransferPart(write,name,sealed,length,deadline))
        {
            if (!cancel) goto done;
            failed=1; // Attempt the remaining unpublished names even if one name conflicts.
        }
        if (!cancel)
        {
            memcpy(parts[count].name,name,sizeof(parts[count].name));
            memcpy(parts[count].salt,salt,sizeof(parts[count].salt));
            memcpy(parts[count].mac,mac,sizeof(parts[count].mac));
            names[count]=parts[count].name; salts[count]=parts[count].salt; macs[count]=parts[count].mac;
        }
        count++;
    }
    if (step!=SQLITE_DONE || !count || failed || !cmeArchiveTimeLeft(deadline)) goto done;
    sqlite3_finalize(query); query=NULL;
    if (!cancel && (count!=(write->length+cmeMaxRAWDataInPart-1)/cmeMaxRAWDataInPart ||
        cmeArchiveRemoveRegistration(db,&rows) ||
        cmeRegisterSecureDBParts(db,names,count,salts,macs,count,write->key,write->user,write->scope->organization,
            rows.count ? rows.data[rows.columns+cmeIDDResourcesDBDocuments_resourceInfo] : "",
            "file.raw",write->document,write->scope->storage,write->scope->organization))) goto done;
    if (cmeArchiveChangeState(db,write,cancel ? cmeArchiveCancelled : cmeArchivePublished,1)) goto done;
    result=cancel ? 204 : (write->action==cmeHTTPSArchiveCreate ? 201 : 200);
done:
    sqlite3_finalize(query);
#ifdef DEBUG
    sqlite3_finalize(pins);
#endif
    cmeArchiveRowsFree(&rows);
    cmeFree(previous);
    cmeFree(revision);
    cmeFree(verified);
    return(result);
}
#ifdef DEBUG
static int cmeArchiveConfirmStagedPart(sqlite3 *db, const cmeArchiveWrite *write, int part, int64_t deadline)
{
    sqlite3_stmt *query=NULL,*update=NULL;
    const char *name,*sealed,*digest,*tag,*version;
    char *expectedTag=NULL,expectedDigest[65],response[cmeHTTPSArchiveMaxPartBytes];
    cmeHTTPSStorageBuffer buffer={response,sizeof(response),0};
    cmeArchiveTransfer upload={0},confirm={0};
    int length,status,result=1,azure=write->scope->provider==cmeArchiveAzure;
    int gcs=write->scope->provider==cmeArchiveGCS;
    int created=azure ? 201 : 200;

    if (sqlite3_prepare_v2(db,gcs ?
                           "SELECT p.name,p.sealed,r.digest,r.tag,r.generation,r.metageneration FROM archive_write_parts p "
                           "JOIN archive_gcs_upload_receipts r USING(slot,operation,part) "
                           "WHERE p.slot=?1 AND p.operation=?2 AND p.part=?3" :
                           azure ? "SELECT p.name,p.sealed,r.digest,r.tag,r.version,r.etag FROM archive_write_parts p "
                           "JOIN archive_azure_upload_receipts r USING(slot,operation,part) "
                           "WHERE p.slot=?1 AND p.operation=?2 AND p.part=?3" :
                           "SELECT p.name,p.sealed,r.digest,r.tag,r.version FROM archive_write_parts p "
                           "JOIN archive_s3_upload_receipts r USING(slot,operation,part) "
                           "WHERE p.slot=?1 AND p.operation=?2 AND p.part=?3",-1,&query,NULL)!=SQLITE_OK ||
        cmeArchiveBindOperation(query,write) || sqlite3_bind_int(query,3,part)!=SQLITE_OK ||
        sqlite3_step(query)!=SQLITE_ROW) goto done;
    name=(const char *)sqlite3_column_text(query,0);
    sealed=sqlite3_column_blob(query,1);
    length=sqlite3_column_bytes(query,1);
    digest=(const char *)sqlite3_column_text(query,2);
    tag=(const char *)sqlite3_column_text(query,3);
    version=(const char *)sqlite3_column_text(query,4);
    if (!cmeHTTPSStoragePartNameValid(name) || strlen(name)!=64 || !sealed || length<1 || length>cmeHTTPSArchiveMaxPartBytes ||
        !digest || strlen(digest)!=64 || !tag || strlen(tag)!=64 ||
        cmeArchiveCloudProof(write,name,sealed,length,expectedDigest,&expectedTag) || !expectedTag ||
        CRYPTO_memcmp(digest,expectedDigest,64) || CRYPTO_memcmp(tag,expectedTag,64)) goto done;
    if (version)
    {
        const char *metadata=(azure || gcs) ? cmeS3CatalogText(query,5,cmeS3MaxETagBytes) : NULL;
        result=!cmeArchiveVersionValid(version) || (azure && (!metadata || !cmeS3ETagValid(metadata))) ||
            (gcs && (!cmeS3CatalogText(query,4,19) || !cmeGCSGenerationValid(version) ||
                     !metadata || !cmeGCSGenerationValid(metadata)));
        goto done;
    }
    if (gcs && sqlite3_column_type(query,5)!=SQLITE_NULL) goto done;
    upload.digest=digest;
    upload.tag=tag;
    status=cmeHTTPSStorageTransfer(write->scope,name,&buffer,cmeArchiveTimeLeft(deadline),sealed,length,
                                  gcs ? "x-goog-if-generation-match: 0" : "If-None-Match: *",&upload);
    if (status!=created && status!=412 && status!=0) goto done;
    confirm.tag=tag;
    if (status!=created)
    {
        buffer.used=0;
        if (cmeHTTPSStorageTransfer(write->scope,name,&buffer,cmeArchiveTimeLeft(deadline),NULL,0,NULL,&confirm)!=200 ||
            buffer.used!=(size_t)length || CRYPTO_memcmp(response,sealed,(size_t)length)) goto done;
        strcpy(upload.returnedVersion,confirm.returnedVersion);
        strcpy(upload.returnedETag,confirm.returnedETag);
        strcpy(upload.returnedMetageneration,confirm.returnedMetageneration);
    }
    if (azure && !*upload.returnedETag) goto done;
    confirm.version=upload.returnedVersion;
    buffer.used=0;
    if (cmeHTTPSStorageTransfer(write->scope,name,&buffer,cmeArchiveTimeLeft(deadline),NULL,0,NULL,&confirm)!=200 ||
        buffer.used!=(size_t)length || CRYPTO_memcmp(response,sealed,(size_t)length) ||
        (azure && strcmp(upload.returnedETag,confirm.returnedETag)) ||
        (gcs && strcmp(upload.returnedMetageneration,confirm.returnedMetageneration)) ||
        sqlite3_prepare_v2(db,gcs ?
                           "UPDATE archive_gcs_upload_receipts SET generation=?4,metageneration=?5 "
                           "WHERE slot=?1 AND operation=?2 AND part=?3 AND generation IS NULL" :
                           azure ?
                           "UPDATE archive_azure_upload_receipts SET version=?4,etag=?5 WHERE slot=?1 AND operation=?2 AND part=?3 AND version IS NULL" :
                           "UPDATE archive_s3_upload_receipts SET version=?4 WHERE slot=?1 AND operation=?2 AND part=?3 AND version IS NULL",
                           -1,&update,NULL)!=SQLITE_OK || cmeArchiveBindOperation(update,write) ||
        sqlite3_bind_int(update,3,part)!=SQLITE_OK || sqlite3_bind_text(update,4,confirm.returnedVersion,-1,SQLITE_TRANSIENT)!=SQLITE_OK ||
        (azure && sqlite3_bind_text(update,5,confirm.returnedETag,-1,SQLITE_TRANSIENT)!=SQLITE_OK) ||
        (gcs && sqlite3_bind_text(update,5,confirm.returnedMetageneration,-1,SQLITE_TRANSIENT)!=SQLITE_OK) ||
        sqlite3_step(update)!=SQLITE_DONE || sqlite3_changes(db)!=1) goto done;
    result=0;
done:
    sqlite3_finalize(query);
    sqlite3_finalize(update);
    cmeFree(expectedTag);
    return(result);
}

static int cmeArchiveStageCloudUpload(sqlite3 *db, const cmeArchiveWrite *write)
{
    int part,state,count=(write->length+cmeMaxRAWDataInPart-1)/cmeMaxRAWDataInPart;
    int64_t deadline=cmeHTTPSStorageClockMs();
    if (deadline<0) return(503);
    deadline+=cmeArchiveWriteTimeoutMs;
    for (part=1;part<=count;part++)
    {
        if (sqlite3_exec(db,"BEGIN IMMEDIATE",NULL,NULL,NULL)!=SQLITE_OK || !cmeArchiveStorageMatches(db,write) ||
            cmeArchiveFindOperation(db,write,&state,NULL) || state!=cmeArchivePending ||
            cmeArchiveConfirmStagedPart(db,write,part,deadline) ||
            sqlite3_exec(db,"COMMIT",NULL,NULL,NULL)!=SQLITE_OK) return(503);
    }
    return(202);
}

enum { cmeS3Reserved, cmeS3ReservationFailed, cmeS3ReservationRetry };
enum { cmeS3InstallMarker, cmeS3VerifyMarker, cmeS3RetireData };

static int cmeArchiveRememberReservation(sqlite3 *db, const cmeArchiveWrite *write, int part,
                                           const char *version, const char *etag, const char *marker)
{
    sqlite3_stmt *statement=NULL;
    int result=1;
    if (sqlite3_prepare_v2(db,write->scope->managedAzure ?
            "INSERT INTO archive_azure_reservations VALUES(?1,?2,?3,?4,?5,?6) "
            "ON CONFLICT(slot,operation,part) DO UPDATE SET marker_version=excluded.marker_version "
            "WHERE archive_azure_reservations.marker_version IS NULL "
            "AND archive_azure_reservations.data_version IS excluded.data_version "
            "AND archive_azure_reservations.data_etag IS excluded.data_etag" :
            "INSERT INTO archive_s3_reservations VALUES(?1,?2,?3,?4,?5,?6) "
            "ON CONFLICT(slot,operation,part) DO UPDATE SET marker_version=excluded.marker_version "
            "WHERE archive_s3_reservations.marker_version IS NULL "
            "AND archive_s3_reservations.data_version IS excluded.data_version "
            "AND archive_s3_reservations.data_etag IS excluded.data_etag",-1,&statement,NULL)==SQLITE_OK &&
        !cmeArchiveBindOperation(statement,write) && sqlite3_bind_int(statement,3,part)==SQLITE_OK &&
        sqlite3_bind_text(statement,4,version,-1,SQLITE_STATIC)==SQLITE_OK &&
        sqlite3_bind_text(statement,5,etag,-1,SQLITE_STATIC)==SQLITE_OK &&
        sqlite3_bind_text(statement,6,marker,-1,SQLITE_STATIC)==SQLITE_OK &&
        sqlite3_step(statement)==SQLITE_DONE && sqlite3_changes(db)==1) result=0;
    sqlite3_finalize(statement);
    return(result);
}

static int cmeArchiveMarkerMatches(const cmeArchiveTransfer *remote, const cmeHTTPSStorageBuffer *buffer,
                                     const char *marker, size_t length, const char *tag)
{
    return(buffer->used==length && !strcmp(remote->returnedTag,tag) && !CRYPTO_memcmp(buffer->bytes,marker,length));
}

enum { cmeS3ListMaxPages=8, cmeS3ListMaxBody=128*1024 };
typedef struct
{
    char key[cmeArchiveMaxVersionBytes+1],version[cmeArchiveMaxVersionBytes+1];
} cmeS3ListCursor;

typedef struct
{
    char value[cmeArchiveMaxVersionBytes+1];
    int seen;
} cmeS3ListField;

enum { cmeS3ListBucket, cmeS3ListPrefix, cmeS3ListTruncated, cmeS3ListKey, cmeS3ListVersion,
       cmeS3ListNextKey, cmeS3ListNextVersion, cmeS3ListMaxKeys, cmeS3ListEntryKey, cmeS3ListEntryVersion,
       cmeS3ListFieldCount };

typedef struct
{
    XML_Parser parser;
    const char *key,*version;
    cmeS3ListField fields[cmeS3ListFieldCount],*field;
    size_t length;
    int depth,entry,entries,present;
} cmeS3VersionList;

static int cmeS3ListVersionValid(const char *version)
{
    return(!strcmp(version,"null") || cmeArchiveVersionValid(version));
}

static void XMLCALL cmeS3ListStart(void *context, const XML_Char *name, const XML_Char **attributes)
{
    static const char ns[]="http://s3.amazonaws.com/doc/2006-03-01/|";
    static const char *const pageFields[]={"Name","Prefix","IsTruncated","KeyMarker","VersionIdMarker",
                                          "NextKeyMarker","NextVersionIdMarker","MaxKeys"};
    cmeS3VersionList *list=context;
    int field=-1;

    if (++list->depth>12 || list->field || strncmp(name,ns,sizeof(ns)-1)) goto invalid;
    name+=sizeof(ns)-1;
    if (list->depth==1)
    {
        if (strcmp(name,"ListVersionsResult") || *attributes) goto invalid;
    }
    else if (list->depth==2)
    {
        if (*attributes) goto invalid;
        if (!strcmp(name,"Version") || !strcmp(name,"DeleteMarker"))
        {
            if (++list->entries>cmeS3ListPageEntries) goto invalid;
            list->entry=1;
            list->fields[cmeS3ListEntryKey]=(cmeS3ListField){0};
            list->fields[cmeS3ListEntryVersion]=(cmeS3ListField){0};
            return;
        }
        for (field=0;field<=cmeS3ListMaxKeys;field++)
            if (!strcmp(name,pageFields[field])) break;
        if (field>cmeS3ListMaxKeys) goto invalid;
    }
    else if (list->depth==3)
    {
        if (!list->entry) goto invalid;
        if (!strcmp(name,"Key")) field=cmeS3ListEntryKey;
        else if (!strcmp(name,"VersionId")) field=cmeS3ListEntryVersion;
    }
    if (field>=0)
    {
        if (*attributes || list->fields[field].seen) goto invalid;
        list->field=&list->fields[field];
        list->field->seen=1;
        list->length=0;
    }
    return;
invalid:
    XML_StopParser(list->parser,XML_FALSE);
}

static void XMLCALL cmeS3ListText(void *context, const XML_Char *text, int length)
{
    cmeS3VersionList *list=context;
    int i;

    if (list->field)
    {
        if ((size_t)length>sizeof(list->field->value)-1-list->length)
        {
            XML_StopParser(list->parser,XML_FALSE);
            return;
        }
        memcpy(list->field->value+list->length,text,(size_t)length);
        list->length+=(size_t)length;
        list->field->value[list->length]=0;
    }
    else if (list->depth<=2)
    {
        for (i=0;i<length;i++)
            if (!isspace((unsigned char)text[i]))
            {
                XML_StopParser(list->parser,XML_FALSE);
                return;
            }
    }
}

static void XMLCALL cmeS3ListEnd(void *context, const XML_Char *name)
{
    cmeS3VersionList *list=context;
    const char *key=list->fields[cmeS3ListEntryKey].value,*version=list->fields[cmeS3ListEntryVersion].value;

    (void)name;
    list->field=NULL;
    if (list->depth--==2 && list->entry)
    {
        list->entry=0;
        if (strncmp(key,list->key,strlen(list->key)) || !cmeS3ListVersionValid(version))
            XML_StopParser(list->parser,XML_FALSE);
        else if (!strcmp(key,list->key) && !strcmp(version,list->version)) list->present=1;
    }
}

static void XMLCALL cmeS3ListDoctype(void *context, const XML_Char *name, const XML_Char *system,
                                    const XML_Char *publicId, int internal)
{
    cmeS3VersionList *list=context;
    (void)name;
    (void)system;
    (void)publicId;
    (void)internal;
    XML_StopParser(list->parser,XML_FALSE);
}

/* A complete, correctly scoped traversal is required to prove absence. */
static int cmeS3ListPage(const cmeHTTPSStorageBuffer *body, const char *bucket, size_t bucketLength,
                         const char *key, const char *version, const cmeS3ListCursor *current, cmeS3ListCursor *next)
{
    cmeS3VersionList list={.key=key,.version=version};
    const char *name=list.fields[cmeS3ListBucket].value,*truncated=list.fields[cmeS3ListTruncated].value;
    const char *nextKey=list.fields[cmeS3ListNextKey].value,*nextVersion=list.fields[cmeS3ListNextVersion].value;
    int valid;

    if (!(list.parser=XML_ParserCreateNS(NULL,'|'))) return(0);
    XML_SetUserData(list.parser,&list);
    XML_SetElementHandler(list.parser,cmeS3ListStart,cmeS3ListEnd);
    XML_SetCharacterDataHandler(list.parser,cmeS3ListText);
    XML_SetStartDoctypeDeclHandler(list.parser,cmeS3ListDoctype);
    valid=(XML_Parse(list.parser,body->bytes,(int)body->used,XML_TRUE)==XML_STATUS_OK);
    XML_ParserFree(list.parser);
    if (!valid || list.present || strlen(name)!=bucketLength || memcmp(name,bucket,bucketLength) ||
        strcmp(list.fields[cmeS3ListPrefix].value,key) || strcmp(list.fields[cmeS3ListKey].value,current->key) ||
        strcmp(list.fields[cmeS3ListVersion].value,current->version)) return(0);
    if (!strcmp(truncated,"false")) return(!*nextKey && !*nextVersion);
    if (strcmp(truncated,"true") || !list.entries || strncmp(nextKey,key,strlen(key)) ||
        strcmp(nextKey,current->key)<0 || !cmeS3ListVersionValid(nextVersion)) return(0);
    strcpy(next->key,nextKey);
    strcpy(next->version,nextVersion);
    return(1);
}

static int cmeArchiveS3ListedAbsent(const cmeArchiveWrite *write, const char *name, const char *version, int64_t deadline)
{
    const char *bucket=write->scope->base+5,*prefix=strchr(bucket,'/');
    cmeS3ListCursor cursors[cmeS3ListMaxPages+1]={0};
    char key[cmeArchiveMaxVersionBytes+1],*response=malloc(cmeS3ListMaxBody);
    cmeHTTPSStorageBuffer body={response,cmeS3ListMaxBody,0};
    cmeArchiveTransfer list={.listPrefix=key};
    int page,i,absent=0;
    int length=snprintf(key,sizeof(key),"%s%s",prefix+1,name);

    if (!response || length<0 || (size_t)length>=sizeof(key)) goto done;
    for (page=0;page<cmeS3ListMaxPages;page++)
    {
        body.used=0;
        if (cmeHTTPSStorageTransfer(write->scope,name,&body,cmeArchiveTimeLeft(deadline),NULL,0,NULL,&list)!=200 ||
            !cmeS3ListPage(&body,bucket,(size_t)(prefix-bucket),key,version,&cursors[page],&cursors[page+1])) goto done;
        if (!*cursors[page+1].key)
        {
            absent=1;
            goto done;
        }
        for (i=0;i<=page;i++)
            if (!strcmp(cursors[i].key,cursors[page+1].key) &&
                !strcmp(cursors[i].version,cursors[page+1].version)) goto done;
        list.listKeyMarker=cursors[page+1].key;
        list.listVersionMarker=cursors[page+1].version;
    }
done:
    free(response);
    return(absent);
}

static int cmeArchiveRemoveCloudVersion(const cmeArchiveWrite *write, const char *name, const char *version,
                                     const char *metadata, const char *tag, const char *sealed, int length, int64_t deadline)
{
    int azure=write->scope->managedAzure,gcs=write->scope->managedGCS;
    char response[cmeHTTPSArchiveMaxPartBytes];
    cmeHTTPSStorageBuffer buffer={response,sizeof(response),0};
    cmeArchiveTransfer read={.version=version,.reservation=1,.checkAbsence=1,
                              .metageneration=gcs ? metadata : NULL};
    cmeArchiveTransfer remove={.version=version,.deleteVersion=1,.matchMetageneration=gcs ? metadata : NULL};
    char match[10+cmeS3MaxETagBytes+1];
    const char *condition=NULL;
    int status=cmeHTTPSStorageTransfer(write->scope,name,&buffer,cmeArchiveTimeLeft(deadline),NULL,0,NULL,&read);

    if (status==200)
    {
        if ((!gcs && strcmp(read.returnedETag,metadata)) || strcmp(read.returnedTag,tag) ||
            buffer.used!=(size_t)length || CRYPTO_memcmp(response,sealed,(size_t)length)) return(1);
        if (azure)
        {
            snprintf(match,sizeof(match),"If-Match: %s",metadata);
            condition=match;
        }
        if (gcs)
        {
            snprintf(match,sizeof(match),"%s%s",cmeGCSGenerationCondition,version);
            condition=match;
        }
        buffer.used=0;
        status=cmeHTTPSStorageTransfer(write->scope,name,&buffer,cmeArchiveTimeLeft(deadline),NULL,0,condition,&remove);
        if (status!=0 && status!=(azure ? 202 : 204) && (!(azure || gcs) || status!=404)) return(1);
        buffer.used=0;
        status=cmeHTTPSStorageTransfer(write->scope,name,&buffer,cmeArchiveTimeLeft(deadline),NULL,0,NULL,&read);
    }
    if (read.versionAbsent) return(0);
    if (azure || gcs || (status!=0 && status!=404 && status!=503)) return(1);
    return(!cmeArchiveS3ListedAbsent(write,name,version,deadline));
}

static int cmeArchiveConfirmReservationVersion(const cmeArchiveWrite *write, const char *name,
                                                    const cmeArchiveTransfer *current, const char *tag,
                                                    const char *bytes, int length, int64_t deadline)
{
    char response[cmeHTTPSArchiveMaxPartBytes];
    cmeHTTPSStorageBuffer buffer={response,sizeof(response),0};
    int gcs=write->scope->managedGCS;
    cmeArchiveTransfer exact={.version=current->returnedVersion,.tag=tag,
        .metageneration=gcs ? current->returnedMetageneration : NULL};

    return((gcs ? *current->returnedMetageneration : *current->returnedETag) &&
        cmeHTTPSStorageTransfer(write->scope,name,&buffer,cmeArchiveTimeLeft(deadline),NULL,0,NULL,&exact)==200 &&
        (gcs || !strcmp(exact.returnedETag,current->returnedETag)) &&
        buffer.used==(size_t)length && !CRYPTO_memcmp(response,bytes,(size_t)length));
}

static int cmeArchiveRememberGCSReservation(sqlite3 *db, const cmeArchiveWrite *write, int part,
                                           const char *generation, const char *metageneration,
                                           const cmeArchiveTransfer *marker)
{
    sqlite3_stmt *statement=NULL;
    int result=1;
    if (sqlite3_prepare_v2(db,"INSERT INTO archive_gcs_reservations VALUES(?1,?2,?3,?4,?5,?6,?7) "
        "ON CONFLICT(slot,operation,part) DO UPDATE SET marker_generation=excluded.marker_generation,"
        "marker_metageneration=excluded.marker_metageneration WHERE archive_gcs_reservations.marker_generation IS NULL "
        "AND archive_gcs_reservations.data_generation IS excluded.data_generation "
        "AND archive_gcs_reservations.data_metageneration IS excluded.data_metageneration",
        -1,&statement,NULL)==SQLITE_OK && !cmeArchiveBindOperation(statement,write) &&
        sqlite3_bind_int(statement,3,part)==SQLITE_OK &&
        sqlite3_bind_text(statement,4,generation,-1,SQLITE_STATIC)==SQLITE_OK &&
        sqlite3_bind_text(statement,5,metageneration,-1,SQLITE_STATIC)==SQLITE_OK &&
        sqlite3_bind_text(statement,6,marker ? marker->returnedVersion : NULL,-1,SQLITE_STATIC)==SQLITE_OK &&
        sqlite3_bind_text(statement,7,marker ? marker->returnedMetageneration : NULL,-1,SQLITE_STATIC)==SQLITE_OK &&
        sqlite3_step(statement)==SQLITE_DONE && sqlite3_changes(db)==1) result=0;
    sqlite3_finalize(statement);
    return(result);
}

static int cmeArchiveReserveGCSPart(sqlite3 *db, const cmeArchiveWrite *write, int part, int64_t deadline, int action)
{
    const char *name,*sealed,*storedDigest,*storedTag,*values[6];
    const char **upload=values,**data=values+2,**savedMarker=values+4;
    cmeArchiveWrite source=*write;
    char body[sizeof("CDSE-GCS-RESERVATION-1\n")+65],response[cmeHTTPSArchiveMaxPartBytes],digest[65];
    char condition[sizeof(cmeGCSGenerationCondition)+19],scopeHash[65],*dataTag=NULL,*markerTag=NULL,*context=NULL;
    unsigned char hash[32];
    unsigned int hashLength;
    sqlite3_stmt *query=NULL;
    cmeHTTPSStorageBuffer buffer={response,sizeof(response),0};
    cmeArchiveTransfer current={.reservation=1},put={.reservation=1};
    int i,length,markerLength,status,result=cmeS3ReservationFailed,deleting=write->action==cmeHTTPSArchiveDelete;

    if (deleting && cmeArchiveScopeHash(write->scope,scopeHash)) goto done;
    if (sqlite3_prepare_v2(db,deleting ?
        "SELECT p.name,p.sealed,d.digest,d.tag,d.generation,d.metageneration,"
        "d.generation,d.metageneration,r.marker_generation,r.marker_metageneration,d.source_operation "
        "FROM archive_write_parts p JOIN archive_gcs_delete_parts d USING(slot,operation,part) "
        "JOIN archive_gcs_published_parts s ON s.slot=p.slot AND s.operation=d.source_operation AND s.part=p.part "
        "AND s.scope=?4 AND s.name=p.name AND s.generation=d.generation "
        "AND s.metageneration=d.metageneration AND s.digest=d.digest "
        "JOIN archive_gcs_upload_receipts u ON u.slot=s.slot AND u.operation=s.operation AND u.part=s.part "
        "AND u.generation=s.generation AND u.metageneration=s.metageneration AND u.digest=s.digest AND u.tag=d.tag "
        "JOIN archive_writes w ON w.slot=s.slot AND w.operation=s.operation AND w.owner=?5 AND w.state=?6 "
        "LEFT JOIN archive_gcs_reservations r ON r.slot=p.slot AND r.operation=p.operation AND r.part=p.part "
        "WHERE p.slot=?1 AND p.operation=?2 AND p.part=?3 "
        "AND (r.slot IS NULL OR (r.data_generation=d.generation AND r.data_metageneration=d.metageneration "
        "AND r.marker_generation IS NOT NULL AND r.marker_metageneration IS NOT NULL))" :
        "SELECT p.name,p.sealed,u.digest,u.tag,u.generation,u.metageneration,"
        "r.data_generation,r.data_metageneration,r.marker_generation,r.marker_metageneration "
        "FROM archive_write_parts p JOIN archive_gcs_upload_receipts u USING(slot,operation,part) "
        "LEFT JOIN archive_gcs_reservations r USING(slot,operation,part) "
        "WHERE p.slot=?1 AND p.operation=?2 AND p.part=?3",-1,&query,NULL)!=SQLITE_OK ||
        cmeArchiveBindOperation(query,write) || sqlite3_bind_int(query,3,part)!=SQLITE_OK ||
        (deleting && (sqlite3_bind_text(query,4,scopeHash,-1,SQLITE_STATIC)!=SQLITE_OK ||
            sqlite3_bind_text(query,5,write->owner,-1,SQLITE_STATIC)!=SQLITE_OK ||
            sqlite3_bind_int(query,6,cmeArchivePublished)!=SQLITE_OK)) ||
        sqlite3_step(query)!=SQLITE_ROW) goto done;
    name=cmeS3CatalogText(query,0,64);
    sealed=sqlite3_column_blob(query,1);
    length=sqlite3_column_bytes(query,1);
    storedDigest=cmeS3CatalogText(query,2,64);
    storedTag=cmeS3CatalogText(query,3,64);
    if (deleting)
    {
        source.operation=cmeS3CatalogText(query,10,32);
        if (!source.operation || strspn(source.operation,"0123456789abcdef")!=32) goto done;
    }
    for (i=0;i<6;i++)
    {
        values[i]=cmeS3CatalogText(query,i+4,19);
        if (values[i] ? !cmeGCSGenerationValid(values[i]) : sqlite3_column_type(query,i+4)!=SQLITE_NULL) goto done;
    }
    if ((deleting && !data[0]) || (!upload[0])!=(!upload[1]) || (!data[0])!=(!data[1]) ||
        (!savedMarker[0])!=(!savedMarker[1]) ||
        (upload[0] && data[0] && (strcmp(upload[0],data[0]) || strcmp(upload[1],data[1]))) ||
        (savedMarker[0] && ((upload[0] && !data[0]) || (data[0] && !strcmp(data[0],savedMarker[0])))) ||
        (action!=cmeS3InstallMarker && !savedMarker[0]) ||
        !cmeHTTPSStoragePartNameValid(name) || strlen(name)!=64 || !sealed || length<1 ||
        length>cmeHTTPSArchiveMaxPartBytes || cmeArchivePartReferences(db,write,&name,1,0) ||
        cmeArchiveCloudProof(&source,name,sealed,length,digest,&dataTag) || !dataTag ||
        !storedDigest || !storedTag || strcmp(storedDigest,digest) || strcmp(storedTag,dataTag) ||
        cmeStrConstrAppend(&context,"%s%s:%s:%s",deleting ? write->operation : "",dataTag,
                           data[0] ? data[0] : "0",data[1] ? data[1] : "0") ||
        cmeGetProtectDBLookupValue(deleting ? "archiveGCSPublishedReservation" : "archiveGCSReservation",
                                  context,write->key,&markerTag) || !markerTag) goto done;

    markerLength=snprintf(body,sizeof(body),"CDSE-GCS-RESERVATION-1\n%s\n",markerTag);
    if (markerLength<1 || markerLength>=(int)sizeof(body) ||
        !EVP_Digest(body,(size_t)markerLength,hash,&hashLength,EVP_sha256(),NULL) || hashLength!=32) goto done;
    cmeS3FormatSHA256(hash,digest);
    status=cmeHTTPSStorageTransfer(write->scope,name,&buffer,cmeArchiveTimeLeft(deadline),NULL,0,NULL,&current);
    if (status==200 && cmeArchiveMarkerMatches(&current,&buffer,body,(size_t)markerLength,markerTag))
    {
        if ((upload[0] && !data[0]) || (data[0] && !strcmp(data[0],current.returnedVersion)) ||
            (savedMarker[0] && (strcmp(savedMarker[0],current.returnedVersion) ||
                                strcmp(savedMarker[1],current.returnedMetageneration))) ||
            !cmeArchiveConfirmReservationVersion(write,name,&current,markerTag,body,markerLength,deadline) ||
            (!savedMarker[0] && cmeArchiveRememberGCSReservation(db,write,part,data[0],data[1],&current))) goto done;
        if (action==cmeS3RetireData && data[0])
        {
            if (cmeArchiveRemoveCloudVersion(write,name,data[0],data[1],dataTag,sealed,length,deadline)) goto done;
            buffer.used=0;
            if (cmeHTTPSStorageTransfer(write->scope,name,&buffer,cmeArchiveTimeLeft(deadline),NULL,0,NULL,&current)!=200 ||
                strcmp(savedMarker[0],current.returnedVersion) || strcmp(savedMarker[1],current.returnedMetageneration) ||
                !cmeArchiveMarkerMatches(&current,&buffer,body,(size_t)markerLength,markerTag) ||
                !cmeArchiveConfirmReservationVersion(write,name,&current,markerTag,body,markerLength,deadline)) goto done;
        }
        result=cmeS3Reserved;
        goto done;
    }
    if (savedMarker[0]) goto done;
    if (status==200)
    {
        if (strcmp(current.returnedTag,dataTag) || buffer.used!=(size_t)length ||
            CRYPTO_memcmp(response,sealed,(size_t)length) ||
            (upload[0] && (strcmp(upload[0],current.returnedVersion) ||
                           strcmp(upload[1],current.returnedMetageneration))) ||
            (data[0] && (strcmp(data[0],current.returnedVersion) ||
                         strcmp(data[1],current.returnedMetageneration))) ||
            !cmeArchiveConfirmReservationVersion(write,name,&current,dataTag,sealed,length,deadline)) goto done;
        if (!data[0])
        {
            /* Record the owned generation before a marker can supersede it. */
            if (!cmeArchiveRememberGCSReservation(db,write,part,current.returnedVersion,current.returnedMetageneration,NULL))
                result=cmeS3ReservationRetry;
            goto done;
        }
    }
    else if (status!=404 || !current.blobAbsent || upload[0] || data[0]) goto done;

    snprintf(condition,sizeof(condition),"%s%s",cmeGCSGenerationCondition,data[0] ? data[0] : "0");
    put.digest=digest;
    put.tag=markerTag;
    put.matchMetageneration=data[1];
    buffer.used=0;
    status=cmeHTTPSStorageTransfer(write->scope,name,&buffer,cmeArchiveTimeLeft(deadline),body,markerLength,condition,&put);
    if (status==409 || status==412) { result=cmeS3ReservationRetry; goto done; }
    if (status!=200 && status!=0) goto done;
    buffer.used=0;
    if (cmeHTTPSStorageTransfer(write->scope,name,&buffer,cmeArchiveTimeLeft(deadline),NULL,0,NULL,&current)!=200 ||
        (status==200 && (strcmp(put.returnedVersion,current.returnedVersion) ||
                         strcmp(put.returnedMetageneration,current.returnedMetageneration))) ||
        (data[0] && !strcmp(data[0],current.returnedVersion)) ||
        !cmeArchiveMarkerMatches(&current,&buffer,body,(size_t)markerLength,markerTag) ||
        !cmeArchiveConfirmReservationVersion(write,name,&current,markerTag,body,markerLength,deadline) ||
        cmeArchiveRememberGCSReservation(db,write,part,data[0],data[1],&current)) goto done;
    result=cmeS3Reserved;
done:
    sqlite3_finalize(query);
    cmeFree(dataTag);
    cmeFree(markerTag);
    cmeFree(context);
    return(result);
}

static int cmeArchiveReserveCloudPart(sqlite3 *db, const cmeArchiveWrite *write, int part, int64_t deadline, int action)
{
    if (write->scope->managedGCS) return(cmeArchiveReserveGCSPart(db,write,part,deadline,action));
    const char *markerProvider=write->scope->managedAzure ? "AZURE" : "S3";
    char marker[sizeof("CDSE-AZURE-RESERVATION-1\n")+65],match[10+cmeS3MaxETagBytes+1],digest[65],scopeHash[65];
    char *dataTag=NULL,*markerTag=NULL,*markerContext=NULL,response[cmeHTTPSArchiveMaxPartBytes];
    unsigned char hash[32];
    unsigned int hashLength;
    const char *name,*sealed,*uploadVersion,*dataVersion,*dataETag,*markerVersion,*storedDigest,*storedTag,*condition,*uploadETag=NULL;
    int azure=write->scope->managedAzure,created=azure ? 201 : 200;
    const char *reservationQuery=azure ?
        "SELECT p.name,p.sealed,u.version,r.data_version,r.data_etag,r.marker_version,u.digest,u.tag,u.etag "
        "FROM archive_write_parts p JOIN archive_azure_upload_receipts u USING(slot,operation,part) "
        "LEFT JOIN archive_azure_reservations r USING(slot,operation,part) WHERE p.slot=?1 AND p.operation=?2 AND p.part=?3" :
        "SELECT p.name,p.sealed,u.version,r.data_version,r.data_etag,r.marker_version,u.digest,u.tag "
        "FROM archive_write_parts p JOIN archive_s3_upload_receipts u USING(slot,operation,part) "
        "LEFT JOIN archive_s3_reservations r USING(slot,operation,part) WHERE p.slot=?1 AND p.operation=?2 AND p.part=?3";
    cmeArchiveWrite source=*write;
    sqlite3_stmt *query=NULL;
    cmeHTTPSStorageBuffer buffer={response,sizeof(response),0};
    cmeArchiveTransfer remote={.reservation=1},put={.reservation=1};
    int length,markerLength,status,result=cmeS3ReservationFailed,deleting=write->action==cmeHTTPSArchiveDelete;

    if (deleting && azure)
    {
        if (cmeArchiveScopeHash(write->scope,scopeHash)) goto done;
        reservationQuery="SELECT p.name,p.sealed,d.version,d.version,d.etag,r.marker_version,d.digest,d.tag,d.source_operation "
            "FROM archive_write_parts p JOIN archive_azure_delete_parts d USING(slot,operation,part) "
            "JOIN archive_azure_published_parts s ON s.slot=p.slot AND s.operation=d.source_operation AND s.part=p.part "
            "AND s.name=p.name AND s.scope=?4 AND s.version=d.version AND s.etag=d.etag AND s.digest=d.digest "
            "JOIN archive_azure_upload_receipts u ON u.slot=s.slot AND u.operation=s.operation AND u.part=s.part "
            "AND u.version=s.version AND u.etag=s.etag AND u.digest=s.digest AND u.tag=d.tag "
            "JOIN archive_writes w ON w.slot=s.slot AND w.operation=s.operation AND w.owner=?5 AND w.state=?6 "
            "LEFT JOIN archive_azure_reservations r ON r.slot=p.slot AND r.operation=p.operation AND r.part=p.part "
            "WHERE p.slot=?1 AND p.operation=?2 AND p.part=?3 "
            "AND (r.slot IS NULL OR (r.data_version=d.version AND r.data_etag=d.etag AND r.marker_version IS NOT NULL))";
    }
    else if (deleting)
        reservationQuery="SELECT p.name,p.sealed,d.version,d.version,d.etag,r.marker_version,d.digest,d.tag,d.source_operation "
            "FROM archive_write_parts p JOIN archive_s3_delete_parts d USING(slot,operation,part) "
            "JOIN archive_s3_published_parts s ON s.slot=p.slot AND s.operation=d.source_operation AND s.part=p.part "
            "AND s.name=p.name AND s.version=d.version AND s.digest=d.digest "
            "LEFT JOIN archive_s3_reservations r ON r.slot=p.slot AND r.operation=p.operation AND r.part=p.part "
            "WHERE p.slot=?1 AND p.operation=?2 AND p.part=?3 "
            "AND (r.slot IS NULL OR (r.data_version=d.version AND r.data_etag=d.etag AND r.marker_version IS NOT NULL))";
    if (sqlite3_prepare_v2(db,reservationQuery,-1,&query,NULL)!=SQLITE_OK ||
        cmeArchiveBindOperation(query,write) || sqlite3_bind_int(query,3,part)!=SQLITE_OK ||
        (azure && deleting && (sqlite3_bind_text(query,4,scopeHash,-1,SQLITE_STATIC)!=SQLITE_OK ||
            sqlite3_bind_text(query,5,write->owner,-1,SQLITE_STATIC)!=SQLITE_OK ||
            sqlite3_bind_int(query,6,cmeArchivePublished)!=SQLITE_OK)) ||
        sqlite3_step(query)!=SQLITE_ROW) goto done;
    name=cmeS3CatalogText(query,0,64);
    sealed=sqlite3_column_blob(query,1);
    length=sqlite3_column_bytes(query,1);
    uploadVersion=cmeS3CatalogText(query,2,cmeArchiveMaxVersionBytes);
    dataVersion=cmeS3CatalogText(query,3,cmeArchiveMaxVersionBytes);
    dataETag=cmeS3CatalogText(query,4,cmeS3MaxETagBytes);
    markerVersion=cmeS3CatalogText(query,5,cmeArchiveMaxVersionBytes);
    storedDigest=cmeS3CatalogText(query,6,64);
    storedTag=cmeS3CatalogText(query,7,64);
    if (azure && !deleting)
    {
        uploadETag=cmeS3CatalogText(query,8,cmeS3MaxETagBytes);
        if ((!uploadETag && sqlite3_column_type(query,8)!=SQLITE_NULL) ||
            ((uploadVersion!=NULL)!=(uploadETag!=NULL)) ||
            (uploadETag && (!cmeS3ETagValid(uploadETag) || (dataETag && strcmp(uploadETag,dataETag))))) goto done;
    }
    if (deleting)
    {
        source.operation=cmeS3CatalogText(query,8,32);
        if (!source.operation || strspn(source.operation,"0123456789abcdef")!=32 || !dataVersion || !dataETag) goto done;
    }
    for (int column=2;column<=5;column++)
    {
        const char *values[]={uploadVersion,dataVersion,dataETag,markerVersion};
        if (!values[column-2] && sqlite3_column_type(query,column)!=SQLITE_NULL) goto done;
    }
    if (!cmeHTTPSStoragePartNameValid(name) || strlen(name)!=64 || !sealed || length<1 ||
        length>cmeHTTPSArchiveMaxPartBytes || (uploadVersion && !cmeArchiveVersionValid(uploadVersion)) ||
        (dataVersion && (!cmeArchiveVersionValid(dataVersion) || (uploadVersion && strcmp(uploadVersion,dataVersion)))) ||
        (dataVersion!=NULL)!=(dataETag!=NULL) || (dataETag && !cmeS3ETagValid(dataETag)) ||
        (markerVersion && (!cmeArchiveVersionValid(markerVersion) || (dataVersion && !strcmp(markerVersion,dataVersion)))) ||
        (azure && deleting && cmeArchivePartReferences(db,write,&name,1,0)) ||
        cmeArchiveCloudProof(&source,name,sealed,length,digest,&dataTag) || !dataTag ||
        !storedDigest || !storedTag || strcmp(storedDigest,digest) || strcmp(storedTag,dataTag)) goto done;
    if (deleting && cmeStrConstrAppend(&markerContext,"%s%s%zu:%s%s",write->operation,dataTag,
                                      strlen(dataVersion),dataVersion,dataETag)) goto done;
    if (cmeGetProtectDBLookupValue(azure ? (deleting ? "archiveAzurePublishedReservation" : "archiveAzureReservation") :
            (deleting ? "archiveS3PublishedReservation" : "archiveS3Reservation"),
            deleting ? markerContext : dataTag,write->key,&markerTag) || !markerTag) goto done;
    if (action!=cmeS3InstallMarker && !markerVersion) goto done;

    markerLength=snprintf(marker,sizeof(marker),"CDSE-%s-RESERVATION-1\n%s\n",markerProvider,markerTag);
    if (markerLength<1 || markerLength>=(int)sizeof(marker) ||
        !EVP_Digest(marker,(size_t)markerLength,hash,&hashLength,EVP_sha256(),NULL) || hashLength!=32) goto done;
    cmeS3FormatSHA256(hash,digest);
    status=cmeHTTPSStorageTransfer(write->scope,name,&buffer,cmeArchiveTimeLeft(deadline),NULL,0,NULL,&remote);
    if (status==200 && cmeArchiveMarkerMatches(&remote,&buffer,marker,(size_t)markerLength,markerTag))
    {
        if ((uploadVersion && !dataVersion) || (dataVersion && !strcmp(dataVersion,remote.returnedVersion))) goto done;
        if (azure && !cmeArchiveConfirmReservationVersion(write,name,&remote,markerTag,marker,markerLength,deadline)) goto done;
        if (markerVersion ? strcmp(markerVersion,remote.returnedVersion) :
            cmeArchiveRememberReservation(db,write,part,dataVersion,dataETag,remote.returnedVersion)) goto done;
        if (action==cmeS3RetireData && dataVersion)
        {
            if (cmeArchiveRemoveCloudVersion(write,name,dataVersion,dataETag,dataTag,sealed,length,deadline)) goto done;
            buffer.used=0;
            if (cmeHTTPSStorageTransfer(write->scope,name,&buffer,cmeArchiveTimeLeft(deadline),NULL,0,NULL,&remote)!=200 ||
                strcmp(markerVersion,remote.returnedVersion) ||
                !cmeArchiveMarkerMatches(&remote,&buffer,marker,(size_t)markerLength,markerTag) ||
                (azure && !cmeArchiveConfirmReservationVersion(write,name,&remote,markerTag,marker,markerLength,deadline))) goto done;
        }
        result=cmeS3Reserved;
        goto done;
    }
    if (markerVersion) goto done;
    condition="If-None-Match: *";
    if (status==200)
    {
        if (!*remote.returnedETag || strcmp(remote.returnedTag,dataTag) || buffer.used!=(size_t)length ||
            CRYPTO_memcmp(response,sealed,(size_t)length) ||
            (uploadVersion && strcmp(remote.returnedVersion,uploadVersion)) ||
            (uploadETag && strcmp(remote.returnedETag,uploadETag))) goto done;
        if (!dataVersion)
        {
            // Commit the exact data version and ETag before any conditional overwrite.
            if (!cmeArchiveRememberReservation(db,write,part,remote.returnedVersion,remote.returnedETag,NULL))
                result=cmeS3ReservationRetry;
            goto done;
        }
        if (strcmp(dataVersion,remote.returnedVersion) || strcmp(dataETag,remote.returnedETag) ||
            (azure && !cmeArchiveConfirmReservationVersion(write,name,&remote,dataTag,sealed,length,deadline))) goto done;
        snprintf(match,sizeof(match),"If-Match: %s",dataETag);
        condition=match;
    }
    else if (status!=404 || (azure && !remote.blobAbsent) || uploadVersion || dataVersion) goto done;

    put.digest=digest;
    put.tag=markerTag;
    buffer.used=0;
    status=cmeHTTPSStorageTransfer(write->scope,name,&buffer,cmeArchiveTimeLeft(deadline),marker,markerLength,condition,&put);
    if (status==409 || status==412) { result=cmeS3ReservationRetry; goto done; }
    if (status!=created && status!=0) goto done;
    buffer.used=0;
    if (cmeHTTPSStorageTransfer(write->scope,name,&buffer,cmeArchiveTimeLeft(deadline),NULL,0,NULL,&remote)!=200 ||
        (status==created && (strcmp(put.returnedVersion,remote.returnedVersion) ||
         (azure && strcmp(put.returnedETag,remote.returnedETag)))) ||
        (dataVersion && !strcmp(dataVersion,remote.returnedVersion)) ||
        !cmeArchiveMarkerMatches(&remote,&buffer,marker,(size_t)markerLength,markerTag) ||
        (azure && !cmeArchiveConfirmReservationVersion(write,name,&remote,markerTag,marker,markerLength,deadline)) ||
        cmeArchiveRememberReservation(db,write,part,dataVersion,dataETag,remote.returnedVersion)) goto done;
    result=cmeS3Reserved;
done:
    sqlite3_finalize(query);
    cmeFree(dataTag);
    cmeFree(markerTag);
    cmeFree(markerContext);
    return(result);
}

static int cmeArchivePartCount(sqlite3 *db, const cmeArchiveWrite *write)
{
    sqlite3_stmt *query=NULL;
    int count=0;
    if (sqlite3_prepare_v2(db,"SELECT count(*) FROM archive_write_parts WHERE slot=?1 AND operation=?2",
                           -1,&query,NULL)==SQLITE_OK && !cmeArchiveBindOperation(query,write) &&
        sqlite3_step(query)==SQLITE_ROW) count=sqlite3_column_int(query,0);
    sqlite3_finalize(query);
    return(count>0 && count<=cmeHTTPSArchiveMaxParts ? count : 0);
}

static int cmeArchiveCheckRetiredParts(sqlite3 *db, const cmeArchiveWrite *write, int count)
{
    char storedNames[cmeHTTPSArchiveMaxParts][65];
    const char *names[cmeHTTPSArchiveMaxParts],*name;
    sqlite3_stmt *query=NULL;
    int i,result=1;

    if (sqlite3_prepare_v2(db,"SELECT name FROM archive_write_parts WHERE slot=?1 AND operation=?2 ORDER BY part",
                           -1,&query,NULL)!=SQLITE_OK || cmeArchiveBindOperation(query,write)) goto done;
    for (i=0;i<count;i++)
    {
        if (sqlite3_step(query)!=SQLITE_ROW || !(name=cmeS3CatalogText(query,0,64)) ||
            !cmeHTTPSStoragePartNameValid(name)) goto done;
        strcpy(storedNames[i],name);
        names[i]=storedNames[i];
    }
    if (sqlite3_step(query)==SQLITE_DONE) result=cmeArchivePartReferences(db,write,names,count,0);
done:
    sqlite3_finalize(query);
    return(result);
}

static int cmeArchiveReserveCloud(sqlite3 *db, const cmeArchiveWrite *write)
{
    int count=cmeArchivePartCount(db,write),part,attempt,state,result;
    int64_t deadline=cmeHTTPSStorageClockMs();

    if (!count || deadline<0) return(503);
    deadline+=cmeArchiveWriteTimeoutMs;
    if (write->action==cmeHTTPSArchiveDelete &&
        (((write->scope->managedAzure || write->scope->managedGCS) && cmeArchiveCheckRetiredParts(db,write,count)) ||
         !cmeArchiveS3VersioningEnabled(write->scope,cmeArchiveTimeLeft(deadline)))) return(503);
    if (sqlite3_exec(db,"COMMIT",NULL,NULL,NULL)!=SQLITE_OK) return(503);
    for (part=1;part<=count;part++)
    {
        for (attempt=0;attempt<3;attempt++)
        {
            if (!cmeArchiveTimeLeft(deadline) || sqlite3_exec(db,"BEGIN IMMEDIATE",NULL,NULL,NULL)!=SQLITE_OK ||
                !cmeArchiveStorageMatches(db,write) || cmeArchiveFindOperation(db,write,&state,NULL) ||
                state!=cmeArchiveCancelling) return(503);
            result=cmeArchiveReserveCloudPart(db,write,part,deadline,cmeS3InstallMarker);
            if (result==cmeS3ReservationFailed || sqlite3_exec(db,"COMMIT",NULL,NULL,NULL)!=SQLITE_OK) return(503);
            if (result==cmeS3Reserved) break;
        }
        if (attempt==3) return(503);
    }
    return(202);
}

static int cmeArchiveCleanupCloud(sqlite3 *db, const cmeArchiveWrite *write, int *lock)
{
    sqlite3_stmt *statement=NULL;
    int state,count,part,result;
    int64_t deadline=cmeHTTPSStorageClockMs();

    if (deadline<0 || !cmeArchiveStorageMatches(db,write)) return(503);
    result=cmeArchiveFindOperation(db,write,&state,NULL);
    if (result) return(result);
    if (state<0) return(404);
    if (state==cmeArchiveCancelled) return(204);
    if (state!=cmeArchiveCancelling) return(409);
    deadline+=cmeArchiveWriteTimeoutMs;
    count=cmeArchivePartCount(db,write);
    if (!count) return(503);
    if (write->action==cmeHTTPSArchiveDelete && cmeCloudArchiveLock(write->scope,1,lock)) return(503);
    if ((write->action==cmeHTTPSArchiveDelete || write->scope->managedAzure || write->scope->managedGCS) &&
        cmeArchiveCheckRetiredParts(db,write,count)) return(503);
    if (!cmeArchiveS3VersioningEnabled(write->scope,cmeArchiveTimeLeft(deadline))) return(503);
    // Preflight the complete reservation set before deleting any data.
    for (part=1;part<=count;part++)
        if (cmeArchiveReserveCloudPart(db,write,part,deadline,cmeS3VerifyMarker)!=cmeS3Reserved) return(503);
    for (part=1;part<=count;part++)
        if (cmeArchiveReserveCloudPart(db,write,part,deadline,cmeS3RetireData)!=cmeS3Reserved) return(503);
    if (!cmeArchiveTimeLeft(deadline)) return(503);
    // Keep names and receipts as tombstones while dropping retired ciphertext.
    result=503;
    if (sqlite3_prepare_v2(db,"UPDATE archive_write_parts SET sealed=X'' WHERE slot=?1 AND operation=?2",
                           -1,&statement,NULL)==SQLITE_OK && !cmeArchiveBindOperation(statement,write) &&
        sqlite3_step(statement)==SQLITE_DONE && sqlite3_changes(db)==count &&
        !cmeArchiveChangeState(db,write,cmeArchiveCancelled,0)) result=204;
    sqlite3_finalize(statement);
    return(result);
}
#endif

static int cmeArchiveRun(const cmeHTTPSStorageScope *scope, const char *document, const char *user, const char *orgKey,
                         const char *operation, cmeHTTPSArchiveAction action, const char *filename, int mode)
{
    static const char schema[]=
        "CREATE TABLE IF NOT EXISTS archive_writes (slot TEXT NOT NULL,operation TEXT NOT NULL,owner TEXT NOT NULL,"
        "fingerprint TEXT NOT NULL,previous TEXT NOT NULL,state INTEGER NOT NULL,PRIMARY KEY(slot,operation));"
        "CREATE UNIQUE INDEX IF NOT EXISTS archive_active_write ON archive_writes(slot) WHERE state IN (0,2);"
        "CREATE TABLE IF NOT EXISTS archive_write_parts (slot TEXT NOT NULL,operation TEXT NOT NULL,part INTEGER NOT NULL,"
        "name TEXT NOT NULL UNIQUE,salt TEXT NOT NULL,mac TEXT NOT NULL,sealed BLOB NOT NULL,PRIMARY KEY(slot,operation,part));";
    cmeArchiveWrite write={.scope=scope,.document=document,.user=user,.key=orgKey,.operation=operation,.action=action};
    char path[PATH_MAX];
    sqlite3 *db=NULL;
    int length,result;
#ifdef DEBUG
    int archiveLock=-1;
#endif

    if (!scope || !cmeHTTPSStorageReady) return(503);
    if (mode==cmeArchiveRunPublic && !scope->write) return(405);
    if ((action==cmeHTTPSArchiveDelete || (mode==cmeArchiveRunCloudCleanup && scope->managedAzure) ||
        ((mode==cmeArchiveRunCloudReserve || mode==cmeArchiveRunCloudCleanup) && scope->managedGCS)) &&
        !cmeArchiveExclusivePrefix(scope)) return(409);
    result=cmeArchivePrepareRequest(&write,filename);
    if (result) goto done;
    result=503;
    length=snprintf(path,sizeof(path),"%s%s",cmeDefaultFilePath,cmeDefaultResourcesDBName);
    if (length<0 || (size_t)length>=sizeof(path) || cmeDBOpen(path,&db) ||
        sqlite3_busy_timeout(db,500)!=SQLITE_OK ||
        sqlite3_exec(db,"PRAGMA synchronous=FULL; BEGIN IMMEDIATE;",NULL,NULL,NULL)!=SQLITE_OK ||
        sqlite3_exec(db,schema,NULL,NULL,NULL)!=SQLITE_OK) goto done;

#ifdef DEBUG
    if (mode==cmeArchiveRunCloudCleanup)
    {
        result=cmeArchiveCleanupCloud(db,&write,&archiveLock);
        if (result==204 && sqlite3_exec(db,"COMMIT",NULL,NULL,NULL)!=SQLITE_OK) result=503;
        goto done;
    }
    if (mode==cmeArchiveRunCloudPublish)
    {
        if (sqlite3_exec(db,scope->managedGCS ? "CREATE TABLE IF NOT EXISTS archive_gcs_published_parts ("
            "slot TEXT NOT NULL,operation TEXT NOT NULL,scope TEXT NOT NULL,name TEXT NOT NULL,generation TEXT NOT NULL,"
            "digest TEXT NOT NULL,part INTEGER NOT NULL,metageneration TEXT NOT NULL,"
            "PRIMARY KEY(scope,name),UNIQUE(slot,operation,part));" :
            scope->managedAzure ? "CREATE TABLE IF NOT EXISTS archive_azure_published_parts ("
            "slot TEXT NOT NULL,operation TEXT NOT NULL,scope TEXT NOT NULL,name TEXT NOT NULL,version TEXT NOT NULL,"
            "digest TEXT NOT NULL,part INTEGER NOT NULL,etag TEXT NOT NULL,PRIMARY KEY(scope,name),UNIQUE(slot,operation,part));" :
            "CREATE TABLE IF NOT EXISTS archive_s3_published_parts ("
            "slot TEXT NOT NULL,operation TEXT NOT NULL,scope TEXT NOT NULL,name TEXT NOT NULL,version TEXT NOT NULL,"
            "digest TEXT NOT NULL,part INTEGER NOT NULL,PRIMARY KEY(scope,name),UNIQUE(slot,operation,part));",
            NULL,NULL,NULL)!=SQLITE_OK) goto done;
        goto finish;
    }
    if (mode==cmeArchiveRunCloudStage && sqlite3_exec(db,scope->provider==cmeArchiveGCS ?
        "CREATE TABLE IF NOT EXISTS archive_gcs_upload_receipts ("
        "slot TEXT NOT NULL,operation TEXT NOT NULL,part INTEGER NOT NULL,digest TEXT NOT NULL,tag TEXT NOT NULL,"
        "generation TEXT,metageneration TEXT,PRIMARY KEY(slot,operation,part));" :
        scope->provider==cmeArchiveAzure ?
        "CREATE TABLE IF NOT EXISTS archive_azure_upload_receipts ("
        "slot TEXT NOT NULL,operation TEXT NOT NULL,part INTEGER NOT NULL,digest TEXT NOT NULL,tag TEXT NOT NULL,"
        "version TEXT,etag TEXT,PRIMARY KEY(slot,operation,part));" :
        "CREATE TABLE IF NOT EXISTS archive_s3_upload_receipts ("
        "slot TEXT NOT NULL,operation TEXT NOT NULL,part INTEGER NOT NULL,digest TEXT NOT NULL,tag TEXT NOT NULL,"
        "version TEXT,PRIMARY KEY(slot,operation,part));",NULL,NULL,NULL)!=SQLITE_OK) goto done;
    if (mode==cmeArchiveRunCloudReserve && sqlite3_exec(db,scope->managedGCS ?
        "CREATE TABLE IF NOT EXISTS archive_gcs_reservations ("
        "slot TEXT NOT NULL,operation TEXT NOT NULL,part INTEGER NOT NULL,data_generation TEXT,data_metageneration TEXT,"
        "marker_generation TEXT,marker_metageneration TEXT,PRIMARY KEY(slot,operation,part));" :
        scope->managedAzure ?
        "CREATE TABLE IF NOT EXISTS archive_azure_reservations ("
        "slot TEXT NOT NULL,operation TEXT NOT NULL,part INTEGER NOT NULL,data_version TEXT,data_etag TEXT,marker_version TEXT,"
        "PRIMARY KEY(slot,operation,part));" :
        "CREATE TABLE IF NOT EXISTS archive_s3_reservations ("
        "slot TEXT NOT NULL,operation TEXT NOT NULL,part INTEGER NOT NULL,data_version TEXT,data_etag TEXT,marker_version TEXT,"
        "PRIMARY KEY(slot,operation,part));",NULL,NULL,NULL)!=SQLITE_OK) goto done;
    if (mode==cmeArchiveRunCloudReserve && action==cmeHTTPSArchiveDelete)
    {
        int state;
        if (!cmeArchiveStorageMatches(db,&write)) goto done;
        result=cmeArchiveFindOperation(db,&write,&state,NULL);
        if (!result) result=(state<0 ? 404 : (state==cmeArchiveCancelling ? cmeArchiveReserveCloud(db,&write) : 409));
        goto done;
    }
    if (mode==cmeArchiveRunCloudDeleteIntent && sqlite3_exec(db,scope->managedGCS ?
        "CREATE TABLE IF NOT EXISTS archive_gcs_delete_parts ("
        "slot TEXT NOT NULL,operation TEXT NOT NULL,part INTEGER NOT NULL,source_operation TEXT NOT NULL,"
        "generation TEXT NOT NULL,metageneration TEXT NOT NULL,digest TEXT NOT NULL,tag TEXT NOT NULL,"
        "PRIMARY KEY(slot,operation,part));" :
        scope->managedAzure ?
        "CREATE TABLE IF NOT EXISTS archive_azure_delete_parts ("
        "slot TEXT NOT NULL,operation TEXT NOT NULL,part INTEGER NOT NULL,source_operation TEXT NOT NULL,"
        "version TEXT NOT NULL,etag TEXT NOT NULL,digest TEXT NOT NULL,tag TEXT NOT NULL,"
        "PRIMARY KEY(slot,operation,part));" :
        "CREATE TABLE IF NOT EXISTS archive_s3_delete_parts ("
        "slot TEXT NOT NULL,operation TEXT NOT NULL,part INTEGER NOT NULL,source_operation TEXT NOT NULL,"
        "version TEXT NOT NULL,etag TEXT NOT NULL,digest TEXT NOT NULL,tag TEXT NOT NULL,"
        "PRIMARY KEY(slot,operation,part));",NULL,NULL,NULL)!=SQLITE_OK) goto done;
#endif
    result=cmeArchiveStart(db,&write);
    if (write.data) OPENSSL_cleanse(write.data,(size_t)write.length);
    cmeFree(write.data);
    if (result) goto done;
    result=503;
#ifdef DEBUG
    if (mode==cmeArchiveRunCloudDeleteIntent)
    {
        if (sqlite3_exec(db,"COMMIT",NULL,NULL,NULL)==SQLITE_OK) result=202;
        goto done;
    }
    if (mode==cmeArchiveRunCloudReserve)
    {
        result=cmeArchiveReserveCloud(db,&write);
        goto done;
    }
    if (mode==cmeArchiveRunCloudStage)
    {
        if (sqlite3_exec(db,"COMMIT",NULL,NULL,NULL)==SQLITE_OK) result=cmeArchiveStageCloudUpload(db,&write);
        goto done;
    }
#endif
    /* Persist names and sealed bytes before contacting the origin. A writer lock serializes
       publication and cancellation across workers while the old catalog stays readable. */
    if (sqlite3_exec(db,"COMMIT; BEGIN IMMEDIATE;",NULL,NULL,NULL)!=SQLITE_OK) goto done;
#ifdef DEBUG
finish:
#endif
    result=cmeArchiveFinish(db,&write);
    if (result<300 && sqlite3_exec(db,"COMMIT",NULL,NULL,NULL)!=SQLITE_OK) result=503;
done:
    if (db)
    {
        if (!sqlite3_get_autocommit(db)) sqlite3_exec(db,"ROLLBACK",NULL,NULL,NULL);
        cmeDBClose(db);
    }
#ifdef DEBUG
    if (archiveLock>=0) close(archiveLock);
#endif
    if (write.data) OPENSSL_cleanse(write.data,(size_t)write.length);
    cmeFree(write.data);
    cmeFree(write.slot);
    cmeFree(write.owner);
    cmeFree(write.fingerprint);
    return(result);
}

#ifdef DEBUG
int cmeGCSDebugUpload(const char *org, const char *storage, const char *base, const char *document,
                      const char *operation, const char *filename, const char *key, int publish, int replace, int cleanup,
                      cmeArchiveDebugDeleteMode deleteMode)
{
    const cmeHTTPSStorageScope *scope=cmeHTTPSStorageResolve(org,storage,base);
    if (!scope || scope->receipts || !cmeGCSDebugScopeAllowed(scope) ||
        ((!filename || publish || replace || deleteMode!=cmeArchiveDebugDeleteNone) && !scope->managedGCS) ||
        !key || !*key || !*document || strlen(document)>512 || strlen(operation)!=32 ||
        strspn(operation,"0123456789abcdef")!=32) return(405);
    if (deleteMode!=cmeArchiveDebugDeleteNone)
        return(cmeArchiveRun(scope,document,"EngineAdmin",key,operation,cmeHTTPSArchiveDelete,NULL,
            deleteMode==cmeArchiveDebugDeleteStage ? cmeArchiveRunCloudDeleteIntent :
            (deleteMode==cmeArchiveDebugDeleteCleanup ? cmeArchiveRunCloudCleanup : cmeArchiveRunCloudReserve)));
    if (!filename) return(cmeArchiveRun(scope,document,"EngineAdmin",key,operation,cmeHTTPSArchiveCancel,NULL,
                                       cleanup ? cmeArchiveRunCloudCleanup : cmeArchiveRunCloudReserve));
    return(cmeArchiveRun(scope,document,"EngineAdmin",key,operation,
        replace ? cmeHTTPSArchiveReplace : cmeHTTPSArchiveCreate,filename,
        publish ? cmeArchiveRunCloudPublish : cmeArchiveRunCloudStage));
}

int cmeAzureDebugUpload(const char *org, const char *storage, const char *base, const char *document,
                        const char *operation, const char *filename, const char *key, int publish, int replace, int cleanup,
                        cmeArchiveDebugDeleteMode deleteMode)
{
    const cmeHTTPSStorageScope *scope=cmeHTTPSStorageResolve(org,storage,base);
    if (!scope || !cmeAzureDebugScopeAllowed(scope) || scope->receipts ||
        ((!filename || publish || replace || deleteMode!=cmeArchiveDebugDeleteNone) && !scope->managedAzure) ||
        !key || !*key || !*document || strlen(document)>512 || strlen(operation)!=32 ||
        strspn(operation,"0123456789abcdef")!=32) return(405);
    if (deleteMode!=cmeArchiveDebugDeleteNone)
        return(cmeArchiveRun(scope,document,"EngineAdmin",key,operation,cmeHTTPSArchiveDelete,NULL,
            deleteMode==cmeArchiveDebugDeleteStage ? cmeArchiveRunCloudDeleteIntent :
            (deleteMode==cmeArchiveDebugDeleteCleanup ? cmeArchiveRunCloudCleanup : cmeArchiveRunCloudReserve)));
    if (!filename) return(cmeArchiveRun(scope,document,"EngineAdmin",key,operation,cmeHTTPSArchiveCancel,NULL,
        cleanup ? cmeArchiveRunCloudCleanup : cmeArchiveRunCloudReserve));
    return(cmeArchiveRun(scope,document,"EngineAdmin",key,operation,
        replace ? cmeHTTPSArchiveReplace : cmeHTTPSArchiveCreate,filename,
        publish ? cmeArchiveRunCloudPublish : cmeArchiveRunCloudStage));
}

int cmeS3DebugUpload(const char *org, const char *storage, const char *base, const char *document,
                    const char *operation, const char *filename, const char *key, int publish, int replace, int cleanup,
                    cmeArchiveDebugDeleteMode deleteMode)
{
    const cmeHTTPSStorageScope *scope=cmeHTTPSStorageResolve(org,storage,base);
    if (!scope || !cmeS3DebugScopeAllowed(scope) || scope->receipts || ((!filename || publish || replace) && !scope->managedS3) ||
        !key || !*key || !*document || strlen(document)>512 || strlen(operation)!=32 ||
        strspn(operation,"0123456789abcdef")!=32) return(405);
    if (deleteMode!=cmeArchiveDebugDeleteNone)
        return(cmeArchiveRun(scope,document,"EngineAdmin",key,operation,cmeHTTPSArchiveDelete,NULL,
            deleteMode==cmeArchiveDebugDeleteStage ? cmeArchiveRunCloudDeleteIntent :
            (deleteMode==cmeArchiveDebugDeleteCleanup ? cmeArchiveRunCloudCleanup : cmeArchiveRunCloudReserve)));
    if (!filename) return(cmeArchiveRun(scope,document,"EngineAdmin",key,operation,cmeHTTPSArchiveCancel,NULL,
        cleanup ? cmeArchiveRunCloudCleanup : cmeArchiveRunCloudReserve));
    return(cmeArchiveRun(scope,document,"EngineAdmin",key,operation,
        replace ? cmeHTTPSArchiveReplace : cmeHTTPSArchiveCreate,filename,publish ? cmeArchiveRunCloudPublish : cmeArchiveRunCloudStage));
}
#endif
#endif

int cmeHTTPSStorageWrite(const cmeHTTPSStorageScope *scope, const char *document, const char *user, const char *orgKey,
                         const char *operation, cmeHTTPSArchiveAction action, const char *filename)
{
#ifdef CDSE_ENABLE_HTTPS_STORAGE
    return(cmeArchiveRun(scope,document,user,orgKey,operation,action,filename,cmeArchiveRunPublic));
#else
    (void)scope; (void)document; (void)user; (void)orgKey; (void)operation;
    (void)action; (void)filename;
    return(503);
#endif
}

int cmeDirectoryExists (const char *dirPath)
{
    DIR *dp=NULL;

    switch (cmeStorageProvider)
    {
    case 0:
        if ((dp = opendir(dirPath)) == NULL)
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeDirectoryExists(), Error, directory %s doesn't exist,"
                    " used %d storage provider definition!\n",dirPath,cmeStorageProvider);
#endif
            return(1);
        }
        closedir(dp);
        return(0);
    default:
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeDirectoryExists(), storage provider %d is not supported for directory '%s'!\n",
                cmeStorageProvider,dirPath);
#endif
        return(2);
    }
}

FILE *cmeStorageFileOpen (const char *filePath, const char *mode)
{
    if ((!filePath)||(!mode))
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeStorageFileOpen(), file path and mode are required.\n");
#endif
        return(NULL);
    }
    switch (cmeStorageProvider)
    {
    case 0:
        return(fopen(filePath,mode));
    default:
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeStorageFileOpen(), storage provider %d is not supported for file '%s'!\n",
                cmeStorageProvider,filePath);
#endif
        return(NULL);
    }
}

int cmeCreateSecureTmpFileInDir (char **tmpFilePath, FILE **tmpFile, const char *tmpDirPath, const char *prefix)
{
    int fd=-1;
    struct stat dirStat;
    struct stat fileStat;
    char *dirPath=NULL;
    char *templatePath=NULL;
    FILE *fp=NULL;
    size_t dirPathLen;

    if ((!tmpFilePath)||(!tmpFile)||(!tmpDirPath)||(!tmpDirPath[0]))
    {
        return(1);
    }
    *tmpFilePath=NULL;
    *tmpFile=NULL;
    if ((!prefix)||(!prefix[0]))
    {
        prefix="parser";
    }
    cmeStrConstrAppend(&dirPath,"%s",tmpDirPath);
    if (!dirPath)
    {
        return(2);
    }
    dirPathLen=strlen(dirPath);
    while ((dirPathLen>1)&&(dirPath[dirPathLen-1]=='/'))
    {
        dirPath[dirPathLen-1]='\0';
        dirPathLen--;
    }
    if ((mkdir(dirPath,0700))&&(errno!=EEXIST))
    {
        cmeFree(dirPath);
        return(3);
    }
    if ((lstat(dirPath,&dirStat))||(!S_ISDIR(dirStat.st_mode)))
    {
        cmeFree(dirPath);
        return(4);
    }
    if (dirStat.st_uid!=geteuid())
    {
        cmeFree(dirPath);
        return(5);
    }
    if ((dirStat.st_mode&0777)!=0700)
    {
        if (chmod(dirPath,0700))
        {
            cmeFree(dirPath);
            return(6);
        }
    }
    cmeStrConstrAppend(&templatePath,"%s/%s.XXXXXX",dirPath,prefix);
    cmeFree(dirPath);
    if (!templatePath)
    {
        return(7);
    }
    fd=mkstemp(templatePath);
    if (fd<0)
    {
        cmeFree(templatePath);
        return(8);
    }
    if ((fstat(fd,&fileStat))||(!S_ISREG(fileStat.st_mode))||(fileStat.st_nlink!=1))
    {
        close(fd);
        cmeStorageFileRemove(templatePath);
        cmeFree(templatePath);
        return(9);
    }
    if (fchmod(fd,0600))
    {
        close(fd);
        cmeStorageFileRemove(templatePath);
        cmeFree(templatePath);
        return(10);
    }
    fp=fdopen(fd,"w+b");
    if (!fp)
    {
        close(fd);
        cmeStorageFileRemove(templatePath);
        cmeFree(templatePath);
        return(11);
    }
    *tmpFilePath=templatePath;
    *tmpFile=fp;
    return(0);
}

int cmeCreateParserSecureTmpFile (char **tmpFilePath, FILE **tmpFile, const char *prefix)
{
    return(cmeCreateSecureTmpFileInDir(tmpFilePath,tmpFile,CDSE_PARSER_TMP_FILE_PATH,prefix));
}

int cmeStorageFileClose (FILE *fp)
{
    if (!fp)
    {
        return(1);
    }
    return(fclose(fp));
}

int cmeStorageFileRemove (const char *filePath)
{
    switch (cmeStorageProvider)
    {
    case 0:
        return(remove(filePath));
    default:
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeStorageFileRemove(), storage provider %d is not supported for file '%s'!\n",
                cmeStorageProvider,filePath);
#endif
        return(2);
    }
}

static int cmeCreateSecureDBMemColumnFiles(sqlite3 ***pppDB, char ***pSQLDBfNames,
                                           char ***pSQLDBfMACs, char ***pSQLDBfSalts,
                                           int numSQLDBfNames, const char *storagePath,
                                           const char *caller)
{
    int cont;
    int cont2;
    int collision;
    int retry;
    char *sqlQuery=NULL;
    char *candidatePath=NULL;
    FILE *candidateFile=NULL;
    sqlite3 **ppDB=NULL;
    char **SQLDBfNames=NULL;
    char **SQLDBfMACs=NULL;
    char **SQLDBfSalts=NULL;

    ppDB=(sqlite3 **)calloc(numSQLDBfNames,sizeof(sqlite3 *));
    if (!ppDB)
    {
        return(1);
    }
    SQLDBfNames=(char **)calloc(numSQLDBfNames,sizeof(char *));
    SQLDBfMACs=(char **)calloc(numSQLDBfNames,sizeof(char *));
    SQLDBfSalts=(char **)calloc(numSQLDBfNames,sizeof(char *));
    if ((!SQLDBfNames)||(!SQLDBfMACs)||(!SQLDBfSalts))
    {
        cmeFree(ppDB);
        cmeFree(SQLDBfNames);
        cmeFree(SQLDBfMACs);
        cmeFree(SQLDBfSalts);
        return(2);
    }
    for(cont=0;cont<numSQLDBfNames;cont++)
    {
        cmeGetRndSaltAnySize(&(SQLDBfSalts[cont]),cmeDefaultValueSaltLen);
    }
    for (cont=0;cont<numSQLDBfNames;cont++)
    {
        for (retry=0;retry<cmeMaxSQLDBFileNameCollisionRetries;retry++)
        {
            collision=0;
            cmeFree(SQLDBfNames[cont]);
            cmeGetRndSalt(&(SQLDBfNames[cont]));
            for (cont2=0;cont2<cont;cont2++)
            {
                if (!strcmp(SQLDBfNames[cont],SQLDBfNames[cont2]))
                {
                    collision=1;
                    break;
                }
            }
            if ((!collision)&&(storagePath))
            {
                cmeFree(candidatePath);
                cmeStrConstrAppend(&candidatePath,"%s%s",storagePath,SQLDBfNames[cont]);
                candidateFile=cmeStorageFileOpen(candidatePath,"rb");
                if (candidateFile)
                {
                    cmeStorageFileClose(candidateFile);
                    candidateFile=NULL;
                    collision=1;
                }
            }
            if (!collision)
            {
                break;
            }
        }
        cmeFree(candidatePath);
        if (retry==cmeMaxSQLDBFileNameCollisionRetries)
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: %s(), can't create a unique ColumnFile name after %d attempts!\n",
                    caller,cmeMaxSQLDBFileNameCollisionRetries);
#endif
            *pppDB=ppDB;
            *pSQLDBfNames=SQLDBfNames;
            *pSQLDBfMACs=SQLDBfMACs;
            *pSQLDBfSalts=SQLDBfSalts;
            return(6);
        }
        if (cmeMemDBCreateOpen(&(ppDB[cont])))
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: %s(), cmeDBCreateOpen() Error, can't "
                    "Create and Open memory DB corresponding to DB file: %s !\n",
                    caller,SQLDBfNames[cont]);
#endif
            *pppDB=ppDB;
            *pSQLDBfNames=SQLDBfNames;
            *pSQLDBfMACs=SQLDBfMACs;
            *pSQLDBfSalts=SQLDBfSalts;
            return(3);
        }
        cmeStrConstrAppend(&sqlQuery,"BEGIN TRANSACTION; CREATE TABLE " cmeIDDColumnFileDataTableName " "
                            "(" cmeIDDanydb_id_name " INTEGER PRIMARY KEY, " cmeIDDanydb_userId_name " TEXT, "
                            cmeIDDanydb_orgId_name " TEXT, " cmeIDDanydb_salt_name " TEXT, "
                            cmeIDDColumnFileData_value_name " TEXT, " cmeIDDColumnFileData_rowOrder_name " TEXT, "
                            cmeIDDColumnFileData_MAC_name " TEXT, " cmeIDDColumnFileData_sign_name " TEXT, "
                            cmeIDDColumnFileData_MACProtected_name " TEXT, "
                            cmeIDDColumnFileData_signProtected_name " TEXT, "
                            cmeIDDColumnFileData_otphDKey_name " TEXT);"
                            "CREATE INDEX idx_data_user_org ON " cmeIDDColumnFileDataTableName
                            "(" cmeIDDanydb_userId_name "," cmeIDDanydb_orgId_name ","
                            cmeIDDColumnFileData_rowOrder_name ");"
                            "COMMIT;");
        if (cmeSQLRows(ppDB[cont],sqlQuery,NULL,NULL))
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: %s(), cmeSQLRows() Error, can't "
                    "create table 'data' in DB file %d: %s!\n",caller,cont,SQLDBfNames[cont]);
#endif
            cmeFree(sqlQuery);
            *pppDB=ppDB;
            *pSQLDBfNames=SQLDBfNames;
            *pSQLDBfMACs=SQLDBfMACs;
            *pSQLDBfSalts=SQLDBfSalts;
            return(4);
        }
        cmeFree(sqlQuery);
        cmeStrConstrAppend(&sqlQuery,"BEGIN TRANSACTION; CREATE TABLE " cmeIDDColumnFileMetaTableName " "
                            "(" cmeIDDanydb_id_name " INTEGER PRIMARY KEY, " cmeIDDanydb_userId_name " TEXT, "
                            cmeIDDanydb_orgId_name " TEXT, " cmeIDDanydb_salt_name " TEXT, "
                            cmeIDDColumnFileMeta_attribute_name " TEXT, "
                            cmeIDDColumnFileMeta_attributeData_name " TEXT);"
                            "CREATE INDEX idx_meta_user_attr ON " cmeIDDColumnFileMetaTableName
                            "(" cmeIDDanydb_userId_name "," cmeIDDColumnFileMeta_attribute_name ");"
                            "COMMIT;");
        if (cmeSQLRows(ppDB[cont],sqlQuery,NULL,NULL))
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: %s(), cmeSQLRows() Error, can't "
                    "create table 'meta' in DB file %d: %s!\n",caller,cont,SQLDBfNames[cont]);
#endif
            cmeFree(sqlQuery);
            *pppDB=ppDB;
            *pSQLDBfNames=SQLDBfNames;
            *pSQLDBfMACs=SQLDBfMACs;
            *pSQLDBfSalts=SQLDBfSalts;
            return(5);
        }
        cmeFree(sqlQuery);
    }
    cmeFree(candidatePath);
    *pppDB=ppDB;
    *pSQLDBfNames=SQLDBfNames;
    *pSQLDBfMACs=SQLDBfMACs;
    *pSQLDBfSalts=SQLDBfSalts;
    return(0);
}

static int cmeInsertSecureDBDataRows(sqlite3 **ppDB, char **SQLDBfNames,
                                     const char **sourceRows, int totalParts,
                                     int firstSourceCol, int numSourceCols,
                                     int numDataRows, int rowOrderBase,
                                     const char *userId, const char *orgId,
                                     const char *caller)
{
    int cont,cont2,cont3;
    int result;
    int rContLimit;
    int dbIndex;
    char *securedRowOrder=NULL;
    char *MAC=NULL;
    char *salt=NULL;
    char *MACProtected=NULL;
    char *sign=NULL;
    char *signProtected=NULL;
    char *otphDkey=NULL;
    const char *nullParam="";
    const char *value=NULL;
    sqlite3_stmt *insertDataStmt=NULL;
    #define cmeInsertSecureDBDataRowsFree() \
        do { \
            cmeFree(securedRowOrder); \
            cmeFree(MAC); \
            cmeFree(salt); \
            cmeFree(MACProtected); \
            cmeFree(sign); \
            cmeFree(signProtected); \
            cmeFree(otphDkey); \
            if (insertDataStmt) \
            { \
                sqlite3_finalize(insertDataStmt); \
                insertDataStmt=NULL; \
            } \
        } while (0)

    for (cont=0;cont<totalParts;cont++)
    {
        if ((cont+1)*cmeMaxCSVRowsInPart>numDataRows)
        {
            rContLimit=numDataRows-(cont*cmeMaxCSVRowsInPart);
        }
        else
        {
            rContLimit=(numDataRows>cmeMaxCSVRowsInPart)?cmeMaxCSVRowsInPart:numDataRows;
        }
        for (cont2=firstSourceCol;cont2<numSourceCols;cont2++)
        {
            dbIndex=(numSourceCols-firstSourceCol)*cont+cont2-firstSourceCol;
            result=sqlite3_prepare_v2(ppDB[dbIndex],
                                      "INSERT INTO " cmeIDDColumnFileDataTableName " "
                                      "(" cmeIDDanydb_id_name "," cmeIDDanydb_userId_name ","
                                      cmeIDDanydb_orgId_name "," cmeIDDanydb_salt_name ","
                                      cmeIDDColumnFileData_value_name "," cmeIDDColumnFileData_rowOrder_name ","
                                      cmeIDDColumnFileData_MAC_name "," cmeIDDColumnFileData_sign_name ","
                                      cmeIDDColumnFileData_MACProtected_name ","
                                      cmeIDDColumnFileData_signProtected_name ","
                                      cmeIDDColumnFileData_otphDKey_name ") "
                                      "VALUES (NULL,?,?,?,?,?,?,?,?,?,?);",
                                      -1,&insertDataStmt,NULL);
            if (result!=SQLITE_OK)
            {
#ifdef ERROR_LOG
                fprintf(stderr,"CaumeDSE Error: %s(), sqlite3_prepare_v2() Error, can't "
                        "prepare data insert in DB file %d: %s!\n",caller,cont,SQLDBfNames[dbIndex]);
#endif
                cmeInsertSecureDBDataRowsFree();
                return(1);
            }
            if (cmeSQLRows(ppDB[dbIndex],"BEGIN TRANSACTION;",NULL,NULL))
            {
#ifdef ERROR_LOG
                fprintf(stderr,"CaumeDSE Error: %s(), cmeSQLRows() Error, can't "
                        "begin data insert transaction in DB file %d: %s!\n",caller,cont,SQLDBfNames[dbIndex]);
#endif
                cmeInsertSecureDBDataRowsFree();
                return(1);
            }
            for(cont3=1;cont3<=rContLimit;cont3++)
            {
                value=sourceRows[cont2+(numSourceCols*(cont3+cont*cmeMaxCSVRowsInPart))];
                cmeStrConstrAppend(&securedRowOrder,"%d",cont3+rowOrderBase+cont*cmeMaxCSVRowsInPart);
                /* Integrity columns are populated later by cmeMemSecureDBProtect(). */
                cmeStrConstrAppend(&MAC,"%s",nullParam);
                cmeStrConstrAppend(&MACProtected,"%s",nullParam);
                cmeStrConstrAppend(&sign,"%s",nullParam);
                cmeStrConstrAppend(&signProtected,"%s",nullParam);
                cmeStrConstrAppend(&otphDkey,"%s",nullParam);
                cmeStrConstrAppend(&salt,"%s",nullParam);
                result=sqlite3_bind_text(insertDataStmt,1,userId,-1,SQLITE_TRANSIENT);
                if (result==SQLITE_OK) result=sqlite3_bind_text(insertDataStmt,2,orgId,-1,SQLITE_TRANSIENT);
                if (result==SQLITE_OK) result=sqlite3_bind_text(insertDataStmt,3,salt,-1,SQLITE_TRANSIENT);
                if (result==SQLITE_OK) result=sqlite3_bind_text(insertDataStmt,4,value,-1,SQLITE_TRANSIENT);
                if (result==SQLITE_OK) result=sqlite3_bind_text(insertDataStmt,5,securedRowOrder,-1,SQLITE_TRANSIENT);
                if (result==SQLITE_OK) result=sqlite3_bind_text(insertDataStmt,6,MAC,-1,SQLITE_TRANSIENT);
                if (result==SQLITE_OK) result=sqlite3_bind_text(insertDataStmt,7,sign,-1,SQLITE_TRANSIENT);
                if (result==SQLITE_OK) result=sqlite3_bind_text(insertDataStmt,8,MACProtected,-1,SQLITE_TRANSIENT);
                if (result==SQLITE_OK) result=sqlite3_bind_text(insertDataStmt,9,signProtected,-1,SQLITE_TRANSIENT);
                if (result==SQLITE_OK) result=sqlite3_bind_text(insertDataStmt,10,otphDkey,-1,SQLITE_TRANSIENT);
                if (result==SQLITE_OK) result=sqlite3_step(insertDataStmt);
                cmeFree(salt);
                cmeFree(otphDkey);
                cmeFree(signProtected);
                cmeFree(sign);
                cmeFree(MACProtected);
                cmeFree(MAC);
                cmeFree(securedRowOrder);
                if (result!=SQLITE_DONE)
                {
#ifdef ERROR_LOG
                    fprintf(stderr,"CaumeDSE Error: %s(), sqlite3_step() Error, can't "
                            "insert row in DB file %d: %s!\n",caller,cont,SQLDBfNames[dbIndex]);
#endif
                    cmeSQLRows(ppDB[dbIndex],"ROLLBACK;",NULL,NULL);
                    cmeInsertSecureDBDataRowsFree();
                    return(1);
                }
                sqlite3_reset(insertDataStmt);
                sqlite3_clear_bindings(insertDataStmt);
            }
            if (cmeSQLRows(ppDB[dbIndex],"COMMIT;",NULL,NULL))
            {
#ifdef ERROR_LOG
                fprintf(stderr,"CaumeDSE Error: %s(), cmeSQLRows() Error, can't "
                        "commit data inserts in DB file %d: %s!\n",caller,cont,SQLDBfNames[dbIndex]);
#endif
                cmeSQLRows(ppDB[dbIndex],"ROLLBACK;",NULL,NULL);
                cmeInsertSecureDBDataRowsFree();
                return(1);
            }
            sqlite3_finalize(insertDataStmt);
            insertDataStmt=NULL;
        }
    }
    cmeInsertSecureDBDataRowsFree();
    return(0);
}

int cmeCSVFileRowsToMemTable (const char *fName, char ***elements, int *numCols,
                              int *processedRows, int hasColNames, int rowStart, int rowEnd)
{
    int cont,cont2,cont3;
    int elemCont=0;
    int rowCont=0;
    int flag=0;
    int fpEOF=0;
    FILE *fp=NULL;
    ssize_t lineLen=0;
    char **colNames=NULL;
    char *resStr=NULL;
    char defaultColName []="Column_";
    char curElement[cmeMaxCSVElemSize];
    char *curRow=NULL;                   // Buffer for current row, allocated dynamically
    size_t curRowSize=0;                 // Current size of curRow buffer
    int maxElements=0;

    if(rowEnd<rowStart) //Error, incorrect start/end row; Rows are inclusive, starting from row 0
                        //i.e., if rowEnd==rowStart, then that row (one only) is read.
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeCSVFileRowsToMem(), Error end row to be read"
                " %d, is smaller than starting row %d !\n",rowEnd,rowStart);
#endif
        return(1);
    }
    fp=cmeStorageFileOpen(fName,"r");
    if(!fp)
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeCSVFileRowsToMem(), fopen() Error, can't "
                "open CSV file: %s !\n",fName);
#endif
        return(2);
    }
#ifdef DEBUG
    fprintf(stdout,"CaumeDSE Debug: cmeCSVFileRowsToMem(), fopen(), CSV file "
            "%s opened for reading.\n",fName);
#endif
    lineLen = getline(&curRow,&curRowSize,fp);
    resStr=(lineLen==-1)?NULL:curRow;
    if (resStr==NULL)
    {
        if (feof(fp)==0)
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeCSVFileRowsToMem(), getline() Error, can't "
                    "read first row from CSV file: %s!\n",fName);
#endif
            cmeStorageFileClose(fp);
            cmeFree(curRow);
            return(4);
        }
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeCSVFileRowsToMem(), getline() Error, reached "
                "EOF before getting # of columns, in CSV file: %s!\n",fName);
#endif
        cmeStorageFileClose(fp);
        cmeFree(curRow);
        return(5);
    }
    cont=0;
    cont2=1;
    {
        int rowLen=(int)strlen(curRow); // Cache length once to avoid O(n^2) in loop condition.
        do          //Get # of columns
        {
            if (curRow[cont]==',')
            {
                cont2++;
            }
            else if (curRow[cont]=='\"')
            {
                do
                {
                    cont++;
                }while ((cont<rowLen)&&(curRow[cont]!='\"'));
                if (cont>=rowLen) //Error, quoted element not closed
                {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeCSVFileRowsToMem(), Error, quoted "
                    "element not closed at first row, in CSV file: %s !\n",fName);
#endif
                    cmeStorageFileClose(fp);
                    return (3);
                }
            }
            cont++;
        }while (cont<rowLen);
    }
    *numCols=cont2;
    colNames=(char **)calloc((size_t)(*numCols),sizeof(char *));  //reserve memory for column name pointers
    maxElements=(*numCols)*(rowEnd-rowStart+2);
    *elements=(char **)calloc((size_t)maxElements,sizeof(char *));  //reserve memory for element pointers
    rowEnd++;       //increment to include header row.
    rowStart++;
    if (hasColNames)    //get Column names from first row first if CSV contains headers in 1st row.
    {

        if (resStr==NULL)  //Error or EOF
        {
            if (feof(fp)==0) // Error
            {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeCSVFileRowsToMem(), fgets() Error, can't "
                "read CSV file: %s!\n",fName);
#endif
                cmeStorageFileClose(fp);
                return (4);
            }
            else    //EOF
            {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeCSVFileRowsToMem(), fgets() Error, reached "
                "EOF prematurely (before getting # of columns), in CSV file: %s!\n",fName);
#endif
                cmeStorageFileClose(fp);
                return(5);
            }
        }
        else //No error, then process column names
        {
            flag=1;
            cont=0;
            cont2=0;
            cont3=0;
            while(flag)
            {
                cont2=0;
                if (curRow[cont]=='\"')   //parse quoted element
                {
                    cont++;
                    while ((curRow[cont]!='\"')&&(cont<(int)strlen(curRow)))
                    {
                        if (cont2>=(cmeMaxCSVElemSize-1))
                        {
#ifdef ERROR_LOG
                            fprintf(stderr,"CaumeDSE Error: cmeCSVFileToMem(), Error, quoted "
                                    "element exceeds maximum size at first row (column names), in CSV file: "
                                    "%s !\n",fName);
#endif
                            cmeStorageFileClose(fp);
                            cmeFree(curRow);
                            return(10);
                        }
                        curElement[cont2]=curRow[cont];
                        cont2++;
                        cont++;
                    }
                    if (curRow[cont]!='\"') //error, quoted element not closed
                    {
#ifdef ERROR_LOG
                        fprintf(stderr,"CaumeDSE Error: cmeCSVFileToMem(), Error, quoted "
                                "element not closed at first row (column names), in CSV file: "
                                " %s !\n",fName);
#endif
                        cmeStorageFileClose(fp);
                        return(6);
                    }
                    else
                    {
                        curElement[cont2]='\0';
                        if (cont3>=*numCols)
                        {
#ifdef ERROR_LOG
                            fprintf(stderr,"CaumeDSE Error: cmeCSVFileToMem(), Error, "
                                    "column-name count exceeds detected column capacity in CSV file: "
                                    "%s !\n",fName);
#endif
                            cmeStorageFileClose(fp);
                            cmeFree(curRow);
                            return(11);
                        }
                        colNames[cont3]=(char *)malloc(sizeof(char) * (cont2+1));  //reserve memory for column name
                        memcpy(colNames[cont3],curElement,cont2+1);
                        cont3++;
                        while ((curRow[cont]!=',')&&(cont<(int)strlen(curRow))) //Skip to next element
                        {
                            cont++;
                        }
                        cont++; //go one character after the comma.
                    }
                }
                else            //parse normal element
                {
                    while ((curRow[cont]!=',')&&(cont<(int)strlen(curRow))&&
                           (curRow[cont]!='\n')&&(curRow[cont]!='\r'))
                    {
                        if (cont2>=(cmeMaxCSVElemSize-1))
                        {
#ifdef ERROR_LOG
                            fprintf(stderr,"CaumeDSE Error: cmeCSVFileToMem(), Error, "
                                    "element exceeds maximum size at first row (column names), in CSV file: "
                                    "%s !\n",fName);
#endif
                            cmeStorageFileClose(fp);
                            cmeFree(curRow);
                            return(10);
                        }
                        curElement[cont2]=curRow[cont];
                        cont2++;
                        cont++;
                    }
                    curElement[cont2]='\0';
                    if (cont3>=*numCols)
                    {
#ifdef ERROR_LOG
                        fprintf(stderr,"CaumeDSE Error: cmeCSVFileToMem(), Error, "
                                "column-name count exceeds detected column capacity in CSV file: "
                                "%s !\n",fName);
#endif
                        cmeStorageFileClose(fp);
                        cmeFree(curRow);
                        return(11);
                    }
                    colNames[cont3]=(char *)malloc(sizeof(char) * (cont2+1));  //reserve memory for column name
                    memcpy(colNames[cont3],curElement,cont2+1);
                    cont3++;
                    while ((curRow[cont]!=',')&&(cont<(int)strlen(curRow))) //Skip to next element
                    {
                        cont++;
                    }
                    cont++; //go one character after the comma.
                }
                if (cont>=(int)strlen(curRow))  //End cycle if end of string has been reached
                {
                    flag=0;
                }
            }
        }
    }
    else    //If CSV file has NO column headers at first row...
    {
        fseek(fp,0,SEEK_SET);  //Rewind to start of file first.
        for (cont3=0;cont3<*numCols;cont3++) //Fill in generic names.
        {
            colNames[cont3]=(char *)malloc(sizeof(char) * cmeMaxCSVDefaultColNameSize);  //reserve memory for column name
            /* Use snprintf to avoid potential buffer overflows when generating
             * generic column names.  The buffer has space for up to
             * cmeMaxCSVDefaultColNameSize bytes including the terminating null
             * byte.
             */
            snprintf(colNames[cont3], cmeMaxCSVDefaultColNameSize,
                     "%s%d", defaultColName, cont3);
        }
    }
    for (rowCont=1;rowCont<rowStart;rowCont++) //Skip to starting row.
    {
        lineLen = getline(&curRow,&curRowSize,fp);
        resStr=(lineLen==-1)?NULL:curRow;
        if (feof(fp)) //End of File
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeCSVFileToMem(), fgets() Error, reached "
                    "EOF prematurely (before getting to starting row), in CSV file: %s!\n",fName);
#endif
            cmeStorageFileClose(fp);
            return(7);
        }
    }
    *processedRows=0;       //Reset counter for number of processed rows.
    elemCont=0;             //Reset element counter
    for (cont=0;cont<*numCols; cont++) //Add column names to table of elements (1st row).
    {
        (*elements)[cont]=NULL;
        cmeStrConstrAppend(&((*elements)[cont]),"%s",colNames[cont]);
        //memcpy((*elements)[elemCont],colNames[cont],strlen(colNames[cont]));
        elemCont++;
    }
    for (cont=0; cont<*numCols; cont++) //Free column names.
    {
        cmeFree(colNames[cont]);
    }
    cmeFree(colNames);
    fpEOF=0;
    while ((rowCont<=rowEnd)&&(!fpEOF)) //Process each row.
    {
        cont=0;
        cont2=0;
        lineLen = getline(&curRow,&curRowSize,fp);  //Read one row.
        resStr=(lineLen==-1)?NULL:curRow;
        rowCont++;
        if (resStr==NULL)  //Error or EOF
        {
            if (feof(fp)==0) // Error
            {
#ifdef ERROR_LOG
                fprintf(stderr,"CaumeDSE Error: cmeCSVFileToMem(), fgets() Error, can't "
                        "read CSV file: %s!\n",fName);
#endif
                cmeStorageFileClose(fp);
                return (8);
            }
            else    //EOF
            {
#ifdef DEBUG
                fprintf(stdout,"CaumeDSE Debug: cmeCSVFileToMem(), fgets() EOF reached "
                        "prematurely (before getting to end Row), in CSV file: %s!\n",fName);
#endif
                fpEOF=1;
            }
        }
        else
        {
            flag=1;
            while(flag) //Process current row
            {
                cont2=0;
                if (curRow[cont]=='\"')   //parse quoted element
                {
                    cont++;
                    while ((curRow[cont]!='\"')&&(cont<(int)strlen(curRow)))
                    {
                        if (cont2>=(cmeMaxCSVElemSize-1))
                        {
#ifdef ERROR_LOG
                            fprintf(stderr,"CaumeDSE Error: cmeCSVFileToMem(), Error, quoted "
                                    "element exceeds maximum size at processed row %d, in CSV file: "
                                    "%s !\n",*processedRows,fName);
#endif
                            cmeStorageFileClose(fp);
                            cmeFree(curRow);
                            return(10);
                        }
                        curElement[cont2]=curRow[cont];
                        cont2++;
                        cont++;
                    }
                    if (curRow[cont]!='\"') //error, quoted element not closed
                    {
#ifdef ERROR_LOG
                        fprintf(stderr,"CaumeDSE Error: cmeCSVFileToMem(), Error, quoted "
                                "element not closed at processed row %d, in CSV file: "
                                "%s !\n",*processedRows,fName);
#endif
                        cmeStorageFileClose(fp);
                        return(9);
                    }
                    else
                    {
                        curElement[cont2]='\0';
                        if (elemCont>=maxElements)
                        {
#ifdef ERROR_LOG
                            fprintf(stderr,"CaumeDSE Error: cmeCSVFileToMem(), Error, "
                                    "row has more elements than allocated table capacity in CSV file: "
                                    "%s !\n",fName);
#endif
                            cmeStorageFileClose(fp);
                            cmeFree(curRow);
                            return(11);
                        }
                        (*elements)[elemCont]=(char *)malloc(sizeof(char) *
                                              (cont2+1));  //reserve memory for element
                        memcpy((*elements)[elemCont],curElement,cont2+1);
                        elemCont++;
                        while ((curRow[cont]!=',')&&(cont<(int)strlen(curRow))) //Skip to next element
                        {
                            cont++;
                        }
                        cont++; //go one character after the comma.
                    }
                }
                else            //parse normal element
                {
                    while ((curRow[cont]!=',')&&(cont<(int)strlen(curRow))&&
                           (curRow[cont]!='\n')&&(curRow[cont]!='\r'))
                    {
                        if (cont2>=(cmeMaxCSVElemSize-1))
                        {
#ifdef ERROR_LOG
                            fprintf(stderr,"CaumeDSE Error: cmeCSVFileToMem(), Error, "
                                    "element exceeds maximum size at processed row %d, in CSV file: "
                                    "%s !\n",*processedRows,fName);
#endif
                            cmeStorageFileClose(fp);
                            cmeFree(curRow);
                            return(10);
                        }
                        curElement[cont2]=curRow[cont];
                        cont2++;
                        cont++;
                    }
                    curElement[cont2]='\0';
                    if (elemCont>=maxElements)
                    {
#ifdef ERROR_LOG
                        fprintf(stderr,"CaumeDSE Error: cmeCSVFileToMem(), Error, "
                                "row has more elements than allocated table capacity in CSV file: "
                                "%s !\n",fName);
#endif
                        cmeStorageFileClose(fp);
                        cmeFree(curRow);
                        return(11);
                    }
                    (*elements)[elemCont]=(char *)malloc(sizeof(char) * (cont2+1));  //reserve memory for element
                    memcpy((*elements)[elemCont],curElement,cont2+1);
                    elemCont++;
                    while ((curRow[cont]!=',')&&(cont<(int)strlen(curRow))) //Skip to next element
                    {
                        cont++;
                    }
                    cont++; //go one character after the comma.
                }
                if (cont>=(int)strlen(curRow))  //End cycle, if end of string has been reached
                {
                    flag=0;
                }
            }
            (*processedRows)++;
        }
    }
#ifdef DEBUG
        fprintf(stdout,"CaumeDSE Debug: cmeCSVFileToMem(), processed %d rows "
                "(not counting header row, if required), from CSV file: %s!\n",*processedRows,fName);
#endif
    cmeStorageFileClose(fp);
    cmeFree(curRow);
    return (0);
}

int cmeCSVFileRowsToMemTableFinal (char ***elements, int numCols,int processedRows)
{
    int cont,cont2;
    for (cont2=0; cont2<processedRows; cont2++) //Free elements.
    {
        for (cont=0; cont<numCols; cont++)
        {
            cmeFree ((*elements)[cont+(cont2*numCols)]);
        }
    }
    cmeFree(*elements);
    return(0);
}

int cmeLoadStrFromFile (char **pDstStr, const char *filePath, int *dstStrLen)
{
    int fileLen,readBytes;
    FILE *fp=NULL;

    fp=cmeStorageFileOpen(filePath,"r");
    if(!fp) //Error
    {
#ifdef ERROR_LOG
        fprintf(stdout,"CaumeDSE Error: cmeLoadStrFromFile(), can't open file %s for reading!\n",filePath);
#endif
        return(1);
    }
    fseek(fp,0L,SEEK_END);
    fileLen=ftell(fp);
    rewind(fp);
    *pDstStr=(char *)malloc(sizeof(char)*(fileLen+1));  //Note that caller must free *pDstStr!
    if (!pDstStr) //Error
    {
#ifdef ERROR_LOG
        fprintf(stdout,"CaumeDSE Error: cmeLoadStrFromFile(), can't malloc() memory to read file %s, of length %d !\n",
                filePath,fileLen);
#endif
        cmeStorageFileClose(fp);
        return(2);
    }
    readBytes=fread(*pDstStr,1,fileLen,fp);
    cmeStorageFileClose(fp);
    *dstStrLen=readBytes;
    if (fileLen!=readBytes) //Error
    {
#ifdef ERROR_LOG
        fprintf(stdout,"CaumeDSE Error: cmeLoadStrFromFile(), read only %d bytes of %d from file %s!\n",
                readBytes,fileLen,filePath);
#endif
        return(3);
    }
#ifdef DEBUG
        fprintf(stdout,"CaumeDSE Debug: cmeLoadStrFromFile(), read %d bytes from file %s, of length %d.\n",
                readBytes,filePath,fileLen);
#endif
    return(0);
}

int cmeWriteStrToFile (char *pSrcStr, const char *filePath, int srcStrLen)
{
    int written;
    FILE *fp=NULL;

    fp=cmeStorageFileOpen(filePath,"w");
    if(!fp) //Error
    {
#ifdef ERROR_LOG
        fprintf(stdout,"CaumeDSE Error: cmeWriteStrToFile(), can't open file %s for writing!\n",filePath);
#endif
        return(1);
    }
    if (!pSrcStr) //Error
    {
#ifdef ERROR_LOG
        fprintf(stdout,"CaumeDSE Error: cmeWriteStrToFile(), pointer to src string is NULL!\n");
#endif
        cmeStorageFileClose(fp);
        return(2);
    }
    written=fwrite (pSrcStr,1,srcStrLen,fp);
    cmeStorageFileClose(fp);
    if (srcStrLen!=written) //Error
    {
#ifdef ERROR_LOG
        fprintf(stdout,"CaumeDSE Error: cmeWriteStrToFile(), wrote only %d bytes of %d to file %s!\n",
                written,srcStrLen,filePath);
#endif
        return(3);
    }
#ifdef DEBUG
        fprintf(stdout,"CaumeDSE Debug: cmeWriteStrToFile(), wrote %d bytes to file %s, from srcStr of length %d.\n",
                written,filePath,srcStrLen);
#endif
    return(0);
}

int cmeCSVFileToSecureDB (const char *CSVfName,const int hasColNames,int *numCols,int *processedRows,
                          const char *userId,const char *orgId,const char *orgKey, const char **attribute,
                          const char **attributeData, const int numAttribute,const int replaceDB,
                          const int vacuumDB,
                          const char *resourceInfo, const char *documentType, const char *documentId,
                          const char *storageId, const char *storagePath)
{
    int cont,cont2,result,readBytes,written;
    int numEntries=0;
    int totalParts=0;
    int rowStart=0;
    int numSQLDBfNames=0;               //with column slicing this will be (*numcols)*((((*processedRows)/cmeMaxCSVRowsInPart))+(((*processedRows)%cmeMaxCSVRowsInPart > 0)? 1 : 0 ))
    int cycleProcessedRows=0;
    int rowEnd=cmeCSVRowBuffer-1;
    sqlite3 **ppDB=NULL;
    sqlite3 *resourcesDB=NULL;
    char **elements=NULL;               //Note: elements will be freed via the special function cmeCSVFileRowsToMemTableFinal() within the corresponding loop; it is not included in cmeCSVFileToSecureDBFree()
    char **SQLDBfNames=NULL;            //Will hold the name of each file part.
    char **SQLDBfMACs=NULL;             //Will hold the MAC of each file part.
    char **SQLDBfSalts=NULL;            //Will hold the salt of each file part.
    char **colNames=NULL;
    char *currentRawFileContent=NULL;   //Will hold the binary contents of each created file part during the hashing process.
    char *resourcesDBName=NULL;
    char *bkpFName=NULL;
    char *securedValue=NULL;
    char *MAC=NULL;                    //'data' table values depending on attributes selected.
    char *salt=NULL;
    char *MACProtected=NULL;
    char *sign=NULL;
    char *signProtected=NULL;
    char *otphDkey=NULL;
    const char *nullParam="";
    const char resourcesDBFName[]="ResourcesDB";
    sqlite3_stmt *insertMetaStmt=NULL;
    #define cmeCSVFileToSecureDBFree() \
        do { \
            cmeFree(resourcesDBName); \
            cmeFree(bkpFName); \
            cmeFree(securedValue); \
            cmeFree(MAC); \
            cmeFree(salt); \
            cmeFree(MACProtected); \
            cmeFree(sign); \
            cmeFree(signProtected); \
            cmeFree(otphDkey); \
            cmeFree(currentRawFileContent); \
            if (insertMetaStmt) \
            { \
                sqlite3_finalize(insertMetaStmt); \
                insertMetaStmt=NULL; \
            } \
            if (resourcesDB) \
            { \
                cmeDBClose(resourcesDB); \
                resourcesDB=NULL; \
            } \
            if (ppDB) \
            { \
                for (cont=0;cont<numSQLDBfNames;cont++) \
                { \
                    cmeDBClose(ppDB[cont]); \
                    ppDB[cont]=NULL; \
                } \
                cmeFree(ppDB); \
            } \
            if (SQLDBfNames) \
            { \
                for (cont=0;cont<numSQLDBfNames;cont++) \
                { \
                    cmeFree(SQLDBfNames[cont]); \
                } \
                cmeFree(SQLDBfNames); \
            } \
            if (SQLDBfMACs) \
            { \
                for (cont=0;cont<numSQLDBfNames;cont++) \
                { \
                    cmeFree(SQLDBfMACs[cont]); \
                } \
                cmeFree(SQLDBfMACs); \
            } \
            if (SQLDBfSalts) \
            { \
                for (cont=0;cont<numSQLDBfNames;cont++) \
                { \
                    cmeFree(SQLDBfSalts[cont]); \
                } \
                cmeFree(SQLDBfSalts); \
            } \
            if (colNames) \
            { \
                for (cont=0;cont<(*numCols);cont++) \
                { \
                    cmeFree(colNames[cont]); \
                } \
                cmeFree(colNames); \
            } \
        } while (0); //Local free() macro.

    cmeStrConstrAppend(&resourcesDBName,"%s%s",cmeDefaultFilePath,resourcesDBFName);
    result=cmeDBOpen(resourcesDBName,&resourcesDB);
    if (result) //Error
    {
        cmeCSVFileToSecureDBFree();
        return(1);
    }
    result=cmeExistsDocumentId(resourcesDB,documentId,orgKey,&numEntries);
    if (numEntries>0) //We have the same documentId already in the database...
    {
#ifdef DEBUG
        fprintf(stdout,"CaumeDSE Debug: cmeCVSFileToSecureDB(), documentId %s already exists; "
                "replace instruction: %d\n",documentId,replaceDB);
#endif
        if (!replaceDB)
        {
            cmeCSVFileToSecureDBFree();
            return(3);
        }
        else //delete old secureDB first, and then replace
        {
            result=cmeDeleteSecureDB(resourcesDB,documentId,orgKey,storagePath);
        }
    }
    cmeDBClose(resourcesDB);
    resourcesDB=NULL;
    *numCols=0;         //Set default results
    *processedRows=0;
    do
    {
        result=cmeCSVFileRowsToMemTable(CSVfName, &elements, numCols, &cycleProcessedRows, hasColNames, rowStart, rowEnd);
        if(result) //Error
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeCVSFileToSecureDB(), cmeCSVFileRowsToMem() Error, can't "
                    "open CSV file: %s !\n",CSVfName);
#endif
            cmeCSVFileToSecureDBFree();
            return(4);
        }
        if (colNames) //If not the first cycle, free colNames (which will also set to NULL all ptrs.)
        {
            for (cont=0;cont<(*numCols);cont++)
            {
                cmeFree(colNames[cont]);
            }
            cmeFree(colNames);
        }
        colNames=(char **)malloc((sizeof(char *)) * (*numCols)); //Reserve space and copy column names.
        for (cont=0;cont<(*numCols);cont++)
        {
            colNames[cont]=NULL;    //Set all ptrs. to NULL as required by cmeStrConstrAppend().
            if(!strcmp(elements[cont],cmeIDDanydb_id_name)) //Found column named "id"!
            {
                cmeStrConstrAppend(&(colNames[cont]),"_id"); //"id" name is reserved for internal databases; so we change it!
            }
            else //Otherwise, just copy the column name provided.
            {
                cmeStrConstrAppend(&(colNames[cont]),"%s",elements[cont]);
            }
        }
        if (!(SQLDBfNames)) //Create (and open) DB files in memory if they have not been created.
        {
            totalParts=((cycleProcessedRows/cmeMaxCSVRowsInPart)+((cycleProcessedRows%cmeMaxCSVRowsInPart > 0)? 1 : 0 ));
            numSQLDBfNames=(*numCols)*totalParts;
            result=cmeCreateSecureDBMemColumnFiles(&ppDB,&SQLDBfNames,&SQLDBfMACs,
                                                   &SQLDBfSalts,numSQLDBfNames,
                                                   storagePath,"cmeCVSFileToSecureSQL");
            if (result)
            {
                cmeCSVFileToSecureDBFree();
                if (result==1)
                {
                    return(5);
                }
                if (result==2)
                {
                    return(6);
                }
                if (result==3)
                {
                    return(7);
                }
                if (result==6)
                {
                    return(7);
                }
                if (result==4)
                {
                    return(9);
                }
                return(11);
            }
            for (cont=0;cont<numSQLDBfNames;cont++) //Insert data into meta table.
            {   //Insert 'name' attribute.
                result=sqlite3_prepare_v2(ppDB[cont],
                                          "INSERT INTO " cmeIDDColumnFileMetaTableName " "
                                          "(" cmeIDDanydb_id_name "," cmeIDDanydb_userId_name ","
                                          cmeIDDanydb_orgId_name "," cmeIDDanydb_salt_name ","
                                          cmeIDDColumnFileMeta_attribute_name ","
                                          cmeIDDColumnFileMeta_attributeData_name ") "
                                          "VALUES (NULL,?,?,?,?,?);",
                                          -1,&insertMetaStmt,NULL);
                if (result!=SQLITE_OK)
                {
    #ifdef ERROR_LOG
                    fprintf(stderr,"CaumeDSE Error: cmeCVSFileToSecureSQL(), sqlite3_prepare_v2() Error, can't "
                            "prepare meta insert in DB file %d: %s!\n",cont,SQLDBfNames[cont]);
    #endif
                    cmeCSVFileToSecureDBFree();
                    return(17);
                }
                if (cmeSQLRows(ppDB[cont],"BEGIN TRANSACTION;",NULL,NULL))
                {
    #ifdef ERROR_LOG
                    fprintf(stderr,"CaumeDSE Error: cmeCVSFileToSecureSQL(), cmeSQLRows() Error, can't "
                            "begin meta insert transaction in DB file %d: %s!\n",cont,SQLDBfNames[cont]);
    #endif
                    cmeCSVFileToSecureDBFree();
                    return(17);
                }
                cmeStrConstrAppend(&salt,"%s",nullParam);   //Salt will be calculated and included in cmeMemSecureDBProtect()
                result=sqlite3_bind_text(insertMetaStmt,1,userId,-1,SQLITE_TRANSIENT);
                if (result==SQLITE_OK) result=sqlite3_bind_text(insertMetaStmt,2,orgId,-1,SQLITE_TRANSIENT);
                if (result==SQLITE_OK) result=sqlite3_bind_null(insertMetaStmt,3);
                if (result==SQLITE_OK) result=sqlite3_bind_text(insertMetaStmt,4,cmeIDDColumnFileMeta_attribute_0,-1,SQLITE_TRANSIENT);
                if (result==SQLITE_OK) result=sqlite3_bind_text(insertMetaStmt,5,colNames[cont%(*numCols)],-1,SQLITE_TRANSIENT);
                if (result==SQLITE_OK) result=sqlite3_step(insertMetaStmt);
                if (result!=SQLITE_DONE)
                {
    #ifdef ERROR_LOG
                    fprintf(stderr,"CaumeDSE Error: cmeCVSFileToSecureSQL(), sqlite3_step() Error, can't "
                            "insert name meta row in DB file %d: %s!\n",cont,SQLDBfNames[cont]);
    #endif
                    cmeSQLRows(ppDB[cont],"ROLLBACK;",NULL,NULL);
                    cmeCSVFileToSecureDBFree();
                    return(17);
                }
                sqlite3_reset(insertMetaStmt);
                sqlite3_clear_bindings(insertMetaStmt);
                for (cont2=0; cont2<numAttribute; cont2++) //Append other security attributes.
                {
                    result=sqlite3_bind_text(insertMetaStmt,1,userId,-1,SQLITE_TRANSIENT);
                    if (result==SQLITE_OK) result=sqlite3_bind_text(insertMetaStmt,2,orgId,-1,SQLITE_TRANSIENT);
                    if (result==SQLITE_OK) result=sqlite3_bind_text(insertMetaStmt,3,salt,-1,SQLITE_TRANSIENT);
                    if (result==SQLITE_OK) result=sqlite3_bind_text(insertMetaStmt,4,attribute[cont2],-1,SQLITE_TRANSIENT);
                    if (result==SQLITE_OK) result=sqlite3_bind_text(insertMetaStmt,5,attributeData[cont2],-1,SQLITE_TRANSIENT);
                    if (result==SQLITE_OK) result=sqlite3_step(insertMetaStmt);
                    if (result!=SQLITE_DONE)
                    {
    #ifdef ERROR_LOG
                        fprintf(stderr,"CaumeDSE Error: cmeCVSFileToSecureSQL(), sqlite3_step() Error, can't "
                                "insert meta row in DB file %d: %s!\n",cont,SQLDBfNames[cont]);
    #endif
                        cmeSQLRows(ppDB[cont],"ROLLBACK;",NULL,NULL);
                        cmeCSVFileToSecureDBFree();
                        return(17);
                    }
                    sqlite3_reset(insertMetaStmt);
                    sqlite3_clear_bindings(insertMetaStmt);
                }
                cmeFree(salt);
                if (cmeSQLRows(ppDB[cont],"COMMIT;",NULL,NULL)) //Insert row.
                {
    #ifdef ERROR_LOG
                    fprintf(stderr,"CaumeDSE Error: cmeCVSFileToSecureSQL(), cmeSQLRows() Error, can't "
                            "commit meta inserts in DB file %d: %s!\n",cont,SQLDBfNames[cont]);
    #endif
                    cmeSQLRows(ppDB[cont],"ROLLBACK;",NULL,NULL);
                    cmeCSVFileToSecureDBFree();
                    return(17);
                }
                sqlite3_finalize(insertMetaStmt);
                insertMetaStmt=NULL;
            }
        }
        result=cmeInsertSecureDBDataRows(ppDB,SQLDBfNames,(const char **)elements,
                                         totalParts,0,*numCols,cycleProcessedRows,
                                         rowStart,userId,orgId,"cmeCVSFileToSecureSQL");
        if (result)
        {
            cmeCSVFileToSecureDBFree();
            return(13);
        }
        rowStart+=cmeCSVRowBuffer; //Process next block of rows.
        rowEnd+=cmeCSVRowBuffer;
        cmeCSVFileRowsToMemTableFinal(&elements,*numCols,cycleProcessedRows+1); // Include the header row.
        *processedRows+=cycleProcessedRows;
    } while (cycleProcessedRows==cmeCSVRowBuffer);

    for (cont=0; cont<numSQLDBfNames; cont++)  //Create backup DB files; copy Memory DBs there.
    {
        if (numAttribute)  //If security attributes are defined, override corresponding defaults.
        {
            result=cmeMemSecureDBProtect(ppDB[cont],orgKey);
            if (result)
            {
#ifdef ERROR_LOG
                fprintf(stderr,"CaumeDSE Error: cmeCVSFileToSecureSQL(), cmeMemSecureDBProtect() Error, can't "
                        "protect DB file %d: %s!\n",cont,SQLDBfNames[cont]);
#endif
                cmeCSVFileToSecureDBFree();
                return(14);
            }
        }
        cmeFree(bkpFName);
        cmeStrConstrAppend(&bkpFName,"%s%s",storagePath,SQLDBfNames[cont]);
        result=cmeMemDBLoadOrSaveVacuum(ppDB[cont],bkpFName,1,((numAttribute)||(vacuumDB)));
        if (result)
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeCVSFileToSecureSQL(), cmeMemDBLoadOrSave() error cannot "
                    "load/save file: %s; Save: %d!\n",bkpFName,1);
#endif
            cmeCSVFileToSecureDBFree();
            return(15);
        }
        //Get MAC of recently created file:
        result=cmeLoadStrFromFile(&currentRawFileContent,bkpFName,&readBytes);
        if (result)
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeCVSFileToSecureSQL(), cmeLoadStrFromFile() error cannot "
                    "load recently created file part: %s !\n",bkpFName);
#endif
            cmeCSVFileToSecureDBFree();
            return(16);
        }
        result=cmeHMACByteString((const unsigned char *)currentRawFileContent,(unsigned char **)&(SQLDBfMACs[cont]),readBytes,&written,cmeDefaultMACAlg,&(SQLDBfSalts[cont]),orgKey);
        cmeFree(currentRawFileContent);
        cmeFree(bkpFName);
    }
    result=cmeRegisterSecureDBorFile ((const char **)SQLDBfNames, numSQLDBfNames,(const char **)SQLDBfSalts, (const char **)SQLDBfMACs,totalParts,orgKey, userId, orgId, resourceInfo,
                                       documentType,documentId,storageId,orgId);
    if (result) //error
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeCVSFileToSecureSQL(), cmeRegisterSecureDB() error cannot "
                "register documentId %s with documentType %s; Error#: %d!\n",documentId,documentType,result);
#endif
        cmeCSVFileToSecureDBFree();
        return(17);
    }
    cmeCSVFileToSecureDBFree();
    return (0);
}

int cmeRAWFileToSecureFile (const char *rawFileName, const char *userId,const char *orgId,const char *orgKey,
                            const char *resourceInfo, const char *documentType, const char *documentId,
                            const char *storageId, const char *storagePath)
{   //IDD v.1.0.21
    int cont,result,written,written2,lastPartSize;
    int bufferLen=0;
    int numParts=0;
    int tmpMemDataLen=0;            //This will contain the size in bytes of the data read in memory from file.
    char *tmpMemDataBuffer=NULL;    //This will point to reserved memory that will hold the file data.
    char *tmpMemCiphertext=NULL;    //This will hold the encrypted data.
    char *tmpMemB64Ciphertext=NULL; //This will hold the B64 encoded version of the encrypted data.
    char *currentFilePartPath=NULL; //This will hold the whole file path for the current file part.
    const char *pFilePartStart=NULL;      //This will point to the start of each file slice (no need to free this ptr).
    char **filePartNames=NULL;      //This will hold the random file part names.
    char **filePartMACs=NULL;       //This will hold the MACs for all file parts.
    char **filePartSalts=NULL;      //This will hold the salts for all file parts.
    #define cmeRAWFileToSecureFileFree() \
        do { \
            cmeFree(tmpMemDataBuffer); \
            cmeFree(tmpMemCiphertext); \
            cmeFree(tmpMemB64Ciphertext); \
            cmeFree(currentFilePartPath); \
            if (filePartNames) \
            { \
                for (cont=0;cont<numParts;cont++) \
                { \
                    cmeFree(filePartNames[cont]); \
                } \
                cmeFree(filePartNames); \
            } \
            if (filePartMACs) \
            { \
                for (cont=0;cont<numParts;cont++) \
                { \
                    cmeFree(filePartMACs[cont]); \
                } \
                cmeFree(filePartMACs); \
            } \
            if (filePartSalts) \
            { \
                for (cont=0;cont<numParts;cont++) \
                { \
                    cmeFree(filePartSalts[cont]); \
                } \
                cmeFree(filePartSalts); \
            } \
        } while (0); //Local free() macro.

    result=cmeLoadStrFromFile(&tmpMemDataBuffer,rawFileName,&tmpMemDataLen); //Read file into memory
    if (result) //Error reading file into memory.
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeRAWFileToSecureFile(), cmeLoadStrFromFile() error cannot "
                "read raw file: %s !\n",rawFileName);
#endif
        cmeRAWFileToSecureFileFree();
        return(1);
    }
    if (tmpMemDataLen<=0)
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeRAWFileToSecureFile(), raw file is empty: %s !\n",rawFileName);
#endif
        cmeRAWFileToSecureFileFree();
        return(3);
    }

    numParts=tmpMemDataLen/cmeMaxRAWDataInPart;
    lastPartSize=tmpMemDataLen%cmeMaxRAWDataInPart;
    if (lastPartSize) // We have a remainder
    {
        numParts++;
    }
    filePartNames=(char **)malloc(sizeof(char *)*numParts); //Reserve memory for file part name pointers.
    filePartMACs=(char **)malloc(sizeof(char *)*numParts); //Reserve memory for file part MAC pointers.
    filePartSalts=(char **)malloc(sizeof(char *)*numParts); //Reserve memory for file part salt pointers.
    for(cont=0;cont<numParts; cont++) // Initialize pointers.
    {
        filePartMACs[cont]=NULL;
        filePartNames[cont]=NULL;
        filePartSalts[cont]=NULL;
        cmeGetRndSalt(&(filePartNames[cont]));  //Get current file name (random hexstr).
        cmeGetRndSaltAnySize(&(filePartSalts[cont]),cmeDefaultValueSaltLen); //Get current salt for encryption (random hexstr).
    }
    for (cont=0;cont<numParts;cont++)// Slice file in parts - analogous to column parts in secureDB for CSVs.
    {
        cmeStrConstrAppend(&currentFilePartPath,"%s%s",storagePath,filePartNames[cont]);
        pFilePartStart=&(tmpMemDataBuffer[cont*cmeMaxRAWDataInPart]); //Point to beginning of file part.

        if ((cont+1)==numParts && lastPartSize) //A short final part exists only when there is a remainder.
        {
            bufferLen=lastPartSize;
        }
        else //Not the last part.
        {
            bufferLen=cmeMaxRAWDataInPart;
        }
        //Protect memory data with orgKey and default encryption algorithm:
        result=cmeProtectByteString(pFilePartStart,&tmpMemB64Ciphertext,cmeDefaultEncAlg,&(filePartSalts[cont]),orgKey,
                                    &written,bufferLen);
        if (result) //Error protecting data in memory
        {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeRAWFileToSecureFile(), cmeProtectByteString() error cannot "
                "protect file part number %d, with algorithm %s !\n",cont,cmeDefaultEncAlg);
#endif
            cmeRAWFileToSecureFileFree();
            return(2);
        }
        cmeWriteStrToFile(tmpMemB64Ciphertext,currentFilePartPath,written);  //Write encrypted data to currentFilePartPath file.
        cmeHMACByteString((const unsigned char *)tmpMemB64Ciphertext,(unsigned char **)&(filePartMACs[cont]),written,&written2,
                          cmeDefaultHshAlg,&(filePartSalts[cont]),orgKey); //Calculate MAC on file part in memory.
        cmeFree(tmpMemB64Ciphertext); //Free B64 encoded, encryptede data; we don't need it any more.
        cmeFree(currentFilePartPath);
    }
    //Register parts as a secure file in engine DBs
    result=cmeRegisterSecureDBorFile ((const char **)filePartNames,numParts,(const char **)filePartSalts,(const char **)filePartMACs,
                                      numParts,orgKey,userId,orgId,resourceInfo,documentType,documentId,storageId,orgId);
    if (result)//Error
    {
        cmeRAWFileToSecureFileFree();
        return(4);
    }
    cmeRAWFileToSecureFileFree();
    return (0);
}

int cmeSecureFileToTmpRAWFileInDir (char **tmpRAWFile, sqlite3 *pResourcesDB,const char *documentId,
                                    const char *documentType, const char *documentPath, const char *orgId,
                                    const char *storageId, const char *orgKey, const char *tmpDirPath)
{   //IDD v.1.0.21
    int cont,cont2,result,written,written2,MACLen;
    int numRows=0;
    int numCols=0;
    int dbNumCols=0;
    int partMACmismatch=0;
    FILE *fpTmpRAWFile=NULL;
    int *memFilePartsOrder=NULL;        //Dynamic array to store the corresponding order of the file part.
    int *memFilePartsDataSize=NULL;     //Dynamic array to store the corresponding size in bytes, of the file part.
    char **memFilePartsData=NULL;       //Dynamic array to store unencrypted data of each part of the protected file.
    char **queryResult=NULL;
    char **colSQLDBfNames=NULL;         //Dynamic array to store part filenames of the protected RAWFile.
    char **memFilePartsMACs=NULL;
    char *currentDocumentId=NULL;
    char *currentDocumentType=NULL;
    char *currentOrgResourceId=NULL;
    char *currentStorageId=NULL;
    char *currentPartId=NULL;
    char *currentEncryptedData=NULL;
    char *protectedValueMAC=NULL;
    char *bkpFName=NULL;
    unsigned char *decodedEncryptedString=NULL;
    //MEMORY CLEANUP MACRO for local function.
    #define cmeSecureFileToTmpRAWFileFree() \
        do { \
            if (queryResult) \
            { \
                cmeMemTableFinal(queryResult); \
                queryResult=NULL; \
            } \
            cmeFree(currentDocumentId); \
            cmeFree(currentPartId); \
            cmeFree(currentDocumentType); \
            cmeFree(currentOrgResourceId); \
            cmeFree(currentStorageId); \
            cmeFree(currentEncryptedData); \
            cmeFree(bkpFName); \
            cmeFree(decodedEncryptedString); \
            cmeFree(memFilePartsOrder); \
            cmeFree(memFilePartsDataSize); \
            cmeFree(protectedValueMAC); \
            for (cont=0;cont<dbNumCols;cont++) \
            { \
                if (colSQLDBfNames) \
                { \
                    cmeFree(colSQLDBfNames[cont]); \
                } \
                if (memFilePartsData) \
                { \
                    cmeFree(memFilePartsData[cont]); \
                } \
                if (memFilePartsMACs) \
                { \
                    cmeFree(memFilePartsMACs[cont]); \
                } \
            } \
            cmeFree(colSQLDBfNames); \
            cmeFree(memFilePartsData); \
            cmeFree(memFilePartsMACs); \
            if (fpTmpRAWFile) \
            { \
                cmeStorageFileClose(fpTmpRAWFile); \
                fpTmpRAWFile=NULL; \
            } \
        } while (0); //Local free() macro.

    result=cmeMemTable(pResourcesDB,"SELECT * FROM documents",&queryResult,&numRows,&numCols);
    if(result) // Error
    {
        cmeSecureFileToTmpRAWFileFree(); //CLEANUP.
        return(1);
    }
    //We reserve memory for the first file part (and will increment memory as needed):
    colSQLDBfNames=(char **)malloc(sizeof(char *));
    memFilePartsOrder=(int *)malloc(sizeof(int));
    memFilePartsDataSize=(int *)malloc(sizeof(int));
    memFilePartsData=(char **)malloc(sizeof(char *));
    memFilePartsMACs=(char **)malloc(sizeof(char *));
    *colSQLDBfNames=NULL; //Initialize pointer to first column name.
    *memFilePartsOrder=0; //Initialize pointer to first part order number.
    *memFilePartsDataSize=0;
    *memFilePartsData=NULL; //Initialize pointer to first part data byte string (unencrypted data).
    *memFilePartsMACs=NULL; //Initialize pointer to first part data MAC of encrypted data.
    cmeDigestLen(cmeDefaultMACAlg,&MACLen); //Get length of the MAC value (bytes).
    MACLen*=2; //Convert byte length to HexStr length.
    //Get list of column files from ResourcesDB:
    for(cont=1;cont<=numRows;cont++) //First row in a cmeSQLTable contains the names of columns; we skip them.
    {
        //Unprotect documentId:
        cmeFree(protectedValueMAC);
        cmeHMACByteString((const unsigned char*)queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_documentId]+MACLen,
                          (unsigned char **)&protectedValueMAC,strlen(queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_documentId]+MACLen),
                          &written,cmeDefaultMACAlg,&(queryResult[(cont*numCols)+cmeIDDanydb_salt]),orgKey);
        if (cmeMemSafeEq(protectedValueMAC,queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_documentId],MACLen)) //MAC is correct; proceed with decryption.
        {
            result=cmeUnprotectDBSaltedValue(queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_documentId]+MACLen,
                                 &currentDocumentId,cmeDefaultEncAlg,&(queryResult[(cont*numCols)+cmeIDDanydb_salt]),
                                 orgKey,&written);
            if (result)  //Error
            {
#ifdef ERROR_LOG
                fprintf(stderr,"CaumeDSE Error: cmeSecureFileToTmpRAWFile(), cmeUnprotectDBSaltedValue() error, cannot "
                        "decrypt documentId!\n");
#endif
                cmeSecureFileToTmpRAWFileFree(); //CLEANUP.
                return(2);
            }
        }
        else //MAC is incorrect; skip decryption process.
        {
#ifdef DEBUG
            fprintf(stdout,"CaumeDSE Warning: cmeSecureFileToTmpRAWFile(), cmeHMACByteString() cannot "
                    "verify documentId MAC!\n");
#endif
            cmeStrConstrAppend(&currentDocumentId,""); //This pointer can't be null (strcmp() will segfault), so we point it to an empty string.
        }
        //Unprotect documentType:
        cmeFree(protectedValueMAC);
        cmeHMACByteString((const unsigned char*)queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_type]+MACLen,
                          (unsigned char **)&protectedValueMAC,strlen(queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_type]+MACLen),
                          &written,cmeDefaultMACAlg,&(queryResult[(cont*numCols)+cmeIDDanydb_salt]),orgKey);
        if (cmeMemSafeEq(protectedValueMAC,queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_type],MACLen)) //MAC is correct; proceed with decryption.
        {
            result=cmeUnprotectDBSaltedValue(queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_type]+MACLen,
                                 &currentDocumentType,cmeDefaultEncAlg,&(queryResult[(cont*numCols)+cmeIDDanydb_salt]),
                                 orgKey,&written);
            if (result)  //Error
            {
#ifdef ERROR_LOG
                fprintf(stderr,"CaumeDSE Error: cmeSecureFileToTmpRAWFile(), cmeUnprotectDBSaltedValue() error, cannot "
                        "decrypt documentType!\n");
#endif
                cmeSecureFileToTmpRAWFileFree(); //CLEANUP.
                return(3);
            }
        }
        else //MAC is incorrect; skip decryption process.
        {
#ifdef DEBUG
            fprintf(stdout,"CaumeDSE Warning: cmeSecureFileToTmpRAWFile(), cmeHMACByteString() cannot "
                    "verify documentType MAC!\n");
#endif
            cmeStrConstrAppend(&currentDocumentType,""); //This pointer can't be null (strcmp() will segfault), so we point it to an empty string.
        }
        //Unprotect orgResourceId:
        cmeFree(protectedValueMAC);
        cmeHMACByteString((const unsigned char*)queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_orgResourceId]+MACLen,
                          (unsigned char **)&protectedValueMAC,strlen(queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_orgResourceId]+MACLen),
                          &written,cmeDefaultMACAlg,&(queryResult[(cont*numCols)+cmeIDDanydb_salt]),orgKey);
        if (cmeMemSafeEq(protectedValueMAC,queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_orgResourceId],MACLen)) //MAC is correct; proceed with decryption.
        {
            result=cmeUnprotectDBSaltedValue(queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_orgResourceId]+MACLen,
                                 &currentOrgResourceId,cmeDefaultEncAlg,&(queryResult[(cont*numCols)+cmeIDDanydb_salt]),
                                 orgKey,&written);
            if (result)  //Error
            {
#ifdef ERROR_LOG
                fprintf(stderr,"CaumeDSE Error: cmeSecureFileToTmpRAWFile(), cmeUnprotectDBSaltedValue() error, cannot "
                        "decrypt orgResourceId!\n");
#endif
                cmeSecureFileToTmpRAWFileFree(); //CLEANUP.
                return(4);
            }
        }
        else //MAC is incorrect; skip decryption process.
        {
#ifdef DEBUG
            fprintf(stdout,"CaumeDSE Warning: cmeSecureFileToTmpRAWFile(), cmeHMACByteString() cannot "
                    "verify orgResourceId MAC!\n");
#endif
            cmeStrConstrAppend(&currentOrgResourceId,""); //This pointer can't be null (strcmp() will segfault), so we point it to an empty string.
        }
        //Unprotect storageId:
        cmeFree(protectedValueMAC);
        cmeHMACByteString((const unsigned char*)queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_storageId]+MACLen,
                          (unsigned char **)&protectedValueMAC,strlen(queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_storageId]+MACLen),
                          &written,cmeDefaultMACAlg,&(queryResult[(cont*numCols)+cmeIDDanydb_salt]),orgKey);
        if (cmeMemSafeEq(protectedValueMAC,queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_storageId],MACLen)) //MAC is correct; proceed with decryption.
        {
            result=cmeUnprotectDBSaltedValue(queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_storageId]+MACLen,
                                 &currentStorageId,cmeDefaultEncAlg,&(queryResult[(cont*numCols)+cmeIDDanydb_salt]),
                                 orgKey,&written);
            if (result)  //Error
            {
#ifdef ERROR_LOG
                fprintf(stderr,"CaumeDSE Error: cmeSecureFileToTmpRAWFile(), cmeUnprotectDBSaltedValue() error, cannot "
                        "decrypt storageId!\n");
#endif
                cmeSecureFileToTmpRAWFileFree(); //CLEANUP.
                return(5);
            }
        }
        else //MAC is incorrect; skip decryption process.
        {
#ifdef DEBUG
            fprintf(stdout,"CaumeDSE Warning: cmeSecureFileToTmpRAWFile(), cmeHMACByteString() cannot "
                    "verify storageId MAC!\n");
#endif
            cmeStrConstrAppend(&currentStorageId,""); //This pointer can't be null (strcmp() will segfault), so we point it to an empty string.
        }
        //Verify that this part belongs to the requested document. If so continue processing it:
        if (cmeStrSafeEq(currentDocumentId,documentId)&&cmeStrSafeEq(currentDocumentType,documentType)
            &&cmeStrSafeEq(currentOrgResourceId,orgId)&&cmeStrSafeEq(currentStorageId,storageId))  //This part belongs to the protected RAWFile -> process!
        {
            //Unprotect columnFile:
            cmeFree(protectedValueMAC);
            cmeHMACByteString((const unsigned char*)queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_columnFile]+MACLen,
                              (unsigned char **)&protectedValueMAC,strlen(queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_columnFile]+MACLen),
                              &written,cmeDefaultMACAlg,&(queryResult[(cont*numCols)+cmeIDDanydb_salt]),orgKey);
            if (cmeMemSafeEq(protectedValueMAC,queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_columnFile],MACLen)) //MAC is correct; proceed with decryption.
            {
                result=cmeUnprotectDBSaltedValue(queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_columnFile]+MACLen,
                                     &(colSQLDBfNames[dbNumCols]),cmeDefaultEncAlg,&(queryResult[(cont*numCols)+cmeIDDanydb_salt]),
                                     orgKey,&written);
                if (result)  //Error
                {
#ifdef ERROR_LOG
                    fprintf(stderr,"CaumeDSE Error: cmeSecureFileToTmpRAWFile(), cmeUnprotectDBSaltedValue() error, cannot "
                            "decrypt columnFile!\n");
#endif
                    cmeSecureFileToTmpRAWFileFree(); //CLEANUP.
                    return(6);
                }
            }
            else //MAC is incorrect; skip decryption process.
            {
#ifdef ERROR_LOG
                fprintf(stderr,"CaumeDSE Error: cmeSecureFileToTmpRAWFile(), cmeHMACByteString() error, cannot "
                        "verify columnFile MAC!\n");
#endif
                cmeStrConstrAppend(&(colSQLDBfNames[dbNumCols]),""); //This pointer can't be null (strcmp() will segfault), so we point it to an empty string.
            }
            //Unprotect partId:
            cmeFree(protectedValueMAC);
            cmeHMACByteString((const unsigned char*)queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_partId]+MACLen,
                              (unsigned char **)&protectedValueMAC,strlen(queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_partId]+MACLen),
                              &written,cmeDefaultMACAlg,&(queryResult[(cont*numCols)+cmeIDDanydb_salt]),orgKey);
            if (!strncmp(protectedValueMAC,queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_partId],MACLen)) //MAC is correct; proceed with decryption.
            {
                result=cmeUnprotectDBSaltedValue(queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_partId]+MACLen,
                                     &currentPartId,cmeDefaultEncAlg,&(queryResult[(cont*numCols)+cmeIDDanydb_salt]),
                                     orgKey,&written);
                if (result)  //Error
                {
#ifdef ERROR_LOG
                    fprintf(stderr,"CaumeDSE Error: cmeSecureFileToTmpRAWFile(), cmeUnprotectDBSaltedValue() error, cannot "
                            "decrypt partId!\n");
#endif
                    cmeSecureFileToTmpRAWFileFree(); //CLEANUP.
                    return(7);
                }
            }
            else //MAC is incorrect; skip decryption process.
            {
#ifdef ERROR_LOG
                fprintf(stderr,"CaumeDSE Error: cmeSecureFileToTmpRAWFile(), cmeHMACByteString() error, cannot "
                        "verify partId MAC!\n");
#endif
                cmeStrConstrAppend(&currentPartId,""); //This pointer can't be null (strcmp() will segfault), so we point it to an empty string.
            }
            memFilePartsOrder[dbNumCols]=atoi(currentPartId);   //Set order number.
            if (currentPartId)
            {
                memset(currentPartId,0,written);                    //WIPING SENSITIVE DATA IN MEMORY AFTER USE!
            }
            cmeFree(currentPartId);                             //Free currentPartId for next cycle.
            //Unprotect partMAC:
            cmeFree(protectedValueMAC);
            cmeHMACByteString((const unsigned char*)queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_partMAC]+MACLen,
                              (unsigned char **)&protectedValueMAC,strlen(queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_partMAC]+MACLen),
                              &written,cmeDefaultMACAlg,&(queryResult[(cont*numCols)+cmeIDDanydb_salt]),orgKey);
            if (!strncmp(protectedValueMAC,queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_partMAC],MACLen)) //MAC is correct; proceed with decryption.
            {
                result=cmeUnprotectDBSaltedValue(queryResult[(cont*numCols)+cmeIDDResourcesDBDocuments_partMAC]+MACLen,
                                     &(memFilePartsMACs[dbNumCols]),cmeDefaultEncAlg,&(queryResult[(cont*numCols)+cmeIDDanydb_salt]),
                                     orgKey,&written);
                if (result)  //Error
                {
#ifdef ERROR_LOG
                    fprintf(stderr,"CaumeDSE Error: cmeSecureFileToTmpRAWFile(), cmeUnprotectDBSaltedValue() error, cannot "
                            "decrypt partMAC!\n");
#endif
                    cmeSecureFileToTmpRAWFileFree(); //CLEANUP.
                    return(8);
                }
            }
            else //MAC is incorrect; skip decryption process.
            {
#ifdef ERROR_LOG
                fprintf(stderr,"CaumeDSE Error: cmeSecureFileToTmpRAWFile(), cmeHMACByteString() error, cannot "
                        "verify partMAC MAC!\n");
#endif
                cmeStrConstrAppend(&(memFilePartsMACs[dbNumCols]),""); //This pointer can't be null (strcmp() will segfault), so we point it to an empty string.
            }
            //Read and unprotect each RAWFile part:
            if(!documentPath) //If path is NULL, use default path.
            {
                cmeStrConstrAppend(&bkpFName,"%s%s",cmeDefaultFilePath,colSQLDBfNames[dbNumCols]); //Set full path for the encrypted RAWFile part.
            }
            else //Otherwise use provided path.
            {
                cmeStrConstrAppend(&bkpFName,"%s%s",documentPath,colSQLDBfNames[dbNumCols]); //Set full path for the encrypted RAWFile part.
            }
            result=cmeLoadStrFromFile(&currentEncryptedData,bkpFName,&written); //Load encrypted RAWFile part.
            if (result)  //Error
            {
                cmeSecureFileToTmpRAWFileFree(); //CLEANUP.
                return(9);
            }
            //Unprotect currentEncryptedData (current encrypted part file):
            cmeFree(protectedValueMAC);
            cmeHMACByteString((const unsigned char*)currentEncryptedData,(unsigned char **)&protectedValueMAC,written,
                              &written2,cmeDefaultMACAlg,&(queryResult[(cont*numCols)+cmeIDDanydb_salt]),orgKey);
            if (!strncmp(protectedValueMAC,memFilePartsMACs[dbNumCols],MACLen)) //MAC is correct; proceed with decryption.
            {
                result=cmeUnprotectByteString(currentEncryptedData,&(memFilePartsData[dbNumCols]),cmeDefaultEncAlg,
                                              &(queryResult[(cont*numCols)+cmeIDDanydb_salt]),orgKey,
                                              &(memFilePartsDataSize[dbNumCols]),written);
                if (result)  //Error
                {
#ifdef ERROR_LOG
                    fprintf(stderr,"CaumeDSE Error: cmeSecureFileToTmpRAWFile(), cmeUnprotectDBSaltedValue() error, cannot "
                            "decrypt current encrypted part file!\n");
#endif
                    cmeSecureFileToTmpRAWFileFree(); //CLEANUP.
                    return(10);
                }
            }
            else //MAC is incorrect; skip decryption process.
            {
#ifdef ERROR_LOG
                fprintf(stderr,"CaumeDSE Error: cmeSecureFileToTmpRAWFile(), cmeHMACByteString() error, cannot "
                        "verify MAC of current encrypted part file!\n");
#endif
                cmeStrConstrAppend(&(memFilePartsData[dbNumCols]),""); //This pointer can't be null (strcmp() will segfault), so we point it to an empty string.
                partMACmismatch++; //Flag MAC mismatch for file part.
            }
            memset(bkpFName,0,strlen(bkpFName));    //WIPING SENSITIVE DATA IN MEMORY AFTER USE!
            cmeFree(bkpFName);                      //Free bkpFName for next cycle.
            cmeFree(currentEncryptedData);          //Free currentEncryptedData for the next cycle.
            dbNumCols++;
            //Grow Arrays to hold next element:
            colSQLDBfNames=(char **)realloc(colSQLDBfNames,sizeof(char *)*(dbNumCols+1));
            memFilePartsOrder=(int *)realloc(memFilePartsOrder,sizeof(int)*(dbNumCols+1));
            memFilePartsDataSize=(int *)realloc(memFilePartsDataSize,sizeof(int)*(dbNumCols+1));
            memFilePartsData=(char **)realloc(memFilePartsData,sizeof(char *)*(dbNumCols+1));
            memFilePartsMACs=(char **)realloc(memFilePartsMACs,sizeof(char *)*(dbNumCols+1));
            //Initialize new allocated memory:
            colSQLDBfNames[dbNumCols]=NULL;
            memFilePartsOrder[dbNumCols]=0;
            memFilePartsDataSize[dbNumCols]=0;
            memFilePartsData[dbNumCols]=NULL;
            memFilePartsMACs[dbNumCols]=NULL;
        }
        memset(currentDocumentId,0,strlen(currentDocumentId));   //WIPING SENSITIVE DATA IN MEMORY AFTER USE!
        cmeFree(currentDocumentId);
        cmeFree(currentDocumentType);
        cmeFree(currentOrgResourceId);
        cmeFree(currentStorageId);
    }
    *tmpRAWFile=NULL;
    if(dbNumCols && (!partMACmismatch)) //If we found at least 1 column part and no MAC mismatch, process the file...
    {
        result=cmeCreateSecureTmpFileInDir(tmpRAWFile,&fpTmpRAWFile,
                                           tmpDirPath?tmpDirPath:cmeDefaultSecureTmpFilePath,
                                           "raw");
        if (result)  //Error
        {
            cmeSecureFileToTmpRAWFileFree(); //CLEANUP.
            return(10);
        }
        for (cont=1;cont<=dbNumCols;cont++) //Go through each part number in order
        {
            for (cont2=0;cont2<dbNumCols;cont2++) //Look for the file part that corresponds to the current order number
                if ((memFilePartsOrder[cont2])==(cont)) //Found it! Write its data to the tmpRAWFile.
                {
                    result=fwrite(memFilePartsData[cont2],1,memFilePartsDataSize[cont2],fpTmpRAWFile);
                    if(!result) //Error writing to secure tmp file.
                    {
#ifdef ERROR_LOG
                        fprintf(stderr,"CaumeDSE Error: cmeSecureFileToTmpRAWFile(), fwrite() error, cannot "
                                "write to secure tmp file!\n");
#endif
                    }
                }
        }
        cmeStorageFileClose(fpTmpRAWFile);
        fpTmpRAWFile=NULL;
        cmeSecureFileToTmpRAWFileFree(); //CLEANUP.
        return(0);
    }
    else  //Error, file not found
    {
        cmeSecureFileToTmpRAWFileFree(); //CLEANUP.
        return(11);
    }
}

int cmeSecureFileToTmpRAWFile (char **tmpRAWFile, sqlite3 *pResourcesDB,const char *documentId,
                               const char *documentType, const char *documentPath, const char *orgId,
                               const char *storageId, const char *orgKey)
{
    return(cmeSecureFileToTmpRAWFileInDir(tmpRAWFile,pResourcesDB,documentId,documentType,
                                          documentPath,orgId,storageId,orgKey,
                                          cmeDefaultSecureTmpFilePath));
}

static int cmeFileOverwritePass(FILE *fp, long int fileLen, int pass)
{
    int result;
    long int written=0;
    size_t chunkLen;
    unsigned char overwriteBuffer[cmeSecureOverwriteBufferSize];
    unsigned char *randomBytes=NULL;

    result=fseek(fp,0,SEEK_SET);
    if (result)
    {
        return(1);
    }
    while (written<fileLen)
    {
        chunkLen=(size_t)(((fileLen-written)>cmeSecureOverwriteBufferSize)?
                          cmeSecureOverwriteBufferSize:(fileLen-written));
        if ((pass%3)==1)
        {
            memset(overwriteBuffer,0xFF,chunkLen);
        }
        else if ((pass%3)==2)
        {
            randomBytes=NULL;
            result=cmePrngGetBytes(&randomBytes,(int)chunkLen);
            if ((result)||(!randomBytes))
            {
                cmeFree(randomBytes);
                return(2);
            }
            memcpy(overwriteBuffer,randomBytes,chunkLen);
            cmeFree(randomBytes);
        }
        else
        {
            memset(overwriteBuffer,0,chunkLen);
        }
        if (fwrite(overwriteBuffer,1,chunkLen,fp)!=chunkLen)
        {
            return(3);
        }
        written+=(long int)chunkLen;
    }
    if (fflush(fp))
    {
        return(4);
    }
    if (fsync(fileno(fp)))
    {
        return(5);
    }
    return(0);
}

int cmeFileOverwriteAndDelete (const char *filePath)
{
    int result;
    int pass;
    int numPasses=CDSE_SECURE_OVERWRITE_PASSES;
    long int fileLen;
    FILE *fp=NULL;

    if (numPasses<1)
    {
        numPasses=1;
    }
    fp=cmeStorageFileOpen(filePath,"r+b");
    if(!fp) //Error
    {
#ifdef DEBUG
        fprintf(stdout,"CaumeDSE Warning: cmeFileOverwriteAndDelete(), can't open file %s for overwriting!\n",filePath);
#endif
        return(1);
    }
    result=fseek(fp,0,SEEK_END); //Go to EOF.
    if (result) //Error
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeFileOverwriteAndDelete(), fseek() Error!\n");
#endif
        cmeStorageFileClose(fp);
        return(2);
    }
    fileLen=ftell(fp);
    if (fileLen<0)
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeFileOverwriteAndDelete(), ftell() Error!\n");
#endif
        cmeStorageFileClose(fp);
        return(4);
    }
    for (pass=0;pass<numPasses;pass++)
    {
        result=cmeFileOverwritePass(fp,fileLen,pass);
        if (result)
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeFileOverwriteAndDelete(), overwrite pass %d error %d for file '%s'!\n",
                    pass,result,filePath);
#endif
            cmeStorageFileClose(fp);
            return(5);
        }
    }
    cmeStorageFileClose(fp);
    result=cmeStorageFileRemove(filePath);
    if (result) //Error
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeFileOverwriteAndDelete(), remove() error, cannot delete file '%s'!\n",
                filePath);
#endif
        return(3);
    }
#ifdef DEBUG
        fprintf(stderr,"CaumeDSE Debug: cmeFileOverwriteAndDelete(), file '%s' of length %ld overwritten with %d pass(es) and deleted.\n",
                filePath,fileLen,numPasses);
#endif
    return(0);
}

ssize_t cmeContentReaderCallback (void *cls, uint64_t pos, char *buf, size_t max)
{
    FILE *file =((struct cmeWebServiceContentReaderStruct *)cls)->fpResponseFile;
    int readBytes=0;

    (void) fseek (file, pos, SEEK_SET);
    readBytes=fread (buf, 1, max, file);
#ifdef DEBUG
        fprintf(stdout,"CaumeDSE Debug: cmeContentReaderCallback(), read %d bytes in ContentReaderCallback iteration.\n",readBytes);
#endif
    return (readBytes);
}

void cmeContentReaderFreeCallback (void *cls)
{
    FILE *file =((struct cmeWebServiceContentReaderStruct *)cls)->fpResponseFile;
    char *fileName =((struct cmeWebServiceContentReaderStruct *)cls)->fileName;


    if(!strncmp(cmeDefaultSecureTmpFilePath,fileName,strlen(cmeDefaultSecureTmpFilePath))) //The file is located in the Secure Temporal repository.
    {
        cmeFileOverwriteAndDelete(fileName);
    }
    cmeFree(fileName);
    cmeStorageFileClose(file);
    cmeFree(cls);
#ifdef DEBUG
        fprintf(stdout,"CaumeDSE Debug: cmeContentReaderFreeCallback(), file closed successfully; end of ContentReaderCallback.\n");
#endif
}
int cmeMemTableToSecureDB (const char **memTable, const int numCols,const int numRows,
                           const char *userId,const char *orgId,const char *orgKey, const char **attribute,
                           const char **attributeData, const int numAttribute, const int replaceDB,
                           const int vacuumDB,
                           const char *resourceInfo, const char *documentType, const char *documentId,
                           const char *storageId, const char *storagePath)
{
    int cont,cont2,result,readBytes,written;
    int numEntries=0;
    int skipIdColumn=0;
    int totalParts=0;
    int numSQLDBfNames=0;               //with column slicing this will be (*numcols)*(((numRows/cmeMaxCSVRowsInPart))+((numRows%cmeMaxCSVRowsInPart > 0)? 1 : 0 ))
    sqlite3 **ppDB=NULL;
    sqlite3 *resourcesDB=NULL;
    char **SQLDBfNames=NULL;            //Will hold the name of each file part.
    char **SQLDBfMACs=NULL;             //Will hold the MAC of each file part.
    char **SQLDBfSalts=NULL;            //Will hold the salt of each file part.
    char **colNames=NULL;
    char *currentRawFileContent=NULL;   //Will hold the binary contents of each created file part during the hashing process.
    char *resourcesDBName=NULL;
    char *bkpFName=NULL;
    char *securedValue=NULL;
    char *MAC=NULL;                    //'data' table values depending on attributes selected.
    char *salt=NULL;
    char *MACProtected=NULL;
    char *sign=NULL;
    char *signProtected=NULL;
    char *otphDkey=NULL;
    const char *nullParam="";
    const char resourcesDBFName[]="ResourcesDB";
    sqlite3_stmt *insertMetaStmt=NULL;
    #define cmeMemTableToSecureDBFree() \
        do { \
            cmeFree(resourcesDBName); \
            cmeFree(bkpFName); \
            cmeFree(securedValue); \
            cmeFree(MAC); \
            cmeFree(salt); \
            cmeFree(MACProtected); \
            cmeFree(sign); \
            cmeFree(signProtected); \
            cmeFree(otphDkey); \
            cmeFree(currentRawFileContent); \
            if (insertMetaStmt) \
            { \
                sqlite3_finalize(insertMetaStmt); \
                insertMetaStmt=NULL; \
            } \
            if (resourcesDB) \
            { \
                cmeDBClose(resourcesDB); \
                resourcesDB=NULL; \
            } \
            if (ppDB) \
            { \
                for (cont=0;cont<numSQLDBfNames;cont++) \
                { \
                    cmeDBClose(ppDB[cont]); \
                    ppDB[cont]=NULL; \
                } \
                cmeFree(ppDB); \
            } \
            if (SQLDBfNames) \
            { \
                for (cont=0;cont<numSQLDBfNames;cont++) \
                { \
                    cmeFree(SQLDBfNames[cont]); \
                } \
                cmeFree(SQLDBfNames); \
            } \
            if (SQLDBfMACs) \
            { \
                for (cont=0;cont<numSQLDBfNames;cont++) \
                { \
                    cmeFree(SQLDBfMACs[cont]); \
                } \
                cmeFree(SQLDBfMACs); \
            } \
            if (SQLDBfSalts) \
            { \
                for (cont=0;cont<numSQLDBfNames;cont++) \
                { \
                    cmeFree(SQLDBfSalts[cont]); \
                } \
                cmeFree(SQLDBfSalts); \
            } \
            if (colNames) \
            { \
                for (cont=0;cont<numCols;cont++) \
                { \
                    cmeFree(colNames[cont]); \
                } \
                cmeFree(colNames); \
            } \
        } while (0); //Local free() macro.

    cmeStrConstrAppend(&resourcesDBName,"%s%s",cmeDefaultFilePath,resourcesDBFName);
    result=cmeDBOpen(resourcesDBName,&resourcesDB);
    if (result) //Error
    {
        cmeMemTableToSecureDBFree();
        return(1);
    }
    result=cmeExistsDocumentId(resourcesDB,documentId,orgKey,&numEntries);
    if (numEntries>0) //We have the same documentId already in the database...
    {
#ifdef DEBUG
        fprintf(stdout,"CaumeDSE Debug: cmeCVSFileToSecureDB(), documentId %s already exists; "
                "replace instruction: %d\n",documentId,replaceDB);
#endif
        if (!replaceDB)
        {
            cmeMemTableToSecureDBFree();
            return(3);
        }
        else //delete old secureDB first, and then replace
        {
            result=cmeDeleteSecureDB(resourcesDB,documentId,orgKey,storagePath);
        }
    }
    cmeDBClose(resourcesDB);
    resourcesDB=NULL;
    colNames=(char **)malloc((sizeof(char *))*numCols); //Reserve space and copy column names.
    for (cont=0;cont<numCols;cont++)
    {
        colNames[cont]=NULL;    //Set all ptrs. to NULL as required by cmeStrConstrAppend().
        cmeStrConstrAppend(&(colNames[cont]),"%s",memTable[cont]);
    }
    if (!strcmp(colNames[0],cmeIDDanydb_id_name)) //id column exists; we need to skip it.
    {
        skipIdColumn=1;
    }
    if (!(SQLDBfNames)) //Create (and open) DB files in memory if they have not been created.
    {
        if ((numRows==0)&&((numCols-skipIdColumn)>=1)) //We have a new table with column names and no rows.
        {
            totalParts=1;
        }
        else
        {
            totalParts=((numRows/cmeMaxCSVRowsInPart)+((numRows%cmeMaxCSVRowsInPart > 0)? 1 : 0 ));
        }
        numSQLDBfNames=(numCols-skipIdColumn)*totalParts;
        result=cmeCreateSecureDBMemColumnFiles(&ppDB,&SQLDBfNames,&SQLDBfMACs,
                                               &SQLDBfSalts,numSQLDBfNames,
                                               storagePath,"cmeMemTableToSecureDB");
        if (result)
        {
            cmeMemTableToSecureDBFree();
            if (result==1)
            {
                return(4);
            }
            if (result==2)
            {
                return(5);
            }
            if (result==3)
            {
                return(6);
            }
            if (result==6)
            {
                return(6);
            }
            if (result==4)
            {
                return(7);
            }
            return(8);
        }
        for (cont=0;cont<numSQLDBfNames;cont++) //Insert data into meta table.
        {   //Insert 'name' attribute.
            result=sqlite3_prepare_v2(ppDB[cont],
                                      "INSERT INTO " cmeIDDColumnFileMetaTableName " "
                                      "(" cmeIDDanydb_id_name "," cmeIDDanydb_userId_name ","
                                      cmeIDDanydb_orgId_name "," cmeIDDanydb_salt_name ","
                                      cmeIDDColumnFileMeta_attribute_name ","
                                      cmeIDDColumnFileMeta_attributeData_name ") "
                                      "VALUES (NULL,?,?,?,?,?);",
                                      -1,&insertMetaStmt,NULL);
            if (result!=SQLITE_OK)
            {
#ifdef ERROR_LOG
                fprintf(stderr,"CaumeDSE Error: cmeMemTableToSecureDB(), sqlite3_prepare_v2() Error, can't "
                        "prepare meta insert in DB file %d: %s!\n",cont,SQLDBfNames[cont]);
#endif
                cmeMemTableToSecureDBFree();
                return(9);
            }
            if (cmeSQLRows(ppDB[cont],"BEGIN TRANSACTION;",NULL,NULL))
            {
#ifdef ERROR_LOG
                fprintf(stderr,"CaumeDSE Error: cmeMemTableToSecureDB(), cmeSQLRows() Error, can't "
                        "begin meta insert transaction in DB file %d: %s!\n",cont,SQLDBfNames[cont]);
#endif
                cmeMemTableToSecureDBFree();
                return(9);
            }
            cmeStrConstrAppend(&salt,"%s",nullParam);   //Salt wil be included in cmeMemSecureDBProtect()
            result=sqlite3_bind_text(insertMetaStmt,1,userId,-1,SQLITE_TRANSIENT);
            if (result==SQLITE_OK) result=sqlite3_bind_text(insertMetaStmt,2,orgId,-1,SQLITE_TRANSIENT);
            if (result==SQLITE_OK) result=sqlite3_bind_null(insertMetaStmt,3);
            if (result==SQLITE_OK) result=sqlite3_bind_text(insertMetaStmt,4,cmeIDDColumnFileMeta_attribute_0,-1,SQLITE_TRANSIENT);
            if (result==SQLITE_OK) result=sqlite3_bind_text(insertMetaStmt,5,colNames[(cont%(numCols-skipIdColumn))+skipIdColumn],-1,SQLITE_TRANSIENT);
            if (result==SQLITE_OK) result=sqlite3_step(insertMetaStmt);
            if (result!=SQLITE_DONE)
            {
#ifdef ERROR_LOG
                fprintf(stderr,"CaumeDSE Error: cmeMemTableToSecureDB(), sqlite3_step() Error, can't "
                        "insert name meta row in DB file %d: %s!\n",cont,SQLDBfNames[cont]);
#endif
                cmeSQLRows(ppDB[cont],"ROLLBACK;",NULL,NULL);
                cmeMemTableToSecureDBFree();
                return(9);
            }
            sqlite3_reset(insertMetaStmt);
            sqlite3_clear_bindings(insertMetaStmt);
            for (cont2=0; cont2<numAttribute; cont2++) //Append other security attributes.
            {
                result=sqlite3_bind_text(insertMetaStmt,1,userId,-1,SQLITE_TRANSIENT);
                if (result==SQLITE_OK) result=sqlite3_bind_text(insertMetaStmt,2,orgId,-1,SQLITE_TRANSIENT);
                if (result==SQLITE_OK) result=sqlite3_bind_text(insertMetaStmt,3,salt,-1,SQLITE_TRANSIENT);
                if (result==SQLITE_OK) result=sqlite3_bind_text(insertMetaStmt,4,attribute[cont2],-1,SQLITE_TRANSIENT);
                if (result==SQLITE_OK) result=sqlite3_bind_text(insertMetaStmt,5,attributeData[cont2],-1,SQLITE_TRANSIENT);
                if (result==SQLITE_OK) result=sqlite3_step(insertMetaStmt);
                if (result!=SQLITE_DONE)
                {
#ifdef ERROR_LOG
                    fprintf(stderr,"CaumeDSE Error: cmeMemTableToSecureDB(), sqlite3_step() Error, can't "
                            "insert meta row in DB file %d: %s!\n",cont,SQLDBfNames[cont]);
#endif
                    cmeSQLRows(ppDB[cont],"ROLLBACK;",NULL,NULL);
                    cmeMemTableToSecureDBFree();
                    return(9);
                }
                sqlite3_reset(insertMetaStmt);
                sqlite3_clear_bindings(insertMetaStmt);
            }
            cmeFree(salt);
            if (cmeSQLRows(ppDB[cont],"COMMIT;",NULL,NULL)) //Insert row.
            {
#ifdef ERROR_LOG
                fprintf(stderr,"CaumeDSE Error: cmeMemTableToSecureDB(), cmeSQLRows() Error, can't "
                        "commit meta inserts in DB file %d: %s!\n",cont,SQLDBfNames[cont]);
#endif
                cmeSQLRows(ppDB[cont],"ROLLBACK;",NULL,NULL);
                cmeMemTableToSecureDBFree();
                return(9);
            }
            sqlite3_finalize(insertMetaStmt);
            insertMetaStmt=NULL;
        }
    }
    result=cmeInsertSecureDBDataRows(ppDB,SQLDBfNames,memTable,totalParts,
                                     skipIdColumn,numCols,numRows,0,userId,orgId,
                                     "cmeMemTableToSecureDB");
    if (result)
    {
        cmeMemTableToSecureDBFree();
        return(10);
    }
    for (cont=0;cont<numSQLDBfNames; cont++)  //Create backup DB files; copy Memory DBs there.
    {
        if (numAttribute)  //If security attributes are defined, override corresponding defaults.
        {
            result=cmeMemSecureDBProtect(ppDB[cont],orgKey);
            if (result)
            {
#ifdef ERROR_LOG
                fprintf(stderr,"CaumeDSE Error: cmeMemTableToSecureDB(), cmeMemSecureDBProtect() Error, can't "
                        "protect DB file %d: %s!\n",cont,SQLDBfNames[cont]);
#endif
                cmeMemTableToSecureDBFree();
                return(11);
            }
        }
        cmeFree(bkpFName);
        cmeStrConstrAppend(&bkpFName,"%s%s",storagePath,SQLDBfNames[cont]);
        result=cmeMemDBLoadOrSaveVacuum(ppDB[cont],bkpFName,1,((numAttribute)||(vacuumDB)));
        if (result)
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeMemTableToSecureDB(), cmeMemDBLoadOrSave() error cannot "
                    "load/save file: %s; Save: %d!\n",bkpFName,1);
#endif
            cmeMemTableToSecureDBFree();
            return(12);
        }
        //Get MAC of recently created file:
        result=cmeLoadStrFromFile(&currentRawFileContent,bkpFName,&readBytes);
        if (result)
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeMemTableToSecureDB(), cmeLoadStrFromFile() error cannot "
                    "load recently created file part: %s !\n",bkpFName);
#endif
            cmeMemTableToSecureDBFree();
            return(13);
        }
        result=cmeHMACByteString((const unsigned char *)currentRawFileContent,(unsigned char **)&(SQLDBfMACs[cont]),readBytes,&written,cmeDefaultMACAlg,&(SQLDBfSalts[cont]),orgKey);
        cmeFree(currentRawFileContent);
        cmeFree(bkpFName);
    }
    if (!resourceInfo) //ResourceInfo is null; use nullParam instead.
    {
        result=cmeRegisterSecureDBorFile((const char **)SQLDBfNames, numSQLDBfNames,(const char **)SQLDBfSalts, (const char **)SQLDBfMACs,totalParts,orgKey,userId,orgId,nullParam,
                                        documentType,documentId,storageId,orgId);
    }
    else //ResourceInfo exists; use it.
    {
        result=cmeRegisterSecureDBorFile((const char **)SQLDBfNames, numSQLDBfNames,(const char **)SQLDBfSalts, (const char **)SQLDBfMACs,totalParts,orgKey,userId,orgId,resourceInfo,
                                        documentType,documentId,storageId,orgId);
    }
    if (result) //error
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeMemTableToSecureDB(), cmeRegisterSecureDB() error cannot "
                "register documentId %s with documentType %s; Error#: %d!\n",documentId,documentType,result);
#endif
        cmeMemTableToSecureDBFree();
        return(14);
    }
    cmeMemTableToSecureDBFree();
    return (0);
}
