#include "common.h"
#include "context_column.h"
#include "context_column_internal.h"
#include "context_live.h"
#include "context_offline.h"

/* A read verifies the entire release. Bound this work to one request at a time. */
static pthread_mutex_t cmeContextLiveLock=PTHREAD_MUTEX_INITIALIZER;

int cmeContextLiveFloorTwoDigest(const cmeColumnCatalogQuery *query, const char *map,
    const char *imagePath, const cmeOfflineArtifact *image, const char *snapshotPath,
    const unsigned char snapshotDigest[32], const cmeContextWitnessAnchor *witness, unsigned char digest[32])
{
    static const unsigned char domain[]="CDSE-HKX-FLOOR2-LIVE-READ-v1";
    const char *fields[]={map,imagePath,snapshotPath,query->path,query->organization,query->storage,query->document,query->profile};
    const struct stat *file=&image->status;
    const uint64_t identity[]={witness->revision,image->parent.st_dev,image->parent.st_ino,
        file->st_dev,file->st_ino,file->st_uid,file->st_gid,file->st_mode,file->st_nlink,file->st_size,
        file->st_mtim.tv_sec,file->st_mtim.tv_nsec,file->st_ctim.tv_sec,file->st_ctim.tv_nsec};
    unsigned char encoded[sizeof(identity)];
    EVP_MD_CTX *hash=EVP_MD_CTX_new();
    unsigned int written=0;
    size_t i,j;
    int result=1;

    for (i=0;i<sizeof(identity)/sizeof(*identity);i++)
        for (j=0;j<8;j++) encoded[i*8+j]=(unsigned char)(identity[i]>>(56-8*j));
    if (!hash || !EVP_DigestInit_ex(hash,EVP_sha256(),NULL) || !EVP_DigestUpdate(hash,domain,sizeof(domain)) ||
        !EVP_DigestUpdate(hash,encoded,sizeof(encoded)) || !EVP_DigestUpdate(hash,witness->digest,32) ||
        !EVP_DigestUpdate(hash,image->digest,32) || !EVP_DigestUpdate(hash,snapshotDigest,32)) goto done;
    for (i=0;i<sizeof(fields)/sizeof(*fields);i++)
        if (!fields[i] || !*fields[i] || !EVP_DigestUpdate(hash,fields[i],strlen(fields[i])+1)) goto done;
    result=(!EVP_DigestFinal_ex(hash,digest,&written) || written!=32);
done:
    EVP_MD_CTX_free(hash);
    return(result);
}

static int cmeContextLiveReadFloorTwo(cmeContextManager *manager, cmeContextWitness *witness,
    const cmeContextWitnessAnchor *acknowledged, const cmeColumnCatalogQuery *query, const unsigned char digest[32],
    const unsigned char *password, size_t passwordLength, int64_t row, cmeContextV2Buffer *value)
{
    const char *imagePath=getenv("CDSE_V2_READ_FLOOR2_IMAGE");
    const char *snapshotPath=getenv("CDSE_V2_READ_FLOOR2_REGISTRATION");
    const char *mapName=getenv("CDSE_V2_READ_FLOOR2_MAP");
    cmeOfflineArtifact image={.file=-1,.directory=-1},snapshot={.file=-1,.directory=-1},active={.file=-1,.directory=-1};
    cmeContextWitnessState state={0};
    cmeContextBinding *binding=NULL;
    cmeContextMap *map=NULL;
    cmeContextV2Buffer candidate={0};
    cmeColumnCatalogSnapshot registration={0};
    cmeContextColumnV2ImageInput input;
    char *resources=NULL,*bytes=NULL;
    size_t length=0;
    unsigned char actual[32];
    int result=1;

    if (!imagePath || !snapshotPath || !mapName || !strcmp(imagePath,query->path) ||
        !strcmp(snapshotPath,query->path) || !strcmp(imagePath,snapshotPath) ||
        cmeContextWitnessFetch(witness,&state) || state.registry.minimumFormat!=2 ||
        state.anchor.revision!=acknowledged->revision || CRYPTO_memcmp(state.anchor.digest,acknowledged->digest,32) ||
        cmeOfflineOpenReadOnly(imagePath,cmeContextColumnMaxImageBytes,&image) ||
        cmeOfflineOpenReadOnly(snapshotPath,cmeContextColumnMaxBytes,&snapshot) ||
        cmeContextLiveFloorTwoDigest(query,mapName,imagePath,&image,snapshotPath,snapshot.digest,acknowledged,actual) ||
        CRYPTO_memcmp(actual,digest,32) || cmeOfflineOpen(query->path,0,&active) ||
        fstatat(active.directory,active.name,&active.status,AT_SYMLINK_NOFOLLOW) ||
        !S_ISREG(active.status.st_mode) || active.status.st_uid!=geteuid() ||
        (active.status.st_mode&07777)!=0600 || active.status.st_nlink!=1 ||
        cmeOfflineReadPrivate(snapshotPath,cmeContextColumnMaxBytes,&resources,&registration.length,cmeOfflineBinaryFile)) goto done;
    result=cmeContextManagerMapBindWitness(manager,witness,acknowledged,mapName,&state.registry,&state.catalog,&binding);
    if (result) goto done;
    registration.resources=(unsigned char *)resources;
    memcpy(registration.digest,snapshot.digest,32);
    strcpy(registration.payload,image.name);
    result=cmeColumnCatalogMatchScoped(&registration,query,&active);
    if (result) goto done;
    result=cmeContextManagerMapRead(manager,mapName,&state.registry,&state.catalog,&map);
    if (result) goto done;
    result=1;
    if (cmeOfflineReadPrivate(imagePath,cmeContextColumnMaxImageBytes,&bytes,&length,cmeOfflineBinaryFile)) goto done;
    input=(cmeContextColumnV2ImageInput){(const unsigned char *)bytes,password,length,passwordLength};
    result=cmeColumnReadMappedCell(manager,binding,map,&input,image.digest,"data",row,"value",&candidate);
    if (result) goto done;
    result=cmeColumnCatalogMatchScoped(&registration,query,&active);
    if (result) goto done;
    result=1;
    if (cmeOfflineVerifyParent(imagePath,&image) || cmeOfflineVerify(&image) ||
        cmeOfflineVerifyParent(snapshotPath,&snapshot) || cmeOfflineVerify(&snapshot)) goto done;
    result=cmeContextBindingCheckMapped(manager,binding);
    if (!result)
    {
        *value=candidate;
        memset(&candidate,0,sizeof(candidate));
    }
done:
    cmeContextV2BufferFree(&candidate);
    cmeContextMapFree(&map);
    cmeContextBindingFree(&binding);
    free(bytes);
    free(resources);
    cmeOfflineClose(&image);
    cmeOfflineClose(&snapshot);
    cmeOfflineClose(&active);
    return(result);
}

int cmeContextLiveRead(const char *org, const char *storage, const char *document, const char *orgKey,
    int64_t row, cmeContextV2Buffer *value)
{
    const char *enabled=getenv("CDSE_V2_READ_ENABLED");
    const char *catalogMode=getenv("CDSE_V2_READ_CATALOG");
    const char *routeOrg=getenv("CDSE_V2_READ_ORG");
    const char *routeStorage=getenv("CDSE_V2_READ_STORAGE");
    const char *routeDocument=getenv("CDSE_V2_READ_DOCUMENT");
    const char *sourcePath=getenv("CDSE_V2_READ_SOURCE_EXPORT");
    const char *publishedPath=getenv("CDSE_V2_READ_PUBLISHED_EXPORT");
    const char *registryDirectory=getenv("CDSE_V2_READ_REGISTRY_DIRECTORY");
    const char *witnessDirectory=getenv("CDSE_V2_READ_WITNESS_DIRECTORY");
    const char *witnessToken=getenv("CDSE_V2_READ_WITNESS_TOKEN");
    const char *witnessTokenFile=getenv("CDSE_V2_READ_WITNESS_TOKEN_FILE");
    const char *witnessKeyIdFile=getenv("CDSE_V2_READ_WITNESS_KEY_ID_FILE");
    const char *witnessCustodyFile=getenv("CDSE_V2_READ_WITNESS_CUSTODY_FILE");
    cmeOfflineArtifact source={.file=-1,.directory=-1};
    cmeOfflineArtifact published={.file=-1,.directory=-1};
    cmeContextColumnCustodyRoot roots[2];
    cmeContextManager *manager=NULL;
    cmeContextWitness *witness=NULL;
    cmeContextColumnReadRelease *release=NULL;
    cmeContextWitnessAnchor acknowledged={0},retained={0};
    char activePath[PATH_MAX];
    cmeColumnCatalogQuery catalog={activePath,org,storage,document,orgKey,cmeDefaultEncAlg};
    unsigned char deployment[16],organization[16],digest[32];
    unsigned char registryKey[32],witnessKey[32];
    char *envelope=NULL,*password=NULL;
    size_t envelopeLength=0,passwordLength=0;
    int status=503,result,useCatalog,floorTwo,pathLength;

    if (!enabled || strcmp(enabled,"1") || !routeOrg || strcmp(routeOrg,org) ||
        !routeStorage || strcmp(routeStorage,storage))
        return(404);
    useCatalog=(catalogMode && !strcmp(catalogMode,"1"));
    floorTwo=(catalogMode && !strcmp(catalogMode,"floor2"));
    if (catalogMode && !useCatalog && !floorTwo && strcmp(catalogMode,"0")) return(503);
    if (!useCatalog && (!routeDocument || strcmp(routeDocument,document))) return(404);
    if (useCatalog || floorTwo)
    {
        pathLength=snprintf(activePath,sizeof(activePath),"%s%s",cmeDefaultFilePath,cmeDefaultResourcesDBName);
        if (pathLength<0 || (size_t)pathLength>=sizeof(activePath)) return(503);
    }
    if (pthread_mutex_trylock(&cmeContextLiveLock)) return(503);

    if ((witnessToken && witnessTokenFile) ||
        (witnessCustodyFile && (witnessToken || witnessTokenFile || witnessKeyIdFile)) ||
        cmeOfflineDecodeHex(getenv("CDSE_V2_READ_DEPLOYMENT"),deployment,sizeof(deployment)) ||
        cmeOfflineDecodeHex(getenv("CDSE_V2_READ_ORGANIZATION"),organization,sizeof(organization)) ||
        cmeOfflineDecodeHex(getenv("CDSE_V2_READ_RELEASE_DIGEST"),digest,sizeof(digest)) ||
        cmeOfflineReadKey(getenv("CDSE_V2_READ_REGISTRY_KEY_FILE"),registryKey) ||
        cmeOfflineReadKey(getenv("CDSE_V2_READ_WITNESS_KEY_FILE"),witnessKey) ||
        !CRYPTO_memcmp(registryKey,witnessKey,sizeof(registryKey)) ||
        (witnessKeyIdFile && cmeContextWitnessCheckKeyId(witnessKeyIdFile,registryDirectory,witnessDirectory,witnessKey)) ||
        cmeOfflineReadPrivate(getenv("CDSE_V2_READ_PASSWORD_FILE"),256,&password,&passwordLength,cmeOfflineBinaryFile)) goto done;
    if (witnessCustodyFile ?
        cmeContextWitnessReadCustody(witnessCustodyFile,registryDirectory,witnessDirectory,deployment,organization,witnessKey,&acknowledged) :
        (witnessTokenFile ? cmeContextWitnessReadToken(witnessTokenFile,registryDirectory,witnessDirectory,&acknowledged) :
            cmeContextWitnessDecodeToken(witnessToken,&acknowledged))) goto done;
    if (floorTwo)
    {
        if (cmeContextManagerOpenReadOnly(registryDirectory,registryKey,deployment,organization,&manager) ||
            cmeContextWitnessOpenReadOnly(witnessDirectory,witnessKey,deployment,organization,&witness)) goto done;
        result=cmeContextLiveReadFloorTwo(manager,witness,&acknowledged,&catalog,digest,
            (const unsigned char *)password,passwordLength,row,value);
        goto outcome;
    }
    if (!sourcePath || !publishedPath || cmeOfflineOpen(sourcePath,0,&source) || cmeOfflineOpen(publishedPath,0,&published) ||
        cmeOfflineReadPrivate(getenv("CDSE_V2_READ_RELEASE_ENVELOPE"),cmeContextColumnGlobalMaxBytes,
            &envelope,&envelopeLength,cmeOfflineBinaryFile) ||
        cmeContextManagerOpen(registryDirectory,0,registryKey,deployment,organization,&manager) ||
        cmeContextWitnessOpen(witnessDirectory,0,witnessKey,deployment,organization,NULL,NULL,&witness)) goto done;

    roots[0]=(cmeContextColumnCustodyRoot){.parent=source.directory,.name=source.name};
    roots[1]=(cmeContextColumnCustodyRoot){.parent=published.directory,.name=published.name};
    if (cmeContextColumnGlobalReadOpen(manager,witness,&roots[0],&roots[1],(const unsigned char *)envelope,
            envelopeLength,digest,&acknowledged,&release)) goto done;
    if (useCatalog)
        result=cmeColumnReadRegistered(release,&catalog,row,(const unsigned char *)password,passwordLength,value);
    else
        result=cmeContextColumnRead(release,"data",row,"value",(const unsigned char *)password,passwordLength,value);
outcome:
    if (!result && ((witnessCustodyFile ?
        cmeContextWitnessReadCustody(witnessCustodyFile,registryDirectory,witnessDirectory,deployment,organization,witnessKey,&retained) :
        (witnessTokenFile && cmeContextWitnessReadToken(witnessTokenFile,registryDirectory,witnessDirectory,&retained))) ||
        ((witnessCustodyFile || witnessTokenFile) && (retained.revision!=acknowledged.revision ||
            CRYPTO_memcmp(retained.digest,acknowledged.digest,sizeof(retained.digest)))) ||
        (witnessKeyIdFile && cmeContextWitnessCheckKeyId(witnessKeyIdFile,registryDirectory,witnessDirectory,witnessKey))))
    {
        cmeContextV2BufferFree(value);
        goto done;
    }
    if (!result) status=200;
    else if (result==cmeColumnCatalogMissing) status=404;

done:
    if (password) OPENSSL_cleanse(password,passwordLength);
    free(password);
    free(envelope);
    OPENSSL_cleanse(registryKey,sizeof(registryKey));
    OPENSSL_cleanse(witnessKey,sizeof(witnessKey));
    cmeContextColumnReadReleaseFree(&release);
    cmeContextWitnessClose(&witness);
    cmeContextManagerClose(&manager);
    cmeOfflineClose(&source);
    cmeOfflineClose(&published);
    pthread_mutex_unlock(&cmeContextLiveLock);
    return(status);
}
