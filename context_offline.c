#include "common.h"
#include "context_offline.h"
#ifdef __linux__
#include <sys/syscall.h>
#endif

static int cmeOfflineSame(const struct stat *a, const struct stat *b)
{
    return(a->st_dev==b->st_dev && a->st_ino==b->st_ino && a->st_size==b->st_size &&
        a->st_mode==b->st_mode && a->st_uid==b->st_uid && a->st_nlink==b->st_nlink &&
        a->st_mtim.tv_sec==b->st_mtim.tv_sec && a->st_mtim.tv_nsec==b->st_mtim.tv_nsec &&
        a->st_ctim.tv_sec==b->st_ctim.tv_sec && a->st_ctim.tv_nsec==b->st_ctim.tv_nsec);
}

static int cmeOfflineSidecars(const cmeOfflineArtifact *artifact)
{
    static const char *suffixes[]={"-journal","-wal","-shm"};
    char name[NAME_MAX+9];
    struct stat status;
    size_t i;
    for (i=0;i<3;i++)
    {
        if (snprintf(name,sizeof(name),"%s%s",artifact->name,suffixes[i])>=(int)sizeof(name)) return(1);
        if (!fstatat(artifact->directory,name,&status,AT_SYMLINK_NOFOLLOW) || errno!=ENOENT) return(1);
    }
    return(0);
}

void cmeOfflineClose(cmeOfflineArtifact *artifact)
{
    if (artifact->file>=0) close(artifact->file);
    if (artifact->directory>=0) close(artifact->directory);
    artifact->file=-1; artifact->directory=-1;
}

static int cmeOfflineRead(const char *path, int content, int sqlite, int readOnly,
    size_t maximum, cmeOfflineArtifact *artifact)
{
    char parent[PATH_MAX],canonical[PATH_MAX],*slash;
    unsigned char buffer[16384];
    struct stat after;
    EVP_MD_CTX *hash=NULL;
    off_t offset=0;
    unsigned int written;
    int result=1;
    memset(artifact,0,sizeof(*artifact)); artifact->file=-1; artifact->directory=-1;
    if (!path || *path!='/' || strlen(path)>=sizeof(parent)) goto done;
    strcpy(parent,path); slash=strrchr(parent,'/');
    if (!slash || slash==parent || !slash[1] || strlen(slash+1)>NAME_MAX) goto done;
    strcpy(artifact->name,slash+1); *slash=0;
    if (!strcmp(artifact->name,".") || !strcmp(artifact->name,"..") ||
        !realpath(parent,canonical) || strcmp(parent,canonical)) goto done;
    artifact->directory=open(parent,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
    if (artifact->directory<0 || fstat(artifact->directory,&artifact->parent) ||
        artifact->parent.st_uid!=geteuid() || (artifact->parent.st_mode&07777)!=0700 ||
        !artifact->parent.st_nlink) goto done;
    if (!content) { result=0; goto done; }
    if (!realpath(path,canonical) || strcmp(path,canonical) || cmeOfflineSidecars(artifact)) goto done;
    artifact->file=openat(artifact->directory,artifact->name,(readOnly ? O_RDONLY : O_RDWR)|O_NOFOLLOW|O_NONBLOCK);
    if (artifact->file<0 || fstat(artifact->file,&artifact->status) || !S_ISREG(artifact->status.st_mode) ||
        artifact->status.st_uid!=geteuid() || (artifact->status.st_mode&07777)!=0600 ||
        artifact->status.st_nlink!=1 || artifact->status.st_size<(sqlite ? 100 : 1) ||
        (uint64_t)artifact->status.st_size>maximum || (!readOnly && fsync(artifact->file))) goto done;
    hash=EVP_MD_CTX_new();
    if (!hash || !EVP_DigestInit_ex(hash,EVP_sha256(),NULL)) goto done;
    while (offset<artifact->status.st_size)
    {
        size_t wanted=(size_t)(artifact->status.st_size-offset);
        ssize_t got;
        if (wanted>sizeof(buffer)) wanted=sizeof(buffer);
        got=pread(artifact->file,buffer,wanted,offset);
        if (got<0 && errno==EINTR) continue;
        if (got<=0) goto done;
        if (sqlite && !offset && (got<20 || memcmp(buffer,"SQLite format 3\0",16) || buffer[18]!=1 || buffer[19]!=1)) goto done;
        if (!EVP_DigestUpdate(hash,buffer,(size_t)got)) goto done;
        offset+=got;
    }
    if (!EVP_DigestFinal_ex(hash,artifact->digest,&written) || written!=32 ||
        fstat(artifact->file,&after) || !cmeOfflineSame(&artifact->status,&after) ||
        fstatat(artifact->directory,artifact->name,&after,AT_SYMLINK_NOFOLLOW) ||
        !cmeOfflineSame(&artifact->status,&after) || cmeOfflineSidecars(artifact)) goto done;
    result=0;
done:
    EVP_MD_CTX_free(hash);
    if (result) cmeOfflineClose(artifact);
    return(result);
}

int cmeOfflineOpen(const char *path, int content, cmeOfflineArtifact *artifact)
{
    return(cmeOfflineRead(path,content,1,0,cmeOfflineMaxBytes,artifact));
}

int cmeOfflineOpenReadOnly(const char *path, size_t maximum, cmeOfflineArtifact *artifact)
{
    return(cmeOfflineRead(path,1,1,1,maximum,artifact));
}

int cmeOfflineOpenPayload(const char *path, cmeOfflineArtifact *artifact)
{
    return(cmeOfflineOpenBoundedPayload(path,cmeOfflineMaxBytes,artifact));
}

int cmeOfflineOpenBoundedPayload(const char *path, size_t maximum, cmeOfflineArtifact *artifact)
{
    return(cmeOfflineRead(path,1,0,0,maximum,artifact));
}

int cmeOfflineSync(cmeOfflineArtifact *active, cmeOfflineArtifact *staged)
{
    return(fsync(active->directory) || fsync(staged->directory));
}

int cmeOfflineVerifyFile(const cmeOfflineArtifact *artifact)
{
    struct stat status;
    return(fstatat(artifact->directory,artifact->name,&status,AT_SYMLINK_NOFOLLOW) ||
        !cmeOfflineSame(&artifact->status,&status));
}

int cmeOfflineVerify(const cmeOfflineArtifact *artifact)
{
    return(cmeOfflineVerifyFile(artifact) || cmeOfflineSidecars(artifact));
}

int cmeOfflineVerifyParent(const char *path, const cmeOfflineArtifact *artifact)
{
    char parent[PATH_MAX],canonical[PATH_MAX];
    const char *slash=strrchr(path,'/');
    struct stat directory;
    size_t length;
    if (!slash || slash==path || (length=(size_t)(slash-path))>=sizeof(parent)) return(1);
    memcpy(parent,path,length); parent[length]=0;
    return(!realpath(parent,canonical) || strcmp(parent,canonical) ||
        lstat(parent,&directory) || !S_ISDIR(directory.st_mode) ||
        directory.st_dev!=artifact->parent.st_dev || directory.st_ino!=artifact->parent.st_ino ||
        directory.st_uid!=geteuid() || (directory.st_mode&07777)!=0700);
}

int cmeOfflineInstall(cmeOfflineArtifact *active, cmeOfflineArtifact *staged)
{
    struct stat status;
    if (active->status.st_dev!=staged->status.st_dev ||
        fstatat(active->directory,active->name,&status,AT_SYMLINK_NOFOLLOW) ||
        !cmeOfflineSame(&active->status,&status) || cmeOfflineSidecars(active) ||
        fstatat(staged->directory,staged->name,&status,AT_SYMLINK_NOFOLLOW) ||
        !cmeOfflineSame(&staged->status,&status) || cmeOfflineSidecars(staged) ||
        renameat(staged->directory,staged->name,active->directory,active->name)) return(1);
#ifdef CDSE_CONTEXT_MANAGER_TESTING
    if (getenv("CDSE_CONTEXT_OFFLINE_CRASH") &&
        (!strcmp(getenv("CDSE_CONTEXT_OFFLINE_CRASH"),"after-rename") ||
         (!strcmp(getenv("CDSE_CONTEXT_OFFLINE_CRASH"),"after-resources-rename") &&
          !strcmp(active->name,"ResourcesDB")))) _exit(86);
#endif
    return(cmeOfflineSync(active,staged));
}

int cmeOfflineReplace(const char *path, cmeOfflineArtifact *active, const void *bytes, size_t length)
{
    static const char prefix[]=".cdse-token-";
    static const char hex[]="0123456789abcdef";
    unsigned char nonce[16];
    char name[sizeof(prefix)+2*sizeof(nonce)];
    struct stat staged,entry;
    size_t i,offset=0;
    int fd,result=1;

    if (RAND_bytes(nonce,sizeof(nonce))!=1) return(1);
    memcpy(name,prefix,sizeof(prefix)-1);
    for (i=0;i<sizeof(nonce);i++)
    {
        name[sizeof(prefix)-1+2*i]=hex[nonce[i]>>4];
        name[sizeof(prefix)+2*i]=hex[nonce[i]&15];
    }
    name[sizeof(name)-1]=0;
    fd=openat(active->directory,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    if (fd<0) return(1);
    while (offset<length)
    {
        ssize_t count=write(fd,(const unsigned char *)bytes+offset,length-offset);
        if (count<0 && errno==EINTR) continue;
        if (count<=0) goto done;
        offset+=(size_t)count;
    }
    if (fchmod(fd,0600) || fsync(fd) || fstat(fd,&staged) || staged.st_size!=(off_t)length ||
        cmeOfflineVerifyParent(path,active) || cmeOfflineVerify(active) ||
        fstatat(active->directory,name,&entry,AT_SYMLINK_NOFOLLOW) || !cmeOfflineSame(&entry,&staged) ||
        renameat(active->directory,name,active->directory,active->name)) goto done;
    name[0]=0;
    result=(fsync(active->directory)!=0);
done:
    if (name[0]) unlinkat(active->directory,name,0);
    if (close(fd)) result=1;
    return(result);
}

int cmeOfflineAbsent(const cmeOfflineArtifact *artifact)
{
    struct stat status;
    if (!fstatat(artifact->directory,artifact->name,&status,AT_SYMLINK_NOFOLLOW) || errno!=ENOENT) return(1);
    return(cmeOfflineSidecars(artifact));
}

int cmeOfflineRenameNoReplace(int source, const char *name, int destination, const char *next)
{
#if defined(__linux__) && defined(SYS_renameat2)
    return(syscall(SYS_renameat2,source,name,destination,next,1U)!=0);
#else
    (void)source; (void)name; (void)destination; (void)next; return(1);
#endif
}

int cmeOfflineCreate(cmeOfflineArtifact *active, cmeOfflineArtifact *staged)
{
    if (active->parent.st_dev!=staged->status.st_dev || cmeOfflineAbsent(active) || cmeOfflineVerify(staged) ||
        cmeOfflineRenameNoReplace(staged->directory,staged->name,active->directory,active->name)) return(1);
#ifdef CDSE_CONTEXT_MANAGER_TESTING
    if (getenv("CDSE_CONTEXT_OFFLINE_CRASH") && !strcmp(getenv("CDSE_CONTEXT_OFFLINE_CRASH"),"after-copy-create")) _exit(86);
#endif
    return(cmeOfflineSync(active,staged));
}

int cmeOfflineDecodeHex(const char *value, unsigned char *bytes, size_t length)
{
    size_t i;
    if (!value || strlen(value)!=2*length) return(1);
    for (i=0;i<2*length;i++)
    {
        unsigned int digit;
        if (value[i]>='0' && value[i]<='9') digit=value[i]-'0';
        else if (value[i]>='a' && value[i]<='f') digit=value[i]-'a'+10;
        else return(1);
        if (!(i%2)) bytes[i/2]=(unsigned char)(digit<<4);
        else bytes[i/2]|=(unsigned char)digit;
    }
    return(0);
}

int cmeOfflineReadPrivate(const char *path, size_t maximum, char **body, size_t *length, cmeOfflineFileMode mode)
{
    cmeOfflineArtifact parent={.file=-1,.directory=-1};
    struct stat before,after;
    char canonical[PATH_MAX],*candidate=NULL;
    size_t offset=0;
    int fd=-1,result=1;
    *body=NULL;
    if (!path || !realpath(path,canonical) || strcmp(path,canonical) || cmeOfflineOpen(path,0,&parent)) goto done;
    fd=openat(parent.directory,parent.name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0 || fstat(fd,&before) || !S_ISREG(before.st_mode) || before.st_uid!=geteuid() ||
        (before.st_mode&07777)!=0600 || before.st_nlink!=1 || before.st_size<1 ||
        (uint64_t)before.st_size>maximum || !(candidate=malloc((size_t)before.st_size+1))) goto done;
    while (offset<(size_t)before.st_size)
    {
        ssize_t count=read(fd,candidate+offset,(size_t)before.st_size-offset);
        if (count<0 && errno==EINTR) continue;
        if (count<=0) goto done;
        offset+=(size_t)count;
    }
    if ((mode==cmeOfflineDurableBinaryFile && (fsync(fd) || fsync(parent.directory))) ||
        fstat(fd,&after) || before.st_size!=after.st_size || before.st_mtim.tv_sec!=after.st_mtim.tv_sec ||
        before.st_mtim.tv_nsec!=after.st_mtim.tv_nsec || before.st_ctim.tv_sec!=after.st_ctim.tv_sec ||
        before.st_ctim.tv_nsec!=after.st_ctim.tv_nsec || before.st_mode!=after.st_mode ||
        before.st_uid!=after.st_uid || before.st_nlink!=after.st_nlink ||
        (mode==cmeOfflineTextFile && memchr(candidate,0,offset)) ||
        fstatat(parent.directory,parent.name,&after,AT_SYMLINK_NOFOLLOW) ||
        before.st_dev!=after.st_dev || before.st_ino!=after.st_ino) goto done;
    candidate[offset]=0; *body=candidate; candidate=NULL;
    if (length) *length=offset;
    result=0;
done:
    if (candidate) { OPENSSL_cleanse(candidate,offset); free(candidate); }
    if (fd>=0) close(fd);
    cmeOfflineClose(&parent); return(result);
}

int cmeOfflineReadKey(const char *path, unsigned char key[32])
{
    char *text=NULL;
    size_t length=0;
    int result=cmeOfflineReadPrivate(path,65,&text,&length,cmeOfflineTextFile);
    if (!result)
    {
        if (length==65 && text[64]=='\n') text[64]=0;
        result=cmeOfflineDecodeHex(text,key,32);
        OPENSSL_cleanse(text,length);
        free(text);
    }
    return(result);
}
