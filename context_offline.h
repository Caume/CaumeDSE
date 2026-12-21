#ifndef CME_CONTEXT_OFFLINE_H
#define CME_CONTEXT_OFFLINE_H

#include <stddef.h>
#include <sys/stat.h>
#include <limits.h>

#define cmeOfflineMaxBytes (256U*1024U*1024U)

/* Internal file primitives only; authority/ordering belongs to the manager. */
typedef struct
{
    int file, directory;
    struct stat status, parent;
    char name[NAME_MAX+1];
    unsigned char digest[32];
} cmeOfflineArtifact;

int cmeOfflineOpen(const char *path, int content, cmeOfflineArtifact *artifact);
int cmeOfflineOpenReadOnly(const char *path, size_t maximum, cmeOfflineArtifact *artifact);
/* Opaque registered payload, with the same private-file and identity checks. */
int cmeOfflineOpenPayload(const char *path, cmeOfflineArtifact *artifact);
int cmeOfflineOpenBoundedPayload(const char *path, size_t maximum, cmeOfflineArtifact *artifact);
void cmeOfflineClose(cmeOfflineArtifact *artifact);
int cmeOfflineSync(cmeOfflineArtifact *active, cmeOfflineArtifact *staged);
int cmeOfflineInstall(cmeOfflineArtifact *active, cmeOfflineArtifact *staged);
/* Caller holds the private parent directory lock. Failure after rename can be retried. */
int cmeOfflineReplace(const char *path, cmeOfflineArtifact *active, const void *bytes, size_t length);
/* Linux atomic no-replace install into an approved absent sibling name. */
int cmeOfflineCreate(cmeOfflineArtifact *active, cmeOfflineArtifact *staged);
int cmeOfflineAbsent(const cmeOfflineArtifact *artifact);
int cmeOfflineRenameNoReplace(int source, const char *name, int destination, const char *next);
int cmeOfflineVerify(const cmeOfflineArtifact *artifact);
int cmeOfflineVerifyParent(const char *path, const cmeOfflineArtifact *artifact);
/* Check the main file while SQLite may hold its own rollback journal. */
int cmeOfflineVerifyFile(const cmeOfflineArtifact *artifact);

typedef enum
{
    cmeOfflineTextFile,
    cmeOfflineDurableBinaryFile,
    cmeOfflineBinaryFile
} cmeOfflineFileMode;

int cmeOfflineReadPrivate(const char *path, size_t maximum, char **body, size_t *length, cmeOfflineFileMode mode);
int cmeOfflineDecodeHex(const char *value, unsigned char *bytes, size_t length);
int cmeOfflineReadKey(const char *path, unsigned char key[32]);

#endif
