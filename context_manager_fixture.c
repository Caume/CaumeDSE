/* Synthetic manager owner only. This check program is never installed. */
#include "common.h"
#include "context_manager.h"
#include "context_witness.h"

static int cmeFixtureDecode(const char *text, unsigned char *bytes, size_t length)
{
    size_t i;
    if (strlen(text)!=2*length) return(1);
    for (i=0;i<length;i++)
    {
        unsigned int value;
        if (sscanf(text+2*i,"%2x",&value)!=1) return(1);
        bytes[i]=(unsigned char)value;
    }
    return(0);
}

static void cmeFixturePrint(const unsigned char *bytes, size_t length)
{
    size_t i;
    for (i=0;i<length;i++) printf("%02x",bytes[i]);
}

static int cmeFixtureBinding(cmeContextManager *manager, int argc, char **argv)
{
    cmeContextBinding *binding=NULL,*fresh=NULL;
    cmeContextManager *second=NULL;
    cmeContextSlot *slots=NULL;
    cmeContextAnchor expected={0},next={0};
    unsigned char token[73],key[32];
    size_t count,queries,i,offset;
    int result=1,current,newResult;
    const char *revoke=getenv("CDSE_CONTEXT_BIND_REVOKE");
    if (argc<10 || cmeFixtureDecode(argv[7],token,sizeof(token))) goto done;
    memcpy(expected.deployment,token,16); memcpy(expected.organization,token+16,16);
    for (i=0;i<8;i++) expected.generation=(expected.generation<<8)|token[32+i];
    expected.minimumFormat=token[40]; memcpy(expected.digest,token+41,32);
    count=strtoul(argv[8],NULL,10);
    if (count>cmeContextRegistryMaxEntries+1 || count>(size_t)(argc-10)/4) goto done;
    offset=9+count*4; queries=strtoul(argv[offset],NULL,10);
    if (queries>(size_t)(argc-offset-1)/3 || offset+1+queries*3!=(size_t)argc) goto done;
    if (count)
    {
        slots=calloc(count,sizeof(*slots));
        if (!slots) goto done;
    }
    for (i=0;i<count;i++)
    {
        slots[i].lookup=argv[9+i*4]; slots[i].table=argv[10+i*4];
        slots[i].row=strtoll(argv[11+i*4],NULL,10); slots[i].field=argv[12+i*4];
    }
    binding=(cmeContextBinding *)manager;
    result=cmeContextManagerBind(manager,argv[5],(unsigned int)strtoul(argv[6],NULL,10),
        slots,count,&expected,&binding);
    if (result)
    {
        if (binding) { binding=NULL; result=3; }
        goto done;
    }
    result=1;
    if (cmeContextBindingCheck(manager,binding) || !cmeContextBindingCheck(NULL,binding) ||
        !cmeContextBindingCheck(manager,NULL)) goto done;
    {
        cmeStorageContext context,empty={0};
        unsigned int floor=99;
        memset(&context,0xff,sizeof(context));
        if (cmeContextManagerBind(NULL,argv[5],1,slots,count,&expected,&fresh)!=1 || fresh ||
            cmeContextManagerBind(manager,argv[5],1,slots,count,NULL,&fresh)!=1 || fresh ||
            cmeContextManagerBind(manager,argv[5],1,slots,count,&expected,NULL)!=1 ||
            cmeContextBindingLookup(NULL,"data",0,"value",&context,&floor)!=1 ||
            floor || memcmp(&context,&empty,sizeof(empty))) goto done;
        floor=99; memset(&context,0xff,sizeof(context));
        if (cmeContextBindingLookup(binding,NULL,0,"value",&context,&floor)!=1 ||
            floor || memcmp(&context,&empty,sizeof(empty))) goto done;
        floor=99;
        if (cmeContextBindingLookup(binding,"data",0,"value",NULL,&floor)!=1 || floor) goto done;
        memset(&context,0xff,sizeof(context));
        if (cmeContextBindingLookup(binding,"data",0,"value",&context,NULL)!=1 ||
            memcmp(&context,&empty,sizeof(empty))) goto done;
    }
    if (revoke || getenv("CDSE_CONTEXT_BIND_UPDATE"))
    {
        cmeStorageContext allocated;
        memset(key,'k',32);
        if (cmeContextManagerOpen(argv[1],0,key,expected.deployment,expected.organization,&second)) goto done;
        if (revoke ? cmeContextManagerRevoke(second,revoke,&expected,&next) :
            cmeContextManagerProvision(second,"unrelated/update",cmeContextNewStorage,4,"data","value",
                NULL,&expected,&allocated,&next)) goto done;
    }
    if (getenv("CDSE_CONTEXT_BIND_CORRUPT"))
    {
        sqlite3 *damaged=NULL;
        char *path=sqlite3_mprintf("%s/registry.sqlite",argv[1]);
        int failed=!path || sqlite3_open(path,&damaged)!=SQLITE_OK ||
            sqlite3_exec(damaged,"UPDATE registry_current SET tag=zeroblob(32)",NULL,NULL,NULL)!=SQLITE_OK;
        sqlite3_close(damaged); sqlite3_free(path);
        if (failed) goto done;
    }
    current=cmeContextBindingCheck(manager,binding);
    if (cmeContextManagerFetch(manager,expected.deployment,expected.organization,&next)) next=expected;
    newResult=cmeContextManagerBind(manager,argv[5],(unsigned int)strtoul(argv[6],NULL,10),
        slots,count,&next,&fresh);
    /* The operation owns its contexts, not the caller's strings/slot array. */
    for (i=0;i<count;i++)
    {
        memset(argv[9+i*4],'!',strlen(argv[9+i*4]));
        memset(argv[10+i*4],'!',strlen(argv[10+i*4]));
        memset(argv[12+i*4],'!',strlen(argv[12+i*4]));
    }
    free(slots); slots=NULL;
    printf("{\"current\":%d,\"fresh\":%d,\"results\":[",current,newResult);
    for (i=0;i<queries;i++)
    {
        cmeStorageContext context,empty={0};
        unsigned int floor=99;
        int found=cmeContextBindingLookup(binding,argv[offset+1+i*3],
            strtoll(argv[offset+2+i*3],NULL,10),argv[offset+3+i*3],&context,&floor);
        if (found && (floor || memcmp(&context,&empty,sizeof(empty)))) goto done;
        printf("%s{\"result\":%d,\"floor\":%u,\"record\":\"",i ? "," : "",found,floor);
        cmeFixturePrint(context.ids[4],16); printf("\",\"resource\":\"");
        cmeFixturePrint(context.ids[3],16); printf("\"}");
    }
    puts("]}"); result=0;
done:
    free(slots); cmeContextBindingFree(&binding); cmeContextBindingFree(&fresh);
    cmeContextBindingFree(&binding); cmeContextBindingFree(NULL);
    cmeContextManagerClose(&second);
    return(result);
}

static int cmeFixtureRegistryToken(const char *text, cmeContextAnchor *anchor)
{
    unsigned char bytes[73];
    size_t i;
    if (cmeFixtureDecode(text,bytes,sizeof(bytes))) return(1);
    memset(anchor,0,sizeof(*anchor));
    memcpy(anchor->deployment,bytes,16); memcpy(anchor->organization,bytes+16,16);
    for (i=0;i<8;i++) anchor->generation=(anchor->generation<<8)|bytes[32+i];
    anchor->minimumFormat=bytes[40]; memcpy(anchor->digest,bytes+41,32); return(0);
}

static int cmeFixtureMaps(cmeContextManager *manager, int argc, char **argv)
{
    cmeContextManager *second=NULL;
    cmeContextMap *metadata=NULL;
    cmeContextAnchor registry={0},changed={0};
    cmeContextMapAnchor expected={0},next,empty={0},*output=&next;
    cmeContextBinding *binding=NULL;
    cmeContextSlot *slots=NULL;
    unsigned char bytes[40],key[32];
    size_t i,count=0;
    int result=1,store=!strcmp(argv[2],"map-store"),remove=!strcmp(argv[2],"map-remove");
    int read=!strcmp(argv[2],"map-read") || !strcmp(argv[2],"admission-map-read");
    memset(&next,0xff,sizeof(next));
    if (!strcmp(argv[2],"map-anchor") && argc==5) result=cmeContextManagerMapFetch(manager,&next);
    else if (!strcmp(argv[2],"map-init") && argc==6)
    {
        if (cmeFixtureRegistryToken(argv[5],&registry)) goto done;
        result=cmeContextManagerMapInit(manager,&registry,&next);
    }
    else if (store || remove || read || !strcmp(argv[2],"map-bind"))
    {
        if (argc<(store ? 11 : ((remove || read) ? 8 : 9)) ||
            cmeFixtureRegistryToken(argv[store ? 8 : 6],&registry) ||
            cmeFixtureDecode(argv[store ? 9 : 7],bytes,sizeof(bytes))) goto done;
        for (i=0;i<8;i++) expected.revision=(expected.revision<<8)|bytes[i];
        memcpy(expected.digest,bytes+8,32);
        if (read)
        {
            result=cmeContextManagerMapRead(manager,argv[5],&registry,&expected,&metadata);
            if (result) { if (metadata) result=3; goto done; }
            if (!strcmp(argv[2],"admission-map-read")) printf("{\"blocked\":%d,",metadata->blocked);
            else putchar('{');
            printf("\"resource\":\"%s\",\"role\":%u,\"active\":%d,\"slots\":[",
                metadata->resource,metadata->role,metadata->active);
            for (i=0;i<metadata->count;i++)
                printf("%s[\"%s\",\"%s\",%lld,\"%s\"]",i ? "," : "",metadata->slots[i].lookup,
                    metadata->slots[i].table,(long long)metadata->slots[i].row,metadata->slots[i].field);
            puts("]}"); goto done;
        }
        if (getenv("CDSE_CONTEXT_MANAGER_ALIAS")) output=&expected;
        if (store)
        {
            count=strtoul(argv[10],NULL,10);
            if (count>cmeContextRegistryMaxEntries+1 || 11+count*4!=(size_t)argc) goto done;
            slots=calloc(count ? count : 1,sizeof(*slots));
            if (!slots) goto done;
            for (i=0;i<count;i++)
            {
                slots[i].lookup=argv[11+i*4]; slots[i].table=argv[12+i*4];
                slots[i].row=strtoll(argv[13+i*4],NULL,10); slots[i].field=argv[14+i*4];
            }
            result=cmeContextManagerMapStore(manager,argv[5],argv[6],(unsigned int)strtoul(argv[7],NULL,10),
                slots,count,&registry,&expected,output);
        }
        else if (remove) result=cmeContextManagerMapRemove(manager,argv[5],&registry,&expected,output);
        else
        {
            const char *update=getenv("CDSE_CONTEXT_MAP_UPDATE"),*revoke=getenv("CDSE_CONTEXT_MAP_REVOKE");
            count=strtoul(argv[8],NULL,10);
            if (count>(size_t)(argc-9)/3 || 9+count*3!=(size_t)argc) goto done;
            result=cmeContextManagerMapBind(manager,argv[5],&registry,&expected,&binding);
            if (result) { if (binding) result=3; goto done; }
            if (getenv("CDSE_CONTEXT_MAP_REMOVE") || update || revoke)
            {
                memset(key,'k',32);
                if (cmeContextManagerOpen(argv[1],0,key,registry.deployment,registry.organization,&second))
                    { result=1; goto done; }
            }
            if (getenv("CDSE_CONTEXT_MAP_REMOVE") &&
                cmeContextManagerMapRemove(second,argv[5],&registry,&expected,&next)) { result=1; goto done; }
            if (update)
            {
                cmeContextSlot replacement={"first","data","value",99};
                if (cmeContextManagerMapStore(second,update,"first",4,&replacement,1,&registry,&expected,&next))
                    { result=1; goto done; }
            }
            if (revoke && cmeContextManagerRevoke(second,revoke,&registry,&changed)) { result=1; goto done; }
            printf("{\"current\":%d,\"results\":[",cmeContextBindingCheck(manager,binding));
            for (i=0;i<count;i++)
            {
                cmeStorageContext context,cleared={0};
                unsigned int floor=99;
                int found=cmeContextBindingLookup(binding,argv[9+i*3],strtoll(argv[10+i*3],NULL,10),
                    argv[11+i*3],&context,&floor);
                if (found && (floor || memcmp(&context,&cleared,sizeof(context)))) { result=3; goto done; }
                printf("%s{\"result\":%d,\"floor\":%u,\"record\":\"",i ? "," : "",found,floor);
                cmeFixturePrint(context.ids[4],16); printf("\"}");
            }
            puts("]}"); goto done;
        }
        if (result && memcmp(output,&empty,sizeof(empty))) result=3;
        if (!result) next=*output;
    }
    if (!result)
    {
        for (i=0;i<8;i++) bytes[i]=(unsigned char)(next.revision>>(56-8*i));
        cmeFixturePrint(bytes,8); cmeFixturePrint(next.digest,32); putchar('\n');
    }
done:
    free(slots); cmeContextBindingFree(&binding); cmeContextMapFree(&metadata);
    cmeContextMapFree(&metadata); cmeContextMapFree(NULL);
    cmeContextManagerClose(&second); return(result);
}

static int cmeFixtureCopy(cmeContextManager *manager, int argc, char **argv)
{
    cmeContextAnchor registry={0},next,empty={0},*output=&next;
    cmeContextMapAnchor catalog={0};
    cmeContextMap *copy=NULL;
    unsigned char bytes[73];
    size_t i,count;
    int result=1;
    if (argc<9 || cmeFixtureRegistryToken(argv[6],&registry) || cmeFixtureDecode(argv[7],bytes,40)) goto done;
    for (i=0;i<8;i++) catalog.revision=(catalog.revision<<8)|bytes[i];
    memcpy(catalog.digest,bytes+8,32); count=strtoul(argv[8],NULL,10);
    if (count>cmeContextRegistryMaxEntries+1 || 9+count!=(size_t)argc) goto done;
    if (!strcmp(argv[2],"copy-plan-prepare"))
    {
        unsigned char *plan=NULL,digest[32],zero[32]={0};
        size_t length=0;
        result=cmeContextManagerCopyPlanPrepare(manager,argv[5],(const char *const *)(argv+9),count,
            &registry,&catalog,&plan,&length,digest);
        if (!result) { fwrite(digest,1,32,stdout); fwrite(plan,1,length,stdout); }
        else if (plan || length || memcmp(digest,zero,32)) result=3;
        free(plan); goto done;
    }
    memset(&next,0xff,sizeof(next));
    if (getenv("CDSE_CONTEXT_MANAGER_ALIAS")) output=&registry;
    copy=(cmeContextMap *)manager;
    result=cmeContextManagerCopyProvision(manager,argv[5],(const char *const *)(argv+9),count,
        &registry,&catalog,&copy,output);
    if (result)
    {
        if (copy) { copy=NULL; result=3; }
        if (memcmp(output,&empty,sizeof(empty))) result=3;
        goto done;
    }
    memcpy(bytes,output->deployment,16); memcpy(bytes+16,output->organization,16);
    for (i=0;i<8;i++) bytes[32+i]=(unsigned char)(output->generation>>(56-8*i));
    bytes[40]=(unsigned char)output->minimumFormat; memcpy(bytes+41,output->digest,32);
    printf("{\"registry\":\""); cmeFixturePrint(bytes,73);
    printf("\",\"resource\":\"%s\",\"role\":%u,\"slots\":[",copy->resource,copy->role);
    for (i=0;i<copy->count;i++)
        printf("%s[\"%s\",\"%s\",%lld,\"%s\"]",i ? "," : "",copy->slots[i].lookup,
            copy->slots[i].table,(long long)copy->slots[i].row,copy->slots[i].field);
    puts("]}");
done:
    cmeContextMapFree(&copy); cmeContextMapFree(&copy); return(result);
}

static int cmeFixtureCopyPlan(cmeContextManager *manager, int argc, char **argv)
{
    cmeContextAnchor expected={0},next,empty={0},*output=&next;
    cmeContextMapAnchor catalog={0};
    cmeContextWitnessAnchor retained={0};
    cmeContextWitness *witness=NULL;
    cmeContextMap *copy=NULL;
    unsigned char *plan=NULL,bytes[73],digest[32],key[32];
    FILE *file=NULL;
    size_t length=0,i;
    int result=1,state=99,status=!strcmp(argv[2],"copy-plan-status"),guard=!strcmp(argv[2],"copy-plan-guard");
    if (argc!=(guard ? 11 : 9) || cmeFixtureDecode(argv[6],digest,32) ||
        cmeFixtureRegistryToken(argv[7],&expected) || cmeFixtureDecode(argv[8],bytes,40)) goto done;
    for (i=0;i<8;i++) catalog.revision=(catalog.revision<<8)|bytes[i];
    memcpy(catalog.digest,bytes+8,32);
    plan=malloc(cmeContextCopyPlanMaxBytes+1);
    file=fopen(argv[5],"rb");
    if (!plan || !file) goto done;
    length=fread(plan,1,cmeContextCopyPlanMaxBytes+1,file);
    if (ferror(file)) goto done;
    if (guard)
    {
        if (cmeFixtureDecode(argv[10],bytes,40)) goto done;
        for (i=0;i<8;i++) retained.revision=(retained.revision<<8)|bytes[i];
        memcpy(retained.digest,bytes+8,32); memset(key,getenv("CDSE_WITNESS_WRONG_KEY") ? 'x' : 'w',32);
        if (cmeContextWitnessOpen(argv[9],0,key,expected.deployment,expected.organization,&expected,&catalog,&witness)) goto done;
    }
    memset(&next,0xff,sizeof(next));
    if (getenv("CDSE_CONTEXT_MANAGER_ALIAS")) output=&expected;
    copy=(cmeContextMap *)manager;
    if (status) result=cmeContextManagerCopyPlanStatus(manager,plan,length,digest,&expected,&catalog,&state,&copy,output);
    else if (guard) result=cmeContextWitnessCopyCommit(manager,witness,&retained,plan,length,digest,&expected,&catalog,&copy,output);
    else result=cmeContextManagerCopyPlanCommit(manager,plan,length,digest,&expected,&catalog,&copy,output);
    if (result)
    {
        if (copy) { copy=NULL; result=3; }
        if (memcmp(output,&empty,sizeof(empty)) || (status && state)) result=3;
        goto done;
    }
    memcpy(bytes,output->deployment,16); memcpy(bytes+16,output->organization,16);
    for (i=0;i<8;i++) bytes[32+i]=(unsigned char)(output->generation>>(56-8*i));
    bytes[40]=(unsigned char)output->minimumFormat; memcpy(bytes+41,output->digest,32);
    printf("{\"state\":%d,\"registry\":\"",status ? state : 2); cmeFixturePrint(bytes,73);
    printf("\",\"resource\":\"%s\",\"slots\":[",copy->resource);
    for (i=0;i<copy->count;i++)
        printf("%s[\"%s\",\"%s\",%lld,\"%s\"]",i ? "," : "",copy->slots[i].lookup,
            copy->slots[i].table,(long long)copy->slots[i].row,copy->slots[i].field);
    puts("]}");
done:
    if (file) fclose(file);
    free(plan); cmeContextMapFree(&copy); cmeContextMapFree(&copy); cmeContextWitnessClose(&witness); return(result);
}

static int cmeFixtureShuffle(cmeContextManager *manager, int argc, char **argv)
{
    cmeContextAnchor registry={0};
    cmeContextMapAnchor expected={0},next,empty={0},*output=&next;
    cmeContextShuffle *shuffle=NULL;
    cmeContextShufflePair companion={0};
    cmeContextSlot *slots=NULL;
    unsigned char bytes[40],job[32]={0},source[32],target[32];
    size_t i,count=0;
    int paired=!strncmp(argv[2],"shuffle-pair-",13);
    const char *operation=argv[2]+(paired ? 13 : 8);
    int result=1,init=!strcmp(operation,"init"),prepare=!strcmp(operation,"prepare");
    int read=!strcmp(argv[2],"shuffle-read");
    memset(&next,0xff,sizeof(next));
    if (argc<(init ? 7 : (prepare ? 13 : (read ? 8 : 10))) ||
        cmeFixtureRegistryToken(argv[init ? 5 : (prepare ? 10 : (read ? 6 : 8))],&registry) ||
        cmeFixtureDecode(argv[init ? 6 : (prepare ? 11 : (read ? 7 : 9))],bytes,40)) goto done;
    for (i=0;i<8;i++) expected.revision=(expected.revision<<8)|bytes[i];
    memcpy(expected.digest,bytes+8,32);
    if (getenv("CDSE_CONTEXT_MANAGER_ALIAS")) output=&expected;
    if (init) result=paired ? cmeContextManagerShufflePairInit(manager,&registry,&expected,output) :
        cmeContextManagerShuffleInit(manager,&registry,&expected,output);
    else if (read)
    {
        result=cmeContextManagerShuffleRead(manager,argv[5],&registry,&expected,&shuffle);
        if (result) { if (shuffle) result=3; goto done; }
        printf("{\"job\":\""); cmeFixturePrint(shuffle->job,32);
        printf("\",\"state\":%d,\"finished\":%llu,\"source\":\"",shuffle->state,(unsigned long long)shuffle->finishedRevision);
        cmeFixturePrint(shuffle->sourceDigest,32); printf("\",\"target\":\""); cmeFixturePrint(shuffle->targetDigest,32);
        printf("\",\"paired\":%s",shuffle->pair ? "true" : "false");
        if (shuffle->pair)
        {
            printf(",\"resourcesSource\":\""); cmeFixturePrint(shuffle->pair->sourceDigest,32);
            printf("\",\"resourcesTarget\":\""); cmeFixturePrint(shuffle->pair->targetDigest,32);
            printf("\",\"selection\":\""); cmeFixturePrint(shuffle->pair->selectionDigest,32); putchar('"');
        }
        printf(",\"slots\":[");
        for (i=0;i<shuffle->target->count;i++)
            printf("%s[\"%s\",\"%s\",%lld,\"%s\"]",i ? "," : "",shuffle->target->slots[i].lookup,
                shuffle->target->slots[i].table,(long long)shuffle->target->slots[i].row,shuffle->target->slots[i].field);
        puts("]}"); goto done;
    }
    else if (prepare)
    {
        if (cmeFixtureDecode(argv[8],source,32) || cmeFixtureDecode(argv[9],target,32)) goto done;
        count=strtoul(argv[12],NULL,10);
        if (count>cmeContextRegistryMaxEntries+1 || 13+count*4+(paired ? 5 : 0)!=(size_t)argc) goto done;
        slots=calloc(count ? count : 1,sizeof(*slots)); if (!slots) goto done;
        for (i=0;i<count;i++)
        {
            slots[i].lookup=argv[13+i*4]; slots[i].table=argv[14+i*4];
            slots[i].row=strtoll(argv[15+i*4],NULL,10); slots[i].field=argv[16+i*4];
        }
        memset(job,0xff,32);
        if (paired)
        {
            size_t offset=13+count*4;
            companion.activePath=argv[offset]; companion.stagedPath=argv[offset+1];
            if (cmeFixtureDecode(argv[offset+2],companion.sourceDigest,32) ||
                cmeFixtureDecode(argv[offset+3],companion.targetDigest,32) ||
                cmeFixtureDecode(argv[offset+4],companion.selectionDigest,32)) goto done;
            result=cmeContextManagerShufflePairPrepare(manager,argv[5],argv[6],argv[7],source,target,slots,count,
                &companion,&registry,&expected,job,output);
        }
        else result=cmeContextManagerShufflePrepare(manager,argv[5],argv[6],argv[7],source,target,slots,count,
                &registry,&expected,job,output);
        if (result) for (i=0;i<32;i++) if (job[i]) result=3;
        if (!result) { cmeFixturePrint(job,32); putchar('\n'); }
    }
    else if (!strcmp(operation,"recover"))
    {
        if (cmeFixtureDecode(argv[6],job,32)) goto done;
        result=paired ? cmeContextManagerShufflePairRecover(manager,argv[5],job,(int)strtol(argv[7],NULL,10),&registry,&expected,output) :
            cmeContextManagerShuffleRecover(manager,argv[5],job,(int)strtol(argv[7],NULL,10),&registry,&expected,output);
    }
    if (result && memcmp(output,&empty,sizeof(empty))) result=3;
    if (!result)
    {
        for (i=0;i<8;i++) bytes[i]=(unsigned char)(output->revision>>(56-8*i));
        cmeFixturePrint(bytes,8); cmeFixturePrint(output->digest,32); putchar('\n');
    }
done:
    free(slots); cmeContextShuffleFree(&shuffle); cmeContextShuffleFree(&shuffle); cmeContextShuffleFree(NULL);
    return(result);
}

static int cmeFixtureWitness(int argc, char **argv)
{
    cmeContextWitness *witness=NULL;
    cmeContextWitnessState state={0};
    cmeContextWitnessAnchor expected={0},published={0},empty={0};
    cmeContextWitnessRecovery recovery=cmeWitnessRecoveryInvalid;
    cmeContextAnchor registry={0};
    cmeContextMapAnchor catalog={0};
    unsigned char bytes[73],key[32],deployment[16],organization[16];
    size_t i;
    int result=1,create=!strcmp(argv[2],"witness-init"),advance=!strcmp(argv[2],"witness-advance"),
        reconcile=!strcmp(argv[2],"witness-reconcile");
    if (cmeFixtureDecode(argv[3],deployment,16) || cmeFixtureDecode(argv[4],organization,16)) goto done;
    memset(key,getenv("CDSE_WITNESS_WRONG_KEY") ? 'x' : 'w',32);
    if (create || advance || reconcile || !strcmp(argv[2],"witness-check"))
    {
        if (argc<((advance || reconcile) ? 8 : 7) || cmeFixtureRegistryToken(argv[5],&registry) || cmeFixtureDecode(argv[6],bytes,40)) goto done;
        for (i=0;i<8;i++) catalog.revision=(catalog.revision<<8)|bytes[i];
        memcpy(catalog.digest,bytes+8,32);
        if (advance || reconcile)
        {
            if (cmeFixtureDecode(argv[7],bytes,40)) goto done;
            for (i=0;i<8;i++) expected.revision=(expected.revision<<8)|bytes[i];
            memcpy(expected.digest,bytes+8,32);
        }
    }
    if (cmeContextWitnessOpen(argv[1],create,key,deployment,organization,&registry,&catalog,&witness)) goto done;
    if (advance || reconcile)
    {
        cmeContextWitnessAnchor *output=getenv("CDSE_CONTEXT_MANAGER_ALIAS") ? &expected : &published;
        memset(&published,0xff,sizeof(published));
        if (reconcile)
        {
            if (getenv("CDSE_WITNESS_INVALID_INPUTS"))
            {
                int invalid;
                for (invalid=0;invalid<6;invalid++)
                {
                    memset(&published,0xff,sizeof(published)); recovery=cmeWitnessRecoveryAlreadyAdvanced;
                    result=cmeContextWitnessReconcile(invalid==0 ? NULL : witness,invalid==1 ? NULL : &expected,
                        invalid==2 ? NULL : &registry,invalid==3 ? NULL : &catalog,
                        invalid==4 ? NULL : &recovery,invalid==5 ? NULL : &published);
                    if (result!=1 || (invalid!=4 && recovery!=cmeWitnessRecoveryInvalid) ||
                        (invalid!=5 && memcmp(&published,&empty,sizeof(empty)))) { result=3; goto done; }
                }
            }
            recovery=cmeWitnessRecoveryAlreadyAdvanced;
            result=cmeContextWitnessReconcile(witness,&expected,&registry,&catalog,&recovery,output);
            if (result && recovery!=cmeWitnessRecoveryInvalid) result=3;
        }
        else result=cmeContextWitnessAdvance(witness,&expected,&registry,&catalog,output);
        if (result && memcmp(output,&empty,sizeof(empty))) result=3;
        if (result) goto done;
        published=*output;
        if (reconcile)
        {
            printf("%u\n",(unsigned int)recovery);
            for (i=0;i<8;i++) bytes[i]=(unsigned char)(published.revision>>(56-8*i));
            cmeFixturePrint(bytes,8); cmeFixturePrint(published.digest,32); putchar('\n'); goto done;
        }
    }
    else if (!strcmp(argv[2],"witness-check"))
    { result=cmeContextWitnessCheck(witness,&registry,&catalog); goto done; }
    if (cmeContextWitnessFetch(witness,&state)) goto done;
    for (i=0;i<8;i++) bytes[i]=(unsigned char)(state.anchor.revision>>(56-8*i));
    cmeFixturePrint(bytes,8); cmeFixturePrint(state.anchor.digest,32); putchar('\n'); result=0;
done:
    cmeContextWitnessClose(&witness); cmeContextWitnessClose(&witness); cmeContextWitnessClose(NULL); return(result);
}

static int cmeFixtureReadBytes(const char *path, unsigned char **bytes, size_t *length)
{
    FILE *file=fopen(path,"rb");
    long size;
    int result=1;
    if (!file) return(1);
    if (fseek(file,0,SEEK_END) || (size=ftell(file))<1 || size>cmeContextCopyPlanMaxBytes ||
        fseek(file,0,SEEK_SET) || !(*bytes=malloc((size_t)size))) goto done;
    if (fread(*bytes,1,(size_t)size,file)!=(size_t)size) goto done;
    *length=(size_t)size; result=0;
done:
    fclose(file); return(result);
}

static int cmeFixtureCopyInstall(cmeContextManager *manager, int argc, char **argv)
{
    cmeContextAnchor registry={0};
    cmeContextMapAnchor catalog={0},published={0},empty={0},*output=&published;
    cmeContextCopyArtifacts artifacts={0};
    cmeContextCopyInstall *job=NULL;
    unsigned char digest[32],request[32],intentDigest[32],token[40],*allocation=NULL,*intent=NULL;
    size_t allocationLength=0,intentLength=0,i;
    int result=1,init=!strcmp(argv[2],"copy-install-init"),prepare=!strcmp(argv[2],"copy-install-prepare");
    int read=!strcmp(argv[2],"copy-install-read");
    if (argc!=(init ? 7 : (prepare ? 20 : (read ? 8 : 10))) ||
        cmeFixtureRegistryToken(argv[init ? 5 : (prepare ? 7 : (read ? 6 : 8))],&registry) ||
        cmeFixtureDecode(argv[init ? 6 : (prepare ? 8 : (read ? 7 : 9))],token,40)) goto done;
    for (i=0;i<8;i++) catalog.revision=(catalog.revision<<8)|token[i];
    memcpy(catalog.digest,token+8,32);
    memset(&published,0xff,sizeof(published));
    if (getenv("CDSE_CONTEXT_MANAGER_ALIAS")) output=&catalog;
    if (init) result=cmeContextManagerCopyInstallInit(manager,&registry,&catalog,output);
    else if (prepare)
    {
        if (cmeFixtureReadBytes(argv[5],&allocation,&allocationLength) ||
            cmeFixtureReadBytes(argv[11],&intent,&intentLength) || cmeFixtureDecode(argv[6],digest,32) ||
            cmeFixtureDecode(argv[9],request,32) || cmeFixtureDecode(argv[12],intentDigest,32) ||
            cmeFixtureDecode(argv[17],artifacts.columnDigest,32) || cmeFixtureDecode(argv[18],artifacts.resourcesDigest,32) ||
            cmeFixtureDecode(argv[19],artifacts.stagedResourcesDigest,32)) goto done;
        artifacts.sourcePath=argv[13]; artifacts.stagedPath=argv[14];
        artifacts.resourcesPath=argv[15]; artifacts.stagedResourcesPath=argv[16];
        result=cmeContextManagerCopyInstallPrepare(manager,allocation,allocationLength,digest,&registry,&catalog,
            request,argv[10],intent,intentLength,intentDigest,&artifacts,output);
    }
    else if (read)
    {
        result=cmeContextManagerCopyInstallRead(manager,argv[5],&registry,&catalog,&job);
        if (result) { if (job) result=3; goto done; }
        printf("{\"state\":%d,\"finished\":%llu,\"slots\":%zu,\"job\":\"",job->state,
            (unsigned long long)job->finishedRevision,job->target->count);
        cmeFixturePrint(job->job,32); puts("\"}"); goto done;
    }
    else
    {
        if (cmeFixtureDecode(argv[6],digest,32)) goto done;
        result=cmeContextManagerCopyInstallRecover(manager,argv[5],digest,atoi(argv[7]),&registry,&catalog,output);
    }
    if (result)
    { if (memcmp(output,&empty,sizeof(empty))) result=3; }
    else
    {
        for (i=0;i<8;i++) token[i]=(unsigned char)(output->revision>>(56-8*i));
        cmeFixturePrint(token,8); cmeFixturePrint(output->digest,32); putchar('\n');
    }
done:
    free(allocation); free(intent); cmeContextCopyInstallFree(&job); cmeContextCopyInstallFree(&job); return(result);
}

static int cmeFixtureCatalogToken(const char *text, cmeContextMapAnchor *anchor)
{
    unsigned char bytes[40];
    size_t i;
    if (cmeFixtureDecode(text,bytes,40)) return(1);
    for (i=0;i<8;i++) anchor->revision=(anchor->revision<<8)|bytes[i];
    memcpy(anchor->digest,bytes+8,32); return(0);
}

static void cmeFixtureCatalogPrint(const cmeContextMapAnchor *anchor)
{
    unsigned char bytes[8];
    size_t i;
    for (i=0;i<8;i++) bytes[i]=(unsigned char)(anchor->revision>>(56-8*i));
    cmeFixturePrint(bytes,8); cmeFixturePrint(anchor->digest,32);
}

static int cmeFixtureRenameCatalog(cmeContextManager *manager, int argc, char **argv)
{
    cmeContextAnchor registry={0};
    cmeContextMapAnchor catalog={0},token={0},approved={0},published,empty={0};
    cmeContextWitnessAnchor retained={0};
    cmeContextWitness *witness=NULL;
    cmeContextRenameEvidence evidence;
    unsigned char key[32];
    int result=1;

    if (argc!=14 || cmeFixtureRegistryToken(argv[5],&registry) || cmeFixtureCatalogToken(argv[6],&catalog) ||
        cmeFixtureCatalogToken(argv[8],&token) || cmeFixtureDecode(argv[10],evidence.intent,32) ||
        cmeFixtureDecode(argv[11],evidence.oldRow,32) || cmeFixtureDecode(argv[12],evidence.newRow,32) ||
        (strcmp(argv[13],"-") && cmeFixtureCatalogToken(argv[13],&approved))) return(1);
    retained.revision=token.revision; memcpy(retained.digest,token.digest,32); memset(key,'w',32);
    if (cmeContextWitnessOpenReadOnly(argv[7],key,registry.deployment,registry.organization,&witness)) return(1);
    memset(&published,0xff,sizeof(published));
    result=cmeContextManagerRenameCatalog(manager,witness,&retained,argv[9],&registry,&catalog,&evidence,
        strcmp(argv[13],"-") ? &approved : NULL,&published);
    if (result && memcmp(&published,&empty,sizeof(empty))) result=3;
    if (!result) { cmeFixtureCatalogPrint(&published); putchar('\n'); }
    cmeContextWitnessClose(&witness);
    return(result);
}

static int cmeFixtureAdmission(cmeContextManager *manager, int argc, char **argv)
{
    cmeContextAnchor registry={0},original={0};
    cmeContextMapAnchor catalog={0},next={0},empty={0};
    cmeContextWitnessAnchor retained={0};
    cmeContextWitness *witness=NULL;
    unsigned char *input=NULL,*ticket=NULL,digest[32],evidence[32],key[32];
    unsigned char zero[32]={0},planDigest[32];
    size_t length=0,ticketLength=0;
    int result=1,state=99,prepare=!strcmp(argv[2],"admission-plan"),guard=!strcmp(argv[2],"admission-guard");
    int globalPlan=!strcmp(argv[2],"admission-global-plan"),globalStep=!strcmp(argv[2],"admission-global-step");
    if (prepare)
    {
        if (argc!=12 || cmeFixtureReadBytes(argv[5],&input,&length) || cmeFixtureDecode(argv[6],planDigest,32) ||
            cmeFixtureRegistryToken(argv[7],&original) || cmeFixtureRegistryToken(argv[8],&registry) ||
            cmeFixtureCatalogToken(argv[9],&catalog) || cmeFixtureDecode(argv[11],evidence,32)) goto done;
        memset(&next,0xff,sizeof(next));
        result=cmeContextManagerColumnAdmissionPlan(manager,input,length,planDigest,&original,&registry,&catalog,
            argv[10],evidence,&ticket,&ticketLength,digest,&next);
        if (result)
        {
            if (ticket || ticketLength || memcmp(digest,zero,32) || memcmp(&next,&empty,sizeof(empty))) result=3;
        }
        else
        {
            cmeFixturePrint(digest,32); putchar(' '); cmeFixtureCatalogPrint(&next); putchar(' ');
            cmeFixturePrint(ticket,ticketLength); putchar('\n');
        }
        goto done;
    }
    if (argc!=(globalStep ? 15 : (guard ? 14 : 13)) || cmeFixtureRegistryToken(argv[5],&registry) ||
        cmeFixtureCatalogToken(argv[6],&catalog) || cmeFixtureCatalogToken(argv[7],&next) ||
        cmeFixtureDecode(argv[9],evidence,32) || cmeFixtureReadBytes(argv[10],&input,&length) ||
        cmeFixtureDecode(argv[11],digest,32)) goto done;
    if (globalPlan || globalStep)
    {
        unsigned char request[32]; cmeContextMapAnchor released={0};
        if (cmeFixtureDecode(argv[12],request,32) || (globalStep && cmeFixtureCatalogToken(argv[13],&released))) goto done;
        if (globalPlan)
        {
            result=cmeContextManagerColumnGlobalPlan(manager,&registry,&catalog,&next,argv[8],evidence,input,length,digest,request,&released);
            if (!result) { cmeFixtureCatalogPrint(&released); putchar('\n'); }
            else if (memcmp(&released,&empty,sizeof(empty))) result=3;
        }
        else
        {
            result=cmeContextManagerColumnGlobalStep(manager,&registry,&catalog,&next,argv[8],evidence,input,length,digest,
                request,&released,atoi(argv[14]),&state);
            if (!result) printf("%d\n",state);
            else if (state) result=3;
        }
        goto done;
    }
    if (!strcmp(argv[2],"admission-bind"))
    {
        cmeContextMap *metadata=NULL;
        cmeContextBinding *binding=NULL;
        result=cmeContextManagerColumnAdmissionBind(manager,&registry,&catalog,&next,argv[8],evidence,input,length,digest,
            &metadata,&binding);
        if (!result && (cmeContextBindingCheckAdmission(manager,binding) ||
            cmeContextBindingCheckMapped(manager,binding)!=1 || cmeContextBindingCheckCopyTarget(manager,binding)!=1)) result=3;
        cmeContextMapFree(&metadata); cmeContextBindingFree(&binding);
        if (!result) puts("3");
        goto done;
    }
    if (guard)
    {
        cmeContextMapAnchor token={0};
        if (cmeFixtureCatalogToken(argv[13],&token)) goto done;
        retained.revision=token.revision; memcpy(retained.digest,token.digest,32); memset(key,'w',32);
        if (cmeContextWitnessOpen(argv[12],0,key,registry.deployment,registry.organization,&registry,&catalog,&witness)) goto done;
        result=cmeContextWitnessColumnAdmissionCommit(manager,witness,&retained,&registry,&catalog,&next,argv[8],evidence,
            input,length,digest,&state);
    }
    else result=cmeContextManagerColumnAdmissionStep(manager,&registry,&catalog,&next,argv[8],evidence,
        input,length,digest,atoi(argv[12]),&state);
    if (result) { if (state) result=3; }
    else printf("%d\n",state);
done:
    free(input); free(ticket); cmeContextWitnessClose(&witness); return(result);
}

int main(int argc, char **argv)
{
    cmeContextManager *manager=NULL,*second=NULL;
    cmeContextRegistry *registry=NULL;
    cmeContextAnchor next={0},expected={0},anchor={0};
    cmeStorageContext context;
    unsigned char key[32],tag[32],token[73],*body=NULL,*oldBody=NULL,oldTag[32];
    unsigned int floor;
    size_t length=0,oldLength=0,i;
    FILE *file=NULL;
    int result=1;
    if (argc<5) return(2);
    if (!strncmp(argv[2],"witness-",8)) return(cmeFixtureWitness(argc,argv));
    memset(key,getenv("CDSE_REGISTRY_WRONG_KEY") ? 'x' : 'k',32);
    if (cmeFixtureDecode(argv[3],next.deployment,16) || cmeFixtureDecode(argv[4],next.organization,16)) return(2);
    if (cmeContextManagerOpen(argv[1],!strcmp(argv[2],"init"),key,next.deployment,next.organization,&manager)) goto done;
    if (!strcmp(argv[2],"init") && argc==5) { result=0; goto done; }
    if (!strcmp(argv[2],"rename-catalog")) { result=cmeFixtureRenameCatalog(manager,argc,argv); goto done; }
    if (!strcmp(argv[2],"admission-map-read")) { result=cmeFixtureMaps(manager,argc,argv); goto done; }
    if (!strncmp(argv[2],"admission-",10)) { result=cmeFixtureAdmission(manager,argc,argv); goto done; }
    if (!strncmp(argv[2],"copy-install-",13)) { result=cmeFixtureCopyInstall(manager,argc,argv); goto done; }
    if (!strcmp(argv[2],"copy-provision") || !strcmp(argv[2],"copy-plan-prepare"))
    { result=cmeFixtureCopy(manager,argc,argv); goto done; }
    if (!strncmp(argv[2],"copy-plan-",10)) { result=cmeFixtureCopyPlan(manager,argc,argv); goto done; }
    if (!strncmp(argv[2],"shuffle-",8)) { result=cmeFixtureShuffle(manager,argc,argv); goto done; }
    if (!strncmp(argv[2],"map-",4)) { result=cmeFixtureMaps(manager,argc,argv); goto done; }
    if (!strcmp(argv[2],"bind")) { result=cmeFixtureBinding(manager,argc,argv); goto done; }
    if (!strcmp(argv[2],"anchor") && argc==5)
    {
        if (cmeContextManagerFetch(manager,next.deployment,next.organization,&anchor)) goto done;
        cmeFixturePrint(anchor.deployment,16); cmeFixturePrint(anchor.organization,16);
        for (i=0;i<8;i++) token[i]=(unsigned char)(anchor.generation>>(56-8*i));
        cmeFixturePrint(token,8); printf("%02x",anchor.minimumFormat); cmeFixturePrint(anchor.digest,32);
        putchar('\n'); result=0; goto done;
    }
    if ((!strcmp(argv[2],"provision") && argc==12) || (!strcmp(argv[2],"revoke") && argc==7) ||
        (!strcmp(argv[2],"revoke-scope") && argc==8))
    {
        const char *previous=!strcmp(argv[2],"provision") ? argv[11] :
            (!strcmp(argv[2],"revoke-scope") ? argv[7] : argv[6]);
        const cmeContextAnchor *expectedPointer=NULL;
        cmeContextAnchor *publishedPointer=&anchor;
        if (strcmp(previous,"-"))
        {
            if (cmeFixtureDecode(previous,token,sizeof(token))) goto done;
            memcpy(expected.deployment,token,16); memcpy(expected.organization,token+16,16);
            for (i=0;i<8;i++) expected.generation=(expected.generation<<8)|token[32+i];
            expected.minimumFormat=token[40]; memcpy(expected.digest,token+41,32);
            expectedPointer=&expected;
            if (getenv("CDSE_CONTEXT_MANAGER_ALIAS")) publishedPointer=&expected;
        }
        memset(&context,0xff,sizeof(context));
        if (!strcmp(argv[2],"provision"))
            result=cmeContextManagerProvision(manager,argv[5],(cmeContextAllocation)strtoul(argv[6],NULL,10),
                (unsigned int)strtoul(argv[7],NULL,10),argv[8],argv[9],strcmp(argv[10],"-") ? argv[10] : NULL,
                expectedPointer,&context,publishedPointer);
        else if (!strcmp(argv[2],"revoke-scope"))
            result=cmeContextManagerRevokeScope(manager,argv[5],
                (cmeContextRevocationScope)strtoul(argv[6],NULL,10),expectedPointer,publishedPointer);
        else result=cmeContextManagerRevoke(manager,argv[5],expectedPointer,publishedPointer);
        if (result)
        {
            cmeContextAnchor cleared={0};
            cmeStorageContext empty={0};
            if (memcmp(publishedPointer,&cleared,sizeof(cleared)) ||
                (!strcmp(argv[2],"provision") && memcmp(&context,&empty,sizeof(empty)))) result=3;
        }
        if (!result)
        {
            if (cmeContextManagerSnapshot(manager,&body,&length,tag,&next)) { result=1; goto done; }
            fwrite(body,1,length,stdout); putchar('\n');
        }
        goto done;
    }
    if (((!strcmp(argv[2],"publish") || !strcmp(argv[2],"handoff")) && argc==11) ||
        (!strcmp(argv[2],"verify") && argc==8))
    {
        body=malloc(cmeContextRegistryMaxBytes+1);
        file=fopen(argv[5],"rb");
        if (!body || !file || cmeFixtureDecode(argv[6],tag,32)) goto done;
        length=fread(body,1,cmeContextRegistryMaxBytes+1,file);
        if (ferror(file)) goto done;
        fclose(file); file=NULL;
    }
    if ((!strcmp(argv[2],"publish") || !strcmp(argv[2],"handoff")) && argc==11)
    {
        if (cmeFixtureDecode(argv[7],next.digest,32)) goto done;
        next.generation=strtoull(argv[8],NULL,10); next.minimumFormat=(unsigned int)strtoul(argv[9],NULL,10);
        if (strcmp(argv[10],"-"))
        {
            if (cmeFixtureDecode(argv[10],token,sizeof(token))) goto done;
            memcpy(expected.deployment,token,16); memcpy(expected.organization,token+16,16);
            for (i=0;i<8;i++) expected.generation=(expected.generation<<8)|token[32+i];
            expected.minimumFormat=token[40]; memcpy(expected.digest,token+41,32);
        }
        if (!strcmp(argv[2],"handoff"))
        {
            if (cmeContextManagerSnapshot(manager,&oldBody,&oldLength,oldTag,&anchor) ||
                cmeContextManagerOpen(argv[1],0,key,next.deployment,next.organization,&second) ||
                cmeContextManagerPublish(second,body,length,tag,&next,&expected) ||
                !cmeContextRegistryOpen(oldBody,oldLength,oldTag,32,key,32,next.deployment,next.organization,
                    cmeContextManagerFetch,manager,&registry) || registry ||
                cmeContextManagerFetch(manager,next.deployment,next.organization,&anchor) ||
                anchor.generation!=next.generation || anchor.minimumFormat!=next.minimumFormat ||
                memcmp(anchor.digest,next.digest,32)) goto done;
            result=0;
        }
        else result=cmeContextManagerPublish(manager,body,length,tag,&next,strcmp(argv[10],"-") ? &expected : NULL);
        goto done;
    }
    if (!strcmp(argv[2],"read") && argc==6)
    {
        if (cmeContextManagerSnapshot(manager,&body,&length,tag,&anchor)) goto done;
    }
    else if (strcmp(argv[2],"verify") || argc!=8) goto done;
    if (cmeContextRegistryOpen(body,length,tag,32,key,32,next.deployment,next.organization,
        cmeContextManagerFetch,manager,&registry) || cmeContextRegistryLookup(registry,
        !strcmp(argv[2],"read") ? argv[5] : argv[7],&context,&floor)) goto done;
    printf("{\"floor\":%u,\"record\":\"",floor); cmeFixturePrint(context.ids[4],16); puts("\"}");
    result=0;
done:
    if (file) fclose(file);
    free(body); free(oldBody); cmeContextRegistryFree(&registry);
    cmeContextManagerClose(&second);
    cmeContextManagerClose(&manager); cmeContextManagerClose(&manager);
    return(result);
}
