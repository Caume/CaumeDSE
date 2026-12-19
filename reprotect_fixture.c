/* Synthetic keys/data only; invoked by the command contract tests. */
#include "common.h"
#include "context_column.h"
#include "runtime.h"

static int cmeFixtureV2Registration(const char *root, int row, const char *file, const char *document, const char *type)
{
    static const char *fields[]={"id","userId","orgId","salt","resourceInfo","columnFile","type","documentId",
        "storageId","orgResourceId","partMAC","totalParts","partId","lastModified","columnId"};
    static const char *lookups[]={"documentId","storageId","orgResourceId"};
    sqlite3 *db=NULL; sqlite3_stmt *read=NULL,*insert=NULL;
    char path[PATH_MAX],*plain[15]={0},*salt=NULL,*bytes=NULL,*sealed=NULL,*mac=NULL,*cipher=NULL,*tag=NULL,*combined=NULL,*lookup=NULL;
    int i,written=0,length=0,result=1;
    const char *changed=getenv("CDSE_FIXTURE_V2_FIELD"),*value=getenv("CDSE_FIXTURE_V2_VALUE");
    if (snprintf(path,sizeof(path),"%s/%s",root,row==2 ? "CandidateResourcesDB" : "ResourcesDB")>=(int)sizeof(path) || sqlite3_open(path,&db)!=SQLITE_OK ||
        sqlite3_prepare_v2(db,"SELECT * FROM documents WHERE id=1",-1,&read,NULL)!=SQLITE_OK || sqlite3_step(read)!=SQLITE_ROW) goto done;
    salt=strdup((const char *)sqlite3_column_text(read,3)); if (!salt) goto done;
    for (i=1;i<15;i++) if (i!=3)
    {
        const char *stored=(const char *)sqlite3_column_text(read,i);
        if (!stored || strlen(stored)<=64 || cmeUnprotectDBSaltedValue(stored+64,&plain[i],cmeDefaultEncAlg,&salt,"fixture-source-key",&written)) goto done;
    }
    sqlite3_finalize(read); read=NULL; free(salt); salt=NULL;
    free(plain[5]); plain[5]=strdup(file); free(plain[6]); plain[6]=strdup(type);
    free(plain[7]); plain[7]=strdup(document);
    if (row==4)
    {
        free(plain[11]); plain[11]=strdup("2");
        free(plain[12]); plain[12]=strdup("2");
    }
    if (cmeGetRndSaltAnySize(&salt,16) || !salt || snprintf(path,sizeof(path),"%s/%s",root,file)>=(int)sizeof(path) ||
        cmeLoadStrFromFile(&bytes,path,&length)) goto done;
    if (!strcmp(type,"file.raw"))
    {
        if (cmeProtectByteString(bytes,&sealed,cmeDefaultEncAlg,&salt,"fixture-source-key",&written,length) ||
            cmeWriteStrToFile(sealed,path,written)) goto done;
        cmeFree(bytes); bytes=sealed; sealed=NULL; length=written;
    }
    if (cmeHMACByteString((const unsigned char *)bytes,(unsigned char **)&mac,
        length,&written,"sha256",&salt,"fixture-source-key")) goto done;
    free(plain[10]); plain[10]=mac; mac=NULL;
    if (changed && value)
        for (i=1;i<15;i++) if (i!=3 && !strcmp(changed,fields[i])) { free(plain[i]); plain[i]=strdup(value); }
    if (sqlite3_prepare_v2(db,"INSERT OR REPLACE INTO documents VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",-1,&insert,NULL)!=SQLITE_OK ||
        sqlite3_bind_int(insert,1,row)!=SQLITE_OK || sqlite3_bind_text(insert,4,salt,-1,SQLITE_TRANSIENT)!=SQLITE_OK) goto done;
    for (i=1;i<15;i++) if (i!=3)
    {
        if (!plain[i] || cmeProtectDBSaltedValue(plain[i],&cipher,cmeDefaultEncAlg,&salt,"fixture-source-key",&written) ||
            cmeHMACByteString((const unsigned char *)cipher,(unsigned char **)&tag,strlen(cipher),&written,"sha256",&salt,"fixture-source-key") ||
            cmeStrConstrAppend(&combined,"%s%s",tag,cipher) || sqlite3_bind_text(insert,i+1,combined,-1,SQLITE_TRANSIENT)!=SQLITE_OK) goto done;
        cmeFree(cipher); cmeFree(tag); cmeFree(combined);
    }
    for (i=0;i<3;i++)
    {
        if (cmeGetProtectDBLookupValue(lookups[i],plain[7+i],"fixture-source-key",&lookup) ||
            sqlite3_bind_text(insert,16+i,lookup,-1,SQLITE_TRANSIENT)!=SQLITE_OK) goto done;
        cmeFree(lookup);
    }
    if (sqlite3_step(insert)==SQLITE_DONE) result=0;
done:
    sqlite3_finalize(read); sqlite3_finalize(insert); sqlite3_close(db);
    for (i=0;i<15;i++) if (plain[i]) { OPENSSL_cleanse(plain[i],strlen(plain[i])); free(plain[i]); }
    cmeFree(salt); cmeFree(bytes); cmeFree(sealed); cmeFree(mac); cmeFree(cipher); cmeFree(tag); cmeFree(combined); cmeFree(lookup);
    return(result);
}

static const char *cmeFixtureKey(void)
{
    return(getenv("CDSE_FIXTURE_LEGACY_RAW") ? "Password" : "fixture-source-key");
}

#if defined(DEBUG)
static int cmeFixtureStoragePath(const char *root, const char *path, const char *alias)
{
    char database[PATH_MAX],*salt=NULL,*cipher=NULL,*tag=NULL,*cell=NULL;
    const char *values[]={path,alias};
    sqlite3 *db=NULL;
    sqlite3_stmt *read=NULL,*write=NULL;
    int i,written,result=1;

    if (!path || snprintf(database,sizeof(database),"%s/ResourcesDB",root)>=(int)sizeof(database) ||
        sqlite3_open(database,&db)!=SQLITE_OK ||
        sqlite3_prepare_v2(db,"SELECT salt FROM storage WHERE id=1",-1,&read,NULL)!=SQLITE_OK ||
        sqlite3_step(read)!=SQLITE_ROW || !(salt=strdup((const char *)sqlite3_column_text(read,0)))) goto done;
    sqlite3_finalize(read); read=NULL;
    if (sqlite3_prepare_v2(db,alias ?
        "INSERT INTO storage SELECT NULL,userId,orgId,salt,resourceInfo,location,type,?2,?1,accessUser,accessPassword,"
        "orgResourceId FROM storage WHERE id=1" : "UPDATE storage SET accessPath=?1 WHERE id=1",
        -1,&write,NULL)!=SQLITE_OK) goto done;
    for (i=0;i<(alias ? 2 : 1);i++)
    {
        if (cmeProtectDBSaltedValue(values[i],&cipher,cmeDefaultEncAlg,&salt,cmeFixtureKey(),&written) ||
            cmeHMACByteString((const unsigned char *)cipher,(unsigned char **)&tag,strlen(cipher),&written,"sha256",
                &salt,cmeFixtureKey()) || cmeStrConstrAppend(&cell,"%s%s",tag,cipher) ||
            sqlite3_bind_text(write,i+1,cell,-1,SQLITE_TRANSIENT)!=SQLITE_OK) goto done;
        cmeFree(cipher); cmeFree(tag); cmeFree(cell);
    }
    result=(sqlite3_step(write)!=SQLITE_DONE || sqlite3_changes(db)!=1);
done:
    sqlite3_finalize(read); sqlite3_finalize(write); sqlite3_close(db);
    cmeFree(salt); cmeFree(cipher); cmeFree(tag); cmeFree(cell);
    return(result);
}
#endif

static int cmeFixtureCancel(void *context)
{
    (void)context;
    return(1);
}

static void cmeFixtureInterrupt(sqlite3_context *context, int argc, sqlite3_value **argv)
{
    (void)argc; (void)argv;
    sqlite3_progress_handler(sqlite3_context_db_handle(context),1,cmeFixtureCancel,NULL);
    sqlite3_result_int(context,0);
}

static int cmeFixtureRollback(sqlite3 *db, const char *mode)
{
    char **before=NULL,**after=NULL;
    int rows=0,cols=0,afterRows=0,afterCols=0,i,result=1;
    cmeReprotectDBReport report;
    const char *trigger=!strcmp(mode,"rollback-data") ?
        "CREATE TRIGGER fail BEFORE UPDATE OF value ON data WHEN old.id=2 BEGIN SELECT RAISE(ABORT,'test'); END;" :
        !strcmp(mode,"rollback-tags") ?
        "CREATE TRIGGER fail BEFORE UPDATE OF MAC ON data WHEN old.id=2 BEGIN SELECT RAISE(ABORT,'test'); END;" :
        !strcmp(mode,"interrupt") ?
        "CREATE TRIGGER fail BEFORE UPDATE ON meta WHEN old.id=2 BEGIN SELECT interrupt_migration(); END;" :
        "CREATE TRIGGER fail BEFORE UPDATE ON meta WHEN old.id=2 BEGIN SELECT RAISE(ABORT,'test'); END;";
    sqlite3_create_function(db,"interrupt_migration",0,SQLITE_UTF8,NULL,cmeFixtureInterrupt,NULL,NULL);
    if (cmeSQLRows(db,trigger,NULL,NULL) ||
        cmeMemTable(db,"SELECT * FROM data UNION ALL SELECT id,userId,orgId,salt,attribute,attributeData,'','','','','' FROM meta;",&before,&rows,&cols)) goto done;
    i=cmeReprotectMemSecureDB(db,"fixture-source-key","fixture-target-key","aes-256-cbc",&report,0);
    sqlite3_progress_handler(db,0,NULL,NULL);
    if (!i) goto done;
    if (!sqlite3_get_autocommit(db) ||
        cmeMemTable(db,"SELECT * FROM data UNION ALL SELECT id,userId,orgId,salt,attribute,attributeData,'','','','','' FROM meta;",&after,&afterRows,&afterCols) ||
        rows!=afterRows || cols!=afterCols) goto done;
    for (i=0;i<(rows+1)*cols;i++) if (strcmp(before[i],after[i])) goto done;
    result=cmeVerifyMemSecureDBIntegrity(db,"fixture-source-key","aes-256-gcm",0);
done:
    if (before) cmeMemTableFinal(before);
    if (after) cmeMemTableFinal(after);
    return(result);
}

static int cmeFixtureBundle(const char *root)
{
    const char *names[]={"ResourcesDB","RolesDB","LogsDB"};
    int kind,result=1,step,column,written;
    sqlite3 *db=NULL;
    sqlite3_stmt *tables=NULL,*read=NULL,*update=NULL;
    char path[4096],*query=NULL,*sql=NULL;
    for (kind=0;kind<3;kind++)
    {
        snprintf(path,sizeof(path),"%s/%s",root,names[kind]);
        if (sqlite3_open(path,&db)!=SQLITE_OK ||
            sqlite3_prepare_v2(db,"SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name!='schema_meta';",-1,&tables,NULL)!=SQLITE_OK) goto done;
        while ((step=sqlite3_step(tables))==SQLITE_ROW)
        {
            const char *table=(const char *)sqlite3_column_text(tables,0);
            query=sqlite3_mprintf("SELECT * FROM \"%w\" ORDER BY id;",table);
            if (sqlite3_prepare_v2(db,query,-1,&read,NULL)!=SQLITE_OK) goto done;
            sqlite3_free(query); query=NULL;
            cmeStrConstrAppend(&sql,"UPDATE \"%s\" SET salt=?",table);
            for (column=1;column<sqlite3_column_count(read);column++) if (column!=3 && !strstr(sqlite3_column_name(read,column),"Lookup"))
                cmeStrConstrAppend(&sql,",\"%s\"=?",sqlite3_column_name(read,column));
            cmeStrConstrAppend(&sql," WHERE id=?;");
            if (sqlite3_prepare_v2(db,sql,-1,&update,NULL)!=SQLITE_OK) goto done;
            cmeFree(sql);
            while ((step=sqlite3_step(read))==SQLITE_ROW)
            {
                char *salt=NULL,*partMAC=NULL;
                int bind=2;
                cmeGetRndSaltAnySize(&salt,16);
                if (!salt) goto done;
                if (kind==0 && !strcmp(table,"documents"))
                {
                    char *bytes=NULL,*protected=NULL; int length;
                    snprintf(path,sizeof(path),"%s/%s",root,sqlite3_column_text(read,5));
                    if (cmeLoadStrFromFile(&bytes,path,&length)) { free(salt); goto done; }
                    int raw=strcmp((const char *)sqlite3_column_text(read,6),"file.csv")!=0;
                    if (raw && getenv("CDSE_FIXTURE_LEGACY_RAW")) { free(salt); salt=strdup("00000000000000000000000000000000"); }
                    if (raw && !getenv("CDSE_FIXTURE_LEGACY_RAW"))
                    {
                        if (cmeProtectByteString(bytes,&protected,cmeDefaultEncAlg,&salt,cmeFixtureKey(),&written,length) ||
                            cmeWriteStrToFile(protected,path,written)) { free(bytes); free(salt); cmeFree(protected); goto done; }
                        free(bytes); bytes=protected; protected=NULL; length=written;
                    }
                    if (cmeHMACByteString((const unsigned char *)bytes,(unsigned char **)&partMAC,length,&written,cmeDefaultMACAlg,&salt,cmeFixtureKey()))
                    { free(bytes); free(salt); goto done; }
                    free(bytes);
                }
                sqlite3_bind_text(update,1,salt,-1,SQLITE_TRANSIENT);
                for (column=1;column<sqlite3_column_count(read);column++) if (column!=3 && !strstr(sqlite3_column_name(read,column),"Lookup"))
                {
                    const char *value=(const char *)sqlite3_column_text(read,column);
                    char *cipher=NULL,*tag=NULL,*combined=NULL;
                    if (partMAC && !strcmp(sqlite3_column_name(read,column),"partMAC")) value=partMAC;
                    int bad=0;
                    if (value)
                    {
                        bad=cmeProtectDBSaltedValue(value,&cipher,cmeDefaultEncAlg,&salt,cmeFixtureKey(),&written);
                        if (!bad) bad=cmeHMACByteString((const unsigned char *)cipher,(unsigned char **)&tag,strlen(cipher),&written,cmeDefaultMACAlg,&salt,cmeFixtureKey());
                        if (!bad) { cmeStrConstrAppend(&combined,"%s%s",tag,cipher); sqlite3_bind_text(update,bind++,combined,-1,SQLITE_TRANSIENT); }
                    }
                    else sqlite3_bind_null(update,bind++);
                    cmeFree(cipher); cmeFree(tag); cmeFree(combined);
                    if (bad) { free(salt); cmeFree(partMAC); goto done; }
                }
                free(salt); cmeFree(partMAC);
                sqlite3_bind_int64(update,bind,sqlite3_column_int64(read,0));
                if (sqlite3_step(update)!=SQLITE_DONE) goto done;
                sqlite3_reset(update); sqlite3_clear_bindings(update);
            }
            if (step!=SQLITE_DONE) goto done;
            sqlite3_finalize(read); read=NULL; sqlite3_finalize(update); update=NULL;
        }
        if (step!=SQLITE_DONE || cmeSetInternalDBSchemaVersion(db,names[kind]) ||
            cmeSQLRows(db,"PRAGMA journal_mode=WAL; PRAGMA wal_checkpoint(TRUNCATE);",NULL,NULL)) goto done;
        sqlite3_finalize(tables); tables=NULL; sqlite3_close(db); db=NULL;
    }
    result=0;
done:
    sqlite3_finalize(tables); sqlite3_finalize(read); sqlite3_finalize(update); sqlite3_close(db);
    sqlite3_free(query); cmeFree(sql);
    return(result);
}

static int cmeFixtureRegistered(const char *root, int target)
{
    sqlite3 *db=NULL;
    sqlite3_stmt *read=NULL,*update=NULL;
    char path[PATH_MAX],*salt=NULL,*plain[4]={0},*lookups[3]={0},*mac=NULL,*cipher=NULL,*tag=NULL,*combined=NULL,*bytes=NULL;
    const char *fields[]={"documentId","storageId","orgResourceId"};
    int result=1,step,i,written,length;
    if (snprintf(path,sizeof(path),"%s/ResourcesDB",root)>=(int)sizeof(path) || sqlite3_open(path,&db)!=SQLITE_OK ||
        sqlite3_prepare_v2(db,"SELECT * FROM documents ORDER BY id",-1,&read,NULL)!=SQLITE_OK ||
        sqlite3_prepare_v2(db,target ? "UPDATE documents SET partMAC=?1 WHERE id=?2" :
            "UPDATE documents SET documentIdLookup=?1,storageIdLookup=?2,orgResourceIdLookup=?3 WHERE id=?4",
            -1,&update,NULL)!=SQLITE_OK) goto done;
    while ((step=sqlite3_step(read))==SQLITE_ROW)
    {
        salt=strdup((const char *)sqlite3_column_text(read,3));
        if (!salt) goto done;
        for (i=0;i<(target ? 1 : 3);i++)
        {
            int column=target ? 5 : 7+i;
            const char *value=(const char *)sqlite3_column_text(read,column);
            if (!value || strlen(value)<=64 || cmeUnprotectDBSaltedValue(value+64,&plain[i],cmeDefaultEncAlg,
                &salt,cmeFixtureKey(),&written)) goto done;
            if (!target && (cmeGetProtectDBLookupValue(fields[i],plain[i],cmeFixtureKey(),&lookups[i]) ||
                sqlite3_bind_text(update,i+1,lookups[i],-1,SQLITE_TRANSIENT)!=SQLITE_OK)) goto done;
        }
        if (target)
        {
            if (snprintf(path,sizeof(path),"%s/%s",root,plain[0])>=(int)sizeof(path) ||
                cmeLoadStrFromFile(&bytes,path,&length) || cmeHMACByteString((const unsigned char *)bytes,
                    (unsigned char **)&mac,length,&written,cmeDefaultMACAlg,&salt,cmeFixtureKey()) ||
                cmeProtectDBSaltedValue(mac,&cipher,cmeDefaultEncAlg,&salt,cmeFixtureKey(),&written) ||
                cmeHMACByteString((const unsigned char *)cipher,(unsigned char **)&tag,strlen(cipher),&written,
                    cmeDefaultMACAlg,&salt,cmeFixtureKey())) goto done;
            cmeStrConstrAppend(&combined,"%s%s",tag,cipher);
            if (sqlite3_bind_text(update,1,combined,-1,SQLITE_TRANSIENT)!=SQLITE_OK) goto done;
        }
        if (sqlite3_bind_int64(update,target ? 2 : 4,sqlite3_column_int64(read,0))!=SQLITE_OK || sqlite3_step(update)!=SQLITE_DONE) goto done;
        sqlite3_reset(update); sqlite3_clear_bindings(update);
        for (i=0;i<4;i++) cmeFree(plain[i]);
        for (i=0;i<3;i++) cmeFree(lookups[i]);
        cmeFree(salt); cmeFree(mac); cmeFree(cipher); cmeFree(tag); cmeFree(combined); cmeFree(bytes);
    }
    if (step==SQLITE_DONE) result=0;
done:
    for (i=0;i<4;i++) cmeFree(plain[i]);
    for (i=0;i<3;i++) cmeFree(lookups[i]);
    cmeFree(salt); cmeFree(mac); cmeFree(cipher); cmeFree(tag); cmeFree(combined); cmeFree(bytes);
    sqlite3_finalize(read); sqlite3_finalize(update); sqlite3_close(db); return(result);
}

static int cmeFixtureReadBundle(const char *root)
{
    sqlite3 *resources=NULL,*column=NULL;
    char path[4096],storage[4096],*temporary=NULL,*bytes=NULL;
    char **rows=NULL;
    int length,numRows=0,numCols=0,result=1;
    const char expected[]="raw\0binary\xff" "fixture\n";
    snprintf(path,sizeof(path),"%s/ResourcesDB",root);
    snprintf(storage,sizeof(storage),"%s/",root);
    if (sqlite3_open_v2(path,&resources,SQLITE_OPEN_READONLY,NULL)!=SQLITE_OK ||
        cmeSecureFileToTmpRAWFileInDir(&temporary,resources,"rawpart","file.raw",storage,
            "fixtureOrg","fixtureStorage","fixture-target-key",root) ||
        cmeLoadStrFromFile(&bytes,temporary,&length) || length!=sizeof(expected)-1 || memcmp(bytes,expected,length)) goto done;
    snprintf(path,sizeof(path),"%s/column",root);
    if (sqlite3_open(":memory:",&column)!=SQLITE_OK || cmeMemDBLoadOrSave(column,path,0) ||
        cmeMemSecureDBUnprotect(column,"fixture-target-key") ||
        cmeMemTable(column,"SELECT value FROM data ORDER BY id;",&rows,&numRows,&numCols) ||
        numRows!=2 || numCols!=1 || strcmp(rows[1],"fixture-alpha") || strcmp(rows[2],"fixture-beta")) goto done;
    result=0;
done:
    if (temporary) unlink(temporary);
    cmeFree(temporary); cmeFree(bytes);
    if (rows) cmeMemTableFinal(rows);
    sqlite3_close(resources); sqlite3_close(column);
    return(result);
}

static int cmeFixtureOwnership(const char *root)
{
    const char *expectedDigest="BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
    const char *expectedMAC="BDC754FC802F9D63993782AD8EA6E9D2827DC9F08C69535C0C6FBBCA266FB0FF";
    char saltText[]="00000000000000000000000000000000";
    char *salt=saltText,*path=NULL;
    unsigned char *output=NULL;
    /* Independently generated, valid empty V2 frame: contextless APIs still refuse it. */
    unsigned char unsupportedFrame[80]={
        0x43,0x44,0x53,0x45,0x48,0x4b,0x58,0x32,0x01,0x00,0x01,0x01,0x00,0x00,0x00,0x00,
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,
        0xbf,0x61,0x51,0x92,0x41,0x47,0xc3,0x95,0x53,0x19,0x48,0x75,0xf1,0xc3,0xec,0x55,
        0x11,0x37,0xbd,0xbe,0x5c,0xe2,0x12,0x34,0x02,0xd2,0xaf,0x9e,0x60,0x5d,0x2a,0x98
    };
    sqlite3 *db=NULL;
    int i,written,result=1;

    for (i=0;i<16;i++)
    {
        memcpy(unsupportedFrame,"CDSEHKX2",8);
        written=0;
        if (cmeCipherByteString(unsupportedFrame,&output,(unsigned char **)&salt,80,&written,
                               "aes-256-gcm","fixture-source-key",'d')!=33 || output || written) goto done;
        unsupportedFrame[7]='3';
        if (cmeCipherByteString(unsupportedFrame,&output,(unsigned char **)&salt,80,&written,
                               "aes-256-gcm","fixture-source-key",'d')!=33 || output || written) goto done;
        unsupportedFrame[7]='1';
        if (cmeCipherByteString(unsupportedFrame,&output,(unsigned char **)&salt,8,&written,
                               "aes-256-gcm","fixture-source-key",'d')!=33 || output || written) goto done;
        if (cmeDigestByteString((const unsigned char *)"abc",&output,3,&written,"sha256") ||
            written!=64 || strcmp((const char *)output,expectedDigest)) goto done;
        cmeFree(output);
        if (cmeHMACByteString((const unsigned char *)"abc",&output,3,&written,"sha256",&salt,"fixture-source-key") ||
            written!=64 || strcmp((const char *)output,expectedMAC)) goto done;
        cmeFree(output);
        if (!cmeDigestByteString((const unsigned char *)"abc",&output,3,&written,"invalid-digest") || output) goto done;
        if (!cmeHMACByteString((const unsigned char *)"abc",&output,3,&written,"invalid-digest",&salt,"fixture-source-key") || output) goto done;

        cmeStrConstrAppend(&path,"%s/missing-%d.sqlite",root,i);
        if (!cmeDBOpen(path,&db) || db) goto done;
        if (cmeDBCreateOpen(path,&db) || !db || cmeDBClose(db)) goto done;
        db=NULL;
        if (cmeDBOpen(path,&db) || !db || cmeDBClose(db)) goto done;
        db=NULL;
        cmeFree(path);
        if (!cmeDBCreateOpen(root,&db) || db) goto done;
        cmeStrConstrAppend(&path,"%s/source.key",root);
        if (!cmeDBCreateOpen(path,&db) || db) goto done;
        cmeFree(path);
        if (cmeMemDBCreateOpen(&db) || !db ||
            cmeSQLRows(db,"SELECT 'first'; SELECT 'last';",NULL,NULL) ||
            cmeResultMemTableRows!=1 || cmeResultMemTableCols!=1 ||
            strcmp(cmeResultMemTable[1],"last")) goto done;
        cmeResultMemTableClean();
        if (cmeDBClose(db)) goto done;
        db=NULL;
    }
    result=0;
done:
    cmeFree(output);
    cmeFree(path);
    cmeResultMemTableClean();
    if (db) cmeDBClose(db);
    return(result);
}

static int cmeFixtureRegisteredReadback(const char *path)
{
    sqlite3 *db=NULL;
    sqlite3_stmt *stmt=NULL;
    int result=1;
    if (sqlite3_open(":memory:",&db)!=SQLITE_OK || cmeMemDBLoadOrSave(db,path,0) ||
        cmeMemSecureDBUnprotect(db,cmeFixtureKey()) || sqlite3_prepare_v2(db,
        "SELECT value FROM data ORDER BY id",-1,&stmt,NULL)!=SQLITE_OK || sqlite3_step(stmt)!=SQLITE_ROW ||
        !sqlite3_column_text(stmt,0) || strcmp((const char *)sqlite3_column_text(stmt,0),"fixture-alpha") ||
        sqlite3_step(stmt)!=SQLITE_ROW || !sqlite3_column_text(stmt,0) ||
        strcmp((const char *)sqlite3_column_text(stmt,0),"fixture-beta") || sqlite3_step(stmt)!=SQLITE_DONE) goto done;
    result=0;
done:
    sqlite3_finalize(stmt); sqlite3_close(db); return(result);
}

static int cmeFixtureRawSiblingReadback(const char *root)
{
    static const char expected[]="raw\0binary\xff" "fixture\n";
    sqlite3 *resources=NULL;
    char catalog[PATH_MAX],storage[PATH_MAX],*temporary=NULL,*bytes=NULL;
    char scratch[]="/tmp/cdse-raw-sibling.XXXXXX";
    int length,result=1;
    if (!mkdtemp(scratch)) return(1);
    if (snprintf(catalog,sizeof(catalog),"%s/ResourcesDB",root)>=(int)sizeof(catalog) ||
        snprintf(storage,sizeof(storage),"%s/",root)>=(int)sizeof(storage) ||
        sqlite3_open_v2(catalog,&resources,SQLITE_OPEN_READONLY,NULL)!=SQLITE_OK ||
        cmeSecureFileToTmpRAWFileInDir(&temporary,resources,"fixture-raw","file.raw",storage,
            "EngineOrg","EngineStorage","fixture-source-key",scratch) ||
        cmeLoadStrFromFile(&bytes,temporary,&length) || length!=sizeof(expected)-1 || memcmp(bytes,expected,length)) goto done;
    result=0;
done:
    if (temporary) unlink(temporary);
    rmdir(scratch);
    cmeFree(temporary); cmeFree(bytes); sqlite3_close(resources); return(result);
}

int main(int argc, char **argv)
{
    sqlite3 *db=NULL;
    int result;
    if (argc!=3) return(2);
    cmeInitDefaultEncAlg();
#ifdef DEBUG
    if (!strcmp(argv[2],"test-storage-path"))
        return(cmeFixtureStoragePath(argv[1],getenv("CDSE_FIXTURE_STORAGE_PATH"),getenv("CDSE_FIXTURE_STORAGE_ALIAS")));
    if (!strcmp(argv[2],"init-test-engine"))
    {
        if (cmeSetDebugTestDataDirectory(argv[1])) return(1);
        cmeAdminKeyAutoConfirm=1;
        cmeAdminOrgKeyOverride=cmeFixtureKey();
        return(cmeSetupEngineAdminDBs());
    }
#endif
    if (!strcmp(argv[2],"v2-registration"))
    {
        const char *document=getenv("CDSE_FIXTURE_V2_DOCUMENT");
        return(cmeFixtureV2Registration(argv[1],2,"candidate.sqlite",document ? document : "fixture-copy",
            cmeContextColumnRegistrationType));
    }
    if (!strcmp(argv[2],"v2-sibling"))
        return(cmeFixtureV2Registration(argv[1],3,"sibling.sqlite","fixture-sibling","file.csv"));
    if (!strcmp(argv[2],"v2-sibling-part"))
        return(cmeFixtureV2Registration(argv[1],4,"sibling-part.sqlite","fixture-sibling","file.csv"));
    if (!strcmp(argv[2],"v2-raw-sibling"))
        return(cmeFixtureV2Registration(argv[1],5,"sibling.raw","fixture-raw","file.raw"));
    if (!strcmp(argv[2],"registered-readback")) return(cmeFixtureRegisteredReadback(argv[1]));
    if (!strcmp(argv[2],"raw-sibling-readback")) return(cmeFixtureRawSiblingReadback(argv[1]));
    if (!strcmp(argv[2],"ownership")) return(cmeFixtureOwnership(argv[1]));
    if (!strcmp(argv[2],"nla1-provider"))
    {
        cmeCryptoProfile profile;
        if (cmeGetCryptoProfile(&profile,"herradura-hske-nla1-aead-256")) return(1);
        printf("%d\n",profile.implemented && profile.allowedAsDefault);
        return(0);
    }
    if (!strcmp(argv[2],"legacy-provider")) { printf("%d\n",CDSE_HERRADURAKEX_LEGACY_DUPLEX); return(0); }
    if (!strcmp(argv[2],"verify-bundle")) return(cmeFixtureReadBundle(argv[1]));
    if (!strcmp(argv[2],"bundle")) return(cmeFixtureBundle(argv[1]));
    if (!strcmp(argv[2],"registered-lookups")) return(cmeFixtureRegistered(argv[1],0));
    if (!strcmp(argv[2],"registered-target")) return(cmeFixtureRegistered(argv[1],1));
    if (sqlite3_open(argv[1],&db)!=SQLITE_OK) return(1);
    result=cmeSQLRows(db,
        "CREATE TABLE data (id INTEGER PRIMARY KEY,userId TEXT,orgId TEXT,salt TEXT,value TEXT,rowOrder TEXT,MAC TEXT,sign TEXT,MACProtected TEXT,signProtected TEXT,otphDKey TEXT);"
        "CREATE TABLE meta (id INTEGER PRIMARY KEY,userId TEXT,orgId TEXT,salt TEXT,attribute TEXT,attributeData TEXT);"
        "INSERT INTO data VALUES (1,'fixtureUser','fixtureOrg','','fixture-alpha','1','','','','','');"
        "INSERT INTO data VALUES (2,'fixtureUser','fixtureOrg','','fixture-beta','2','','','','','');"
        "INSERT INTO meta VALUES (1,'fixtureUser','fixtureOrg','','protect','aes-256-gcm');"
        "INSERT INTO meta VALUES (2,'fixtureUser','fixtureOrg','','name','fixture-column');",NULL,NULL);
    if (!result && !strcmp(argv[2],"mac"))
        result=cmeSQLRows(db,"INSERT INTO meta VALUES (3,'fixtureUser','fixtureOrg','','MAC','sha256');",NULL,NULL);
    if (!result && (!strcmp(argv[2],"integrity") || !strcmp(argv[2],"empty") || !strncmp(argv[2],"rollback-",9) || !strcmp(argv[2],"interrupt")))
        result=cmeSQLRows(db,
            "INSERT INTO meta VALUES (3,'fixtureUser','fixtureOrg','','MAC','sha256');"
            "INSERT INTO meta VALUES (4,'fixtureUser','fixtureOrg','','sign','sha256');"
            "INSERT INTO meta VALUES (5,'fixtureUser','fixtureOrg','','MACProtected','sha256');"
            "INSERT INTO meta VALUES (6,'fixtureUser','fixtureOrg','','signProtected','sha256');",NULL,NULL);
    if (!result && !strcmp(argv[2],"shuffle"))
        result=cmeSQLRows(db,
            "INSERT INTO meta VALUES (3,'fixtureUser','fixtureOrg','','shuffle','aes-256-gcm');"
            "UPDATE meta SET id=4 WHERE id=1; UPDATE meta SET id=1 WHERE id=3; UPDATE meta SET id=3 WHERE id=4;",NULL,NULL);
    if (!result && !strcmp(argv[2],"empty")) result=cmeSQLRows(db,"UPDATE data SET value='' WHERE id=2;",NULL,NULL);
    if (!result && !strcmp(argv[2],"registered-column"))
    {
        sqlite3_stmt *profile=NULL;
        if (getenv("CDSE_FIXTURE_REGISTERED_SHUFFLE"))
        {
            /* Match the engine's shuffle-before-protect metadata ordering. */
            result=cmeSQLRows(db,"INSERT INTO meta VALUES (3,'fixtureUser','fixtureOrg','','shuffle','');"
                "UPDATE meta SET id=4 WHERE id=1; UPDATE meta SET id=1 WHERE id=3; UPDATE meta SET id=3 WHERE id=4;",NULL,NULL);
        }
        if (!result && getenv("CDSE_FIXTURE_REGISTERED_TAGS"))
            result=cmeSQLRows(db,
                "INSERT INTO meta VALUES (3,'fixtureUser','fixtureOrg','','MAC','sha256');"
                "INSERT INTO meta VALUES (4,'fixtureUser','fixtureOrg','','sign','sha256');"
                "INSERT INTO meta VALUES (5,'fixtureUser','fixtureOrg','','MACProtected','sha256');"
                "INSERT INTO meta VALUES (6,'fixtureUser','fixtureOrg','','signProtected','sha256');",NULL,NULL);
        if (result) { sqlite3_close(db); return(1); }
        result=sqlite3_prepare_v2(db,"UPDATE meta SET attributeData=?1 WHERE attribute IN ('protect','shuffle')",-1,&profile,NULL)!=SQLITE_OK ||
            sqlite3_bind_text(profile,1,cmeDefaultEncAlg,-1,SQLITE_STATIC)!=SQLITE_OK || sqlite3_step(profile)!=SQLITE_DONE;
        sqlite3_finalize(profile);
    }
    if (!result) result=cmeMemSecureDBProtect(db,cmeFixtureKey());
    if (!result && (!strncmp(argv[2],"rollback-",9) || !strcmp(argv[2],"interrupt")))
        result=cmeFixtureRollback(db,argv[2]);
    if (sqlite3_close(db)!=SQLITE_OK) result=1;
    return(result ? 1 : 0);
}
