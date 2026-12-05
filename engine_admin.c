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
#include <regex.h>
#include <signal.h>

#include "common.h"

static volatile sig_atomic_t cmeWebServiceStopRequested=0;

static void cmeClearAdminKeyDisplay(void)
{
    if (isatty(fileno(stdout)))
    {
        printf("\033[2J\033[3J\033[H");
        fflush(stdout);
    }
    else
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Warning: cmeSetupEngineAdminDBs(), stdout is not a terminal; "
                "the displayed default administrator organization key cannot be cleared from redirected output.\n");
#endif
    }
}

static int cmeLoadRequiredWebServiceFile(char **pDstStr, const char *filePath,
                                         const char *description)
{
    int result;
    int readFileLen=0;

    if ((!pDstStr)||(!filePath)||(!filePath[0]))
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeWebServiceSetup(), Error, missing %s file path.\n",
                description);
#endif
        return(1);
    }
    *pDstStr=NULL;
    result=cmeLoadStrFromFile(pDstStr,filePath,&readFileLen);
    if ((result)||(!(*pDstStr))||(readFileLen<1))
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeWebServiceSetup(), Error, can't load %s file '%s' "
                "(result=%d, bytes=%d).\n",description,filePath,result,readFileLen);
#endif
        cmeFree(*pDstStr);
        return(result?result:2);
    }
    (*pDstStr)[readFileLen]='\0';
    return(0);
}

static void cmeWebServiceStopSignalHandler(int signalNumber)
{
    (void)signalNumber;
    cmeWebServiceStopRequested=1;
}

static int cmeWebServiceInstallStopHandler(struct sigaction *oldIntAction,
                                           struct sigaction *oldTermAction)
{
    struct sigaction stopAction;

    memset(&stopAction,0,sizeof(stopAction));
    stopAction.sa_handler=cmeWebServiceStopSignalHandler;
    sigemptyset(&stopAction.sa_mask);
    stopAction.sa_flags=0;
    if (sigaction(SIGINT,&stopAction,oldIntAction))
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeWebServiceSetup(), Error, can't install SIGINT stop handler.\n");
#endif
        return(1);
    }
    if (sigaction(SIGTERM,&stopAction,oldTermAction))
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeWebServiceSetup(), Error, can't install SIGTERM stop handler.\n");
#endif
        sigaction(SIGINT,oldIntAction,NULL);
        return(2);
    }
    return(0);
}

static void cmeWebServiceRestoreStopHandler(const struct sigaction *oldIntAction,
                                            const struct sigaction *oldTermAction)
{
    sigaction(SIGINT,oldIntAction,NULL);
    sigaction(SIGTERM,oldTermAction,NULL);
}

static void cmeWebServiceWaitForStop(void)
{
    const char *nonInteractive=getenv("CDSE_DEBUG_TESTS_NONINTERACTIVE");

    if (nonInteractive && *nonInteractive && strcmp(nonInteractive,"0"))
    {
#ifdef DEBUG
        sleep(1);
#endif
        cmeWebServiceStopRequested=1;
        return;
    }
#ifdef DEBUG
    fprintf(stdout,"CaumeDSE Debug: cmeWebServiceSetup(), web service running; send SIGINT or SIGTERM to stop.\n");
    fflush(stdout);
#endif
    while (!cmeWebServiceStopRequested)
    {
        pause();
    }
}

static void cmeWebServiceFreeResultRegisterCols(char ***resultRegisterCols, int numResultRegisterCols,
                                                int numResultRegisters)
{
    int cont;

    if (*resultRegisterCols)
    {
        for (cont=0;cont<(numResultRegisters+1)*numResultRegisterCols;cont++)
        {
            cmeFree((*resultRegisterCols)[cont]);
        }
        cmeFree(*resultRegisterCols);
        *resultRegisterCols=NULL;
    }
}

static int cmeWebServiceRegexFullMatch(const char *pattern, const char *value, int *match)
{
    regex_t regex;
    regmatch_t regexMatch;
    int result;

    *match=0;
    if ((!pattern)||(!value))
    {
        return(0);
    }
    result=regcomp(&regex,pattern,REG_EXTENDED);
    if (result)
    {
#ifdef ERROR_LOG
        char errorText[128];
        regerror(result,&regex,errorText,sizeof(errorText));
        fprintf(stderr,"CaumeDSE Error: cmeWebServiceCheckPermissions(), invalid filter regex '%s': %s.\n",
                pattern,errorText);
#endif
        return(1);
    }
    result=regexec(&regex,value,1,&regexMatch,0);
    if (!result)
    {
        *match=(regexMatch.rm_so==0)&&((size_t)regexMatch.rm_eo==strlen(value));
    }
    else if (result!=REG_NOMATCH)
    {
#ifdef ERROR_LOG
        char errorText[128];
        regerror(result,&regex,errorText,sizeof(errorText));
        fprintf(stderr,"CaumeDSE Error: cmeWebServiceCheckPermissions(), can't evaluate filter regex '%s': %s.\n",
                pattern,errorText);
#endif
        regfree(&regex);
        return(2);
    }
    regfree(&regex);
    return(0);
}

static int cmeWebServiceCountRegexFilterMatches(sqlite3 *pDB, const char *filterTableName,
                                                const char *methodColumnName, const char *targetOrgId,
                                                const char *targetUserId, const char *orgKey,
                                                int *numConfigured, int *numMatches)
{
    int result;
    int cont;
    int orgMatch=0;
    int userMatch=0;
    int numResultRegisterCols=0;
    int numResultRegisters=0;
    char *methodColumnValue=NULL;
    char **resultRegisterCols=NULL;
    const char *columnNames[1]={methodColumnName};
    const char *columnValues[1]={NULL};
    #define cmeWebServiceCountRegexFilterMatchesFree() \
        { \
            cmeFree(methodColumnValue); \
            cmeWebServiceFreeResultRegisterCols(&resultRegisterCols,numResultRegisterCols,numResultRegisters); \
        } //Local free() macro.

    *numMatches=0;
    if (numConfigured)
    {
        *numConfigured=0;
    }
    cmeStrConstrAppend(&methodColumnValue,"1");
    columnValues[0]=methodColumnValue;
    result=cmeGetUnprotectDBRegisters(pDB,filterTableName,columnNames,columnValues,1,
                                      &resultRegisterCols,&numResultRegisterCols,&numResultRegisters,orgKey);
    if (result)
    {
        cmeWebServiceCountRegexFilterMatchesFree();
        return(result);
    }
    if (numConfigured)
    {
        *numConfigured=numResultRegisters;
    }
    if ((numResultRegisters)&&(numResultRegisterCols<=cmeIDDRolesDBAnyTable_orgResourceId))
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeWebServiceCheckPermissions(), filter table '%s' returned "
                "unexpected column count %d.\n",filterTableName,numResultRegisterCols);
#endif
        cmeWebServiceCountRegexFilterMatchesFree();
        return(3);
    }
    for (cont=1;cont<=numResultRegisters;cont++)
    {
        result=cmeWebServiceRegexFullMatch(resultRegisterCols[cont*numResultRegisterCols+
                                               cmeIDDRolesDBAnyTable_orgResourceId],
                                          targetOrgId,&orgMatch);
        if (!result)
        {
            result=cmeWebServiceRegexFullMatch(resultRegisterCols[cont*numResultRegisterCols+
                                                   cmeIDDRolesDBAnyTable_userResourceId],
                                              targetUserId,&userMatch);
        }
        if (result)
        {
            cmeWebServiceCountRegexFilterMatchesFree();
            return(result);
        }
        if (orgMatch&&userMatch)
        {
            (*numMatches)++;
        }
    }
    cmeWebServiceCountRegexFilterMatchesFree();
    return(0);
}

int cmeSetupEngineAdminDBs ()
{   //IDD ver. 1.0.21
    int result;
    int createAdmin=0;
    int keyLen=0;
    char readChar;
    const char dbFName1 []="ResourcesDB";
    const char dbFName2 []="RolesDB";
    const char dbFName3 []="LogsDB";
    char *currentDBName=NULL;
    char *sqlQuery=NULL;
    char *rndAdminOrgPwd=NULL;
    sqlite3 *currentDB=NULL;
    cmeCryptoProfile cryptoProfile;
    #define cmeSetupEngineAdminDBsFree() \
        { \
            cmeFree(rndAdminOrgPwd); \
            cmeFree(currentDBName); \
            cmeFree(sqlQuery); \
            if (currentDB) \
            { \
                cmeDBClose(currentDB); \
                currentDB=NULL; \
            } \
        } //Local free() macro

    if (cmeGetCryptoProfile(&cryptoProfile,cmeDefaultEncAlg) ||
        !cryptoProfile.implemented || !cryptoProfile.allowedAsDefault)
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), incorrect default storage crypto profile: %s!\n",cmeDefaultEncAlg);
#endif
        cmeSetupEngineAdminDBsFree();
        return(1);
    }
    keyLen=cryptoProfile.keyLen;
    //Prepare: ResourcesDB
    cmeStrConstrAppend(&currentDBName,"%s%s",cmeDefaultFilePath,dbFName1); //Create full path
    result=cmeDBOpen(currentDBName,&currentDB);
    if (!result)
    {
#ifdef DEBUG
        fprintf(stdout,"CaumeDSE Debug: cmeSetupEngineAdminDBs(), DB file %s already exists;"
                " skipping.\n",currentDBName);
#endif
        result=cmeCheckInternalDBSchema(currentDB,cmeInternalDBSchemaClassResources,1);
        if (result)
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), incompatible ResourcesDB schema "
                    "in DB file: %s!\n",currentDBName);
#endif
            cmeSetupEngineAdminDBsFree();
            return(1);
        }
        result=cmeEnsureResourcesDBDocumentLookups(currentDB);
        if (result)
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), cmeEnsureResourcesDBDocumentLookups() failed "
                    "with Engine Admin. DB file: %s!\n",currentDBName);
#endif
            cmeSetupEngineAdminDBsFree();
            return(1);
        }
        result=cmeSetInternalDBSchemaVersion(currentDB,cmeInternalDBSchemaClassResources);
        if (result)
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), can't write ResourcesDB schema metadata "
                    "in DB file: %s!\n",currentDBName);
#endif
            cmeSetupEngineAdminDBsFree();
            return(1);
        }
        cmeSetupEngineAdminDBsFree();
    }
    else
    {
        result=cmeDBCreateOpen (currentDBName,&currentDB);       //Create Database
        if (result) //Error
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), cmeDBCreateOpen() failed "
                    "with Engine Admin. DB file: %s!\n",currentDBName);
#endif
            cmeSetupEngineAdminDBsFree();
            return(1);
        }
        result=cmeStrConstrAppend(&sqlQuery,"BEGIN TRANSACTION; "
                                    "CREATE TABLE documents (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT, resourceInfo TEXT,"
                                    " columnFile TEXT, type TEXT, documentId TEXT, storageId TEXT, orgResourceId TEXT,"
                                    " partMAC TEXT, totalParts TEXT, partId TEXT, lastModified TEXT, columnId TEXT,"
                                    " documentIdLookup TEXT, storageIdLookup TEXT, orgResourceIdLookup TEXT); "
                                    "CREATE INDEX idx_doc_uo ON documents(userId,orgId); "
                                    "CREATE INDEX idx_doc_documentIdLookup ON documents(documentIdLookup); "
                                    "CREATE INDEX idx_doc_storageIdLookup ON documents(storageIdLookup); "
                                    "CREATE INDEX idx_doc_orgResourceIdLookup ON documents(orgResourceIdLookup); "
                                    "CREATE TABLE users (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT, resourceInfo TEXT,"
                                    " certificate TEXT, publicKey TEXT, userResourceId TEXT, basicAuthPwdHash TEXT,"
                                    " oauthConsumerKey TEXT, oauthConsumerSecret TEXT, orgResourceId TEXT); "
                                    "CREATE INDEX idx_usr_uo ON users(userId,orgId); "
                                    "CREATE TABLE organizations (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT, resourceInfo TEXT,"
                                    " certificate TEXT, publicKey TEXT, orgResourceId TEXT); "
                                    "CREATE INDEX idx_org_uo ON organizations(userId,orgId); "
                                    "CREATE TABLE storage (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT, resourceInfo TEXT,"
                                    " location TEXT, type TEXT, storageId TEXT, accessPath TEXT,"
                                    " accessUser TEXT, accessPassword TEXT, orgResourceId TEXT); "
                                    "CREATE INDEX idx_sto_uo ON storage(userId,orgId); "
                                    "CREATE TABLE filterWhitelist (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT,"
                                    " _get TEXT, _post TEXT, _put TEXT, _delete TEXT,"
                                    " _head TEXT, _options TEXT, userResourceId TEXT, orgResourceId TEXT);"
                                    "CREATE INDEX idx_fwl_uo ON filterWhitelist(userId,orgId); "
                                    "CREATE TABLE filterBlacklist (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT,"
                                    " _get TEXT, _post TEXT, _put TEXT, _delete TEXT,"
                                    " _head TEXT, _options TEXT, userResourceId TEXT, orgResourceId TEXT);"
                                    "CREATE INDEX idx_fbl_uo ON filterBlacklist(userId,orgId); "
                                    "COMMIT;");
        if (result) //If error then exit.
        {
            cmeSetupEngineAdminDBsFree();
            return(2);
        }
        if (cmeSQLRows(currentDB,sqlQuery,NULL,NULL)) //Create a tables.
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), cmeSQLRows() Error, can't "
                    "create tables in DB file: %s!\n",currentDBName);
#endif
            cmeSetupEngineAdminDBsFree();
            return(3);
        }
        result=cmeSetInternalDBSchemaVersion(currentDB,cmeInternalDBSchemaClassResources);
        if (result)
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), can't write ResourcesDB schema metadata "
                    "in DB file: %s!\n",currentDBName);
#endif
            cmeSetupEngineAdminDBsFree();
            return(3);
        }
        createAdmin=1; //We set flag to create default admin userId, userId's roles, orgId and storageId.
        cmeSetupEngineAdminDBsFree();
    }
    // Prepare: RolesDB
    cmeStrConstrAppend(&currentDBName,"%s%s",cmeDefaultFilePath,dbFName2);  //Create full path.
    result=cmeDBOpen(currentDBName,&currentDB);
    if (!result)
    {
#ifdef DEBUG
        fprintf(stdout,"CaumeDSE Debug: cmeSetupEngineAdminDBs(), DB file %s already exists;"
                " skipping.\n",currentDBName);
#endif
        result=cmeCheckInternalDBSchema(currentDB,cmeInternalDBSchemaClassRoles,1);
        if (result)
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), incompatible RolesDB schema "
                    "in DB file: %s!\n",currentDBName);
#endif
            cmeSetupEngineAdminDBsFree();
            return(4);
        }
        result=cmeSetInternalDBSchemaVersion(currentDB,cmeInternalDBSchemaClassRoles);
        if (result)
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), can't write RolesDB schema metadata "
                    "in DB file: %s!\n",currentDBName);
#endif
            cmeSetupEngineAdminDBsFree();
            return(4);
        }
        cmeSetupEngineAdminDBsFree();
    }
    else
    {
        result=cmeDBCreateOpen (currentDBName,&currentDB);       //Create Database.
        if (result) //Error
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), cmeDBCreateOpen() failed "
                    "with Engine Admin. DB file: %s!\n",currentDBName);
#endif
            cmeSetupEngineAdminDBsFree();
            return(4);
        }
        result=cmeStrConstrAppend(&sqlQuery,"BEGIN TRANSACTION; "
                                    "CREATE TABLE documents (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT,"
                                    " _get TEXT, _post TEXT, _put TEXT, _delete TEXT,"
                                    " _head TEXT, _options TEXT, userResourceId TEXT, orgResourceId TEXT);"
                                    "CREATE INDEX idx_rdoc_uo ON documents(userId,orgId);"
                                    "CREATE TABLE users (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT,"
                                    " _get TEXT, _post TEXT, _put TEXT, _delete TEXT,"
                                    " _head TEXT, _options TEXT, userResourceId TEXT, orgResourceId TEXT);"
                                    "CREATE INDEX idx_rusr_uo ON users(userId,orgId);"
                                    "CREATE TABLE roleTables (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT,"
                                    " _get TEXT, _post TEXT, _put TEXT, _delete TEXT,"
                                    " _head TEXT, _options TEXT, userResourceId TEXT, orgResourceId TEXT);"
                                    "CREATE INDEX idx_rtbl_uo ON roleTables(userId,orgId);"
                                    "CREATE TABLE parserScripts (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT,"
                                    " _get TEXT, _post TEXT, _put TEXT, _delete TEXT,"
                                    " _head TEXT, _options TEXT, userResourceId TEXT, orgResourceId TEXT);"
                                    "CREATE INDEX idx_rscr_uo ON parserScripts(userId,orgId);"
                                    "CREATE TABLE outputDocuments (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT,"
                                    " _get TEXT, _post TEXT, _put TEXT, _delete TEXT,"
                                    " _head TEXT, _options TEXT, userResourceId TEXT, orgResourceId TEXT);"
                                    "CREATE INDEX idx_rodoc_uo ON outputDocuments(userId,orgId);"
                                    "CREATE TABLE content (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT,"
                                    " _get TEXT, _post TEXT, _put TEXT, _delete TEXT,"
                                    " _head TEXT, _options TEXT, userResourceId TEXT, orgResourceId TEXT);"
                                    "CREATE INDEX idx_rcnt_uo ON content(userId,orgId);"
                                    "CREATE TABLE contentRows (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT,"
                                    " _get TEXT, _post TEXT, _put TEXT, _delete TEXT,"
                                    " _head TEXT, _options TEXT, userResourceId TEXT, orgResourceId TEXT);"
                                    "CREATE INDEX idx_rcrow_uo ON contentRows(userId,orgId);"
                                    "CREATE TABLE contentColumns (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT,"
                                    " _get TEXT, _post TEXT, _put TEXT, _delete TEXT,"
                                    " _head TEXT, _options TEXT, userResourceId TEXT, orgResourceId TEXT);"
                                    "CREATE INDEX idx_rccol_uo ON contentColumns(userId,orgId);"
                                    "CREATE TABLE dbNames (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT,"
                                    " _get TEXT, _post TEXT, _put TEXT, _delete TEXT,"
                                    " _head TEXT, _options TEXT, userResourceId TEXT, orgResourceId TEXT);"
                                    "CREATE INDEX idx_rdbn_uo ON dbNames(userId,orgId);"
                                    "CREATE TABLE dbTables (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT,"
                                    " _get TEXT, _post TEXT, _put TEXT, _delete TEXT,"
                                    " _head TEXT, _options TEXT, userResourceId TEXT, orgResourceId TEXT);"
                                    "CREATE INDEX idx_rdbt_uo ON dbTables(userId,orgId);"
                                    "CREATE TABLE tableRows (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT,"
                                    " _get TEXT, _post TEXT, _put TEXT, _delete TEXT,"
                                    " _head TEXT, _options TEXT, userResourceId TEXT, orgResourceId TEXT);"
                                    "CREATE INDEX idx_rtrw_uo ON tableRows(userId,orgId);"
                                    "CREATE TABLE tableColumns (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT,"
                                    " _get TEXT, _post TEXT, _put TEXT, _delete TEXT,"
                                    " _head TEXT, _options TEXT, userResourceId TEXT, orgResourceId TEXT);"
                                    "CREATE INDEX idx_rtcl_uo ON tableColumns(userId,orgId);"
                                    "CREATE TABLE organizations (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT,"
                                    " _get TEXT, _post TEXT, _put TEXT, _delete TEXT,"
                                    " _head TEXT, _options TEXT, userResourceId TEXT, orgResourceId TEXT);"
                                    "CREATE INDEX idx_rorg_uo ON organizations(userId,orgId);"
                                    "CREATE TABLE storage (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT,"
                                    " _get TEXT, _post TEXT, _put TEXT, _delete TEXT,"
                                    " _head TEXT, _options TEXT, userResourceId TEXT, orgResourceId TEXT);"
                                    "CREATE INDEX idx_rsto_uo ON storage(userId,orgId);"
                                    "CREATE TABLE documentTypes (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT,"
                                    " _get TEXT, _post TEXT, _put TEXT, _delete TEXT,"
                                    " _head TEXT, _options TEXT, userResourceId TEXT, orgResourceId TEXT);"
                                    "CREATE INDEX idx_rdtyp_uo ON documentTypes(userId,orgId);"
                                    "CREATE TABLE engineCommands (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT,"
                                    " _get TEXT, _post TEXT, _put TEXT, _delete TEXT,"
                                    " _head TEXT, _options TEXT, userResourceId TEXT, orgResourceId TEXT);"
                                    "CREATE INDEX idx_recmd_uo ON engineCommands(userId,orgId);"
                                    "CREATE TABLE transactions (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT,"
                                    " _get TEXT, _post TEXT, _put TEXT, _delete TEXT,"
                                    " _head TEXT, _options TEXT, userResourceId TEXT, orgResourceId TEXT);"
                                    "CREATE INDEX idx_rtrn_uo ON transactions(userId,orgId);"
                                    "CREATE TABLE meta (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT,"
                                    " _get TEXT, _post TEXT, _put TEXT, _delete TEXT,"
                                    " _head TEXT, _options TEXT, userResourceId TEXT, orgResourceId TEXT);"
                                    "CREATE INDEX idx_rmta_uo ON meta(userId,orgId);"
                                    "CREATE TABLE filterWhitelist (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT,"
                                    " _get TEXT, _post TEXT, _put TEXT, _delete TEXT,"
                                    " _head TEXT, _options TEXT, userResourceId TEXT, orgResourceId TEXT);"
                                    "CREATE INDEX idx_rfwl_uo ON filterWhitelist(userId,orgId);"
                                    "CREATE TABLE filterBlacklist (id INTEGER PRIMARY KEY,"
                                    " userId TEXT, orgId TEXT, salt TEXT,"
                                    " _get TEXT, _post TEXT, _put TEXT, _delete TEXT,"
                                    " _head TEXT, _options TEXT, userResourceId TEXT, orgResourceId TEXT);"
                                    "CREATE INDEX idx_rfbl_uo ON filterBlacklist(userId,orgId);"
                                    "COMMIT;");
        if (result) //If error then exit.
        {
            cmeSetupEngineAdminDBsFree();
            return(5);
        }
        if (cmeSQLRows(currentDB,sqlQuery,NULL,NULL)) //Create a tables.
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), cmeSQLRows() Error, can't "
                    "create tables in DB file: %s!\n",currentDBName);
#endif
            cmeSetupEngineAdminDBsFree();
            return(6);
        }
        result=cmeSetInternalDBSchemaVersion(currentDB,cmeInternalDBSchemaClassRoles);
        if (result)
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), can't write RolesDB schema metadata "
                    "in DB file: %s!\n",currentDBName);
#endif
            cmeSetupEngineAdminDBsFree();
            return(6);
        }
        createAdmin=1; //We set flag to create default admin userId, userId's roles, orgId and storageId.
        cmeSetupEngineAdminDBsFree();
    }
    // Prepare: LogsDB
    cmeStrConstrAppend(&currentDBName,"%s%s",cmeDefaultFilePath,dbFName3);  //Create full path.
    result=cmeDBOpen(currentDBName,&currentDB);
    if (!result)
    {
#ifdef DEBUG
        fprintf(stdout,"CaumeDSE Debug: cmeSetupEngineAdminDBs(), DB file %s already exists;"
                " skipping.\n",currentDBName);
#endif
        result=cmeEnsureLogsDBTransactionsSchema(currentDB);
        if (result)
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), can't upgrade LogsDB schema "
                    "in DB file: %s!\n",currentDBName);
#endif
            cmeSetupEngineAdminDBsFree();
            return(7);
        }
        result=cmeCheckInternalDBSchema(currentDB,cmeInternalDBSchemaClassLogs,1);
        if (result)
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), incompatible LogsDB schema "
                    "in DB file: %s!\n",currentDBName);
#endif
            cmeSetupEngineAdminDBsFree();
            return(7);
        }
        result=cmeSetInternalDBSchemaVersion(currentDB,cmeInternalDBSchemaClassLogs);
        if (result)
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), can't write LogsDB schema metadata "
                    "in DB file: %s!\n",currentDBName);
#endif
            cmeSetupEngineAdminDBsFree();
            return(7);
        }
        cmeSetupEngineAdminDBsFree();
    }
    else
    {
        result=cmeDBCreateOpen (currentDBName,&currentDB);       //Create Database.
        if (result) //Error
        {
    #ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), cmeDBCreateOpen() failed "
                    "with Engine Admin. DB file: %s!\n",currentDBName);
    #endif
            cmeSetupEngineAdminDBsFree();
            return(7);
        }
        result=cmeStrConstrAppend(&sqlQuery,"BEGIN TRANSACTION; "
                            "CREATE TABLE transactions (id INTEGER PRIMARY KEY,"
                            " userId TEXT, orgId TEXT, salt TEXT,"
                            " requestMethod	TEXT, requestUrl TEXT, requestHeaders TEXT, startTimestamp TEXT,"
                            " endTimestamp TEXT, requestDataSize TEXT, responseDataSize TEXT, orgResourceId TEXT,"
                            " requestIPAddress TEXT, responseCode TEXT, responseHeaders TEXT, authenticated TEXT);"
                            "CREATE TABLE meta (id INTEGER PRIMARY KEY,"
                            " userId TEXT, orgId TEXT, salt TEXT,"
                            " initTimestamp TEXT, memorySizeBytes TEXT, operatingSystem TEXT, serverIpAddress TEXT,"
                            " serverNetworkInfo TEXT, serverCPUInfo TEXT);"
                            "COMMIT;");
        if (result) //If error then exit.
        {
            cmeSetupEngineAdminDBsFree();
            return(8);
        }
        if (cmeSQLRows(currentDB,sqlQuery,NULL,NULL)) //Create a tables.
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), cmeSQLRows() Error, can't "
                    "create tables in DB file: %s!\n",currentDBName);
#endif
            cmeSetupEngineAdminDBsFree();
            return(9);
        }
        result=cmeSetInternalDBSchemaVersion(currentDB,cmeInternalDBSchemaClassLogs);
        if (result)
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), can't write LogsDB schema metadata "
                    "in DB file: %s!\n",currentDBName);
#endif
            cmeSetupEngineAdminDBsFree();
            return(9);
        }
        cmeSetupEngineAdminDBsFree();
    }
    if (createAdmin) //ResourcesDB and/or RolesDB did not exist; we need a new default admin's user, roles, organization and storage.
    {
        if ((cmeAdminOrgKeyOverride)&&(cmeAdminOrgKeyOverride[0]))
        {
            cmeStrConstrAppend(&rndAdminOrgPwd,"%s",cmeAdminOrgKeyOverride);
        }
        else
        {
            cmeGetRndSaltAnySize(&rndAdminOrgPwd,keyLen); //Generate a random key of keyLen bytes as HexStr.
        }
        result=cmeWebServiceInitAdminIdSetup(rndAdminOrgPwd); //Create User.
        if (result) //Error.
        {
    #ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), cmeWebServiceInitAdminSetup() Error, can't "
                    "create user for default admin in new DB setup: Error: %d!\n",result);
    #endif
            cmeSetupEngineAdminDBsFree();
            return(10);
        }
        result=cmeWebServiceInitAdminSetup(rndAdminOrgPwd);  //Create user's roles.
        if (result) //Error.
        {
    #ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), cmeWebServiceInitAdminSetup() Error, can't "
                    "create default roles for default admin in new DB setup: Error: %d!\n",result);
    #endif
            cmeSetupEngineAdminDBsFree();
            return(10);
        }
        result=cmeWebServiceInitOrgSetup(rndAdminOrgPwd);  //Create organization.
        if (result) //Error.
        {
    #ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), cmeWebServiceInitOrgSetup() Error, can't "
                    "create default organization fin new DB setup: Error: %d!\n",result);
    #endif
            cmeSetupEngineAdminDBsFree();
            return(11);
        }
        result=cmeWebServiceInitStorageSetup(rndAdminOrgPwd);  //Create storage.
        if (result) //Error.
        {
    #ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), cmeWebServiceInitStorageSetup() Error, can't "
                    "create default storage fin new DB setup: Error: %d!\n",result);
    #endif
            cmeSetupEngineAdminDBsFree();
            return(12);
        }
        printf("*** WARNING - READ CAREFULLY ***\nThe engine didn't find all required system databases. This is normal if this is "
               "the first time that the engine is executed. The engine has generated the corresponding system databases and "
               "created a new administration account with full privileges, along with a default organization and a default storage "
               "resource (which defaults to the same location of the engine's databases).\n""This is the ONLY time that the "
               "randomly generated key for the default Admin organization will be displayed (the engine does not store any organization "
               "keys). Make sure that you take note of it and store it in a safe place.\nOnce you are done please type 'Y' plus [Enter] "
               "to continue.\n");
        printf("Default Admin userId      : %s \n"
               "Default Admin organization: %s \n"
               "Default Admin storageId   : %s \n"
               "Default Admin storagePath : %s \n"
               "Default Admin orgKey      : %s \n",cmeAdminDefaultUserId,cmeAdminDefaultOrgId,cmeAdminDefaultStorageId,cmeAdminDefaultStoragePath,
               rndAdminOrgPwd);
        if (!cmeAdminKeyAutoConfirm)
        {
            do
            {
                readChar=getchar();
            } while (readChar != 'Y');
            putchar (readChar);
            do
            {
                readChar=getchar();
            } while (readChar != '\n');
            cmeClearAdminKeyDisplay();
        }
        memset(rndAdminOrgPwd,0,strlen(rndAdminOrgPwd)); //Overwrite default admin. key in memory.
    }
    cmeSetupEngineAdminDBsFree();
    return(0);
}

int cmeRegisterSecureDBorFile (const char **SQLDBfNames, const int numSQLDBfNames, const char **SQLDBfSalts, const char **SQLDBpartMAC,
                               const int numSQLDBparts, const char *orgKey, const char *userId, const char *orgId, const char *resourceInfo,
                               const char *type, const char *documentId, const char *storageId, const char *orgResourceId)
{   //IDD ver. 1.0.21
    int cont,cont2,result,written,written2;
    int numRows=0;
    int numColumns=0;
    time_t timeStamp=0;
    const int numDocumentDBProtectedCols=cmeIDDResourcesDBDocuments_columnId-1; //Protected document columns handled here, except ID and salt.
    const char dbFName[]="ResourcesDB";
    sqlite3 *currentDB=NULL;
    sqlite3 *saveDB=NULL;
    char *currentDBName=NULL;
    char *currentProtectedData=NULL;
    char *currentDataMAC=NULL;
    char *sqlQuery=NULL;
    char *partId=NULL;              //Will contain the text equivalent of the part number of each column file
    char *totalParts=NULL;          //Will contain the text equivalent total parts per column of each column file
    char *lastModified=NULL;        //Will contain the text equivalent of current date (timestamp)
    char *columnId=NULL;            //Will contain the text equivalent of the column number, so that each part can be reassembled within the corresponding column.
    char *documentIdLookup=NULL;
    char *storageIdLookup=NULL;
    char *orgResourceIdLookup=NULL;
    char **sqlTable=NULL;
    unsigned char **currentMACProtectedSaltedData=NULL;
    unsigned char *hexStrSalt=NULL;
    const char *resourcesDBFilterColumns[]={"userId","orgId","salt","_get","_post","_put","_delete",
                                            "_head","_options","userResourceId","orgResourceId"};
    #define cmeRegisterSecureDBFree() \
        { \
            cmeFree(currentDBName); \
            cmeFree(sqlQuery); \
            cmeFree(partId); \
            cmeFree(totalParts); \
            cmeFree(lastModified); \
            cmeFree(columnId); \
            cmeFree(documentIdLookup); \
            cmeFree(storageIdLookup); \
            cmeFree(orgResourceIdLookup); \
            cmeFree(hexStrSalt); \
            cmeFree(currentProtectedData); \
            cmeFree(currentDataMAC); \
            if (currentMACProtectedSaltedData) \
            { \
                for (cont=0;cont<numDocumentDBProtectedCols;cont++) \
                { \
                    cmeFree(currentMACProtectedSaltedData[cont]); \
                } \
                cmeFree(currentMACProtectedSaltedData); \
            } \
            if (sqlTable) \
            { \
                cmeMemTableFinal(sqlTable); \
            } \
            if (currentDB) \
            { \
                cmeDBClose(currentDB); \
                currentDB=NULL; \
            } \
            if (saveDB) \
            { \
                cmeDBClose(saveDB); \
                saveDB=NULL; \
            } \
        } //Local free() macro

    currentMACProtectedSaltedData=(unsigned char **)malloc((sizeof(unsigned char *))*numDocumentDBProtectedCols);
    for (cont=0;cont<numDocumentDBProtectedCols;cont++) //Initialize pointers.
    {
        currentMACProtectedSaltedData[cont]=NULL;
    }
    cmeStrConstrAppend(&currentDBName,"%s%s",cmeDefaultFilePath,dbFName);
    result=cmeDBOpen(currentDBName,&currentDB);
    if (result) //Error
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), cmeDBOpen() failed "
                "with Engine Admin. DB file: %s!\n",currentDBName);
#endif
        cmeRegisterSecureDBFree();
        return(1);
    }
    result=cmeEnsureResourcesDBDocumentLookups(currentDB);
    if (result)
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeRegisterSecureDB(), cmeEnsureResourcesDBDocumentLookups() failed "
                "with Engine Admin. DB file: %s!\n",currentDBName);
#endif
        cmeRegisterSecureDBFree();
        return(1);
    }
    //Register rows
    {
        cmeStrConstrAppend(&totalParts,"%d",numSQLDBparts); //Set text variable with total number of parts (i.e. column fragments)
        timeStamp=time(NULL);
        cmeStrConstrAppend(&lastModified,"%ld",timeStamp);  //Set text of current timestamp (unix time_t format).
        for (cont=0; cont<numSQLDBfNames; cont++) //process column values and insert them into ResourcesDB
        {
            cmeFree(hexStrSalt);
            if (SQLDBfSalts) //Salts were provided (e.g. for raw files), so use them
            {
                cmeStrConstrAppend((char **)&hexStrSalt,"%s",SQLDBfSalts[cont]); //Use corresponding salt.
            }
            else //Otherwise, generate own salt for current SQLDBfName.
            {
                cmeGetRndSaltAnySize((char **)&hexStrSalt,cmeDefaultSecureDBSaltLen);
            }
            cmeFree(columnId);
            cmeStrConstrAppend(&columnId,"%d",(cont%(numSQLDBfNames/numSQLDBparts))+1);
            cmeFree(partId);
            cmeStrConstrAppend(&partId,"%d",(cont/(numSQLDBfNames/numSQLDBparts))+1);
            //Encrypt with salt each column; then generate its MAC and finally concatenate MAC+EncryptedSaltedValue in currentMACProtectedSaltedData[]:
            cmeProtectDBSaltedValue(userId,&currentProtectedData,cmeDefaultEncAlg,(char **)&hexStrSalt,orgKey,&written);            //userId.
            cmeHMACByteString((const unsigned char *)currentProtectedData,(unsigned char **)&currentDataMAC,written,
                              &written2,cmeDefaultMACAlg,(char **)&hexStrSalt,orgKey);
            cmeStrConstrAppend((char **)&currentMACProtectedSaltedData[0],"%s%s",currentDataMAC,currentProtectedData);
            cmeFree(currentDataMAC);
            cmeFree(currentProtectedData);
            cmeProtectDBSaltedValue(orgId,&currentProtectedData,cmeDefaultEncAlg,(char **)&hexStrSalt,orgKey,&written);             //orgId.
            cmeHMACByteString((const unsigned char *)currentProtectedData,(unsigned char **)&currentDataMAC,written,
                              &written2,cmeDefaultMACAlg,(char **)&hexStrSalt,orgKey);
            cmeStrConstrAppend((char **)&currentMACProtectedSaltedData[1],"%s%s",currentDataMAC,currentProtectedData);
            cmeFree(currentDataMAC);
            cmeFree(currentProtectedData);
            cmeProtectDBSaltedValue(resourceInfo,&currentProtectedData,cmeDefaultEncAlg,(char **)&hexStrSalt,orgKey,&written);      //resourceInfo.
            cmeHMACByteString((const unsigned char *)currentProtectedData,(unsigned char **)&currentDataMAC,written,
                              &written2,cmeDefaultMACAlg,(char **)&hexStrSalt,orgKey);
            cmeStrConstrAppend((char **)&currentMACProtectedSaltedData[2],"%s%s",currentDataMAC,currentProtectedData);
            cmeFree(currentDataMAC);
            cmeFree(currentProtectedData);
            cmeProtectDBSaltedValue(type,&currentProtectedData,cmeDefaultEncAlg,(char **)&hexStrSalt,orgKey,&written);              //type.
            cmeHMACByteString((const unsigned char *)currentProtectedData,(unsigned char **)&currentDataMAC,written,
                              &written2,cmeDefaultMACAlg,(char **)&hexStrSalt,orgKey);
            cmeStrConstrAppend((char **)&currentMACProtectedSaltedData[3],"%s%s",currentDataMAC,currentProtectedData);
            cmeFree(currentDataMAC);
            cmeFree(currentProtectedData);
            cmeProtectDBSaltedValue(documentId,&currentProtectedData,cmeDefaultEncAlg,(char **)&hexStrSalt,orgKey,&written);        //documentId.
            cmeHMACByteString((const unsigned char *)currentProtectedData,(unsigned char **)&currentDataMAC,written,
                              &written2,cmeDefaultMACAlg,(char **)&hexStrSalt,orgKey);
            cmeStrConstrAppend((char **)&currentMACProtectedSaltedData[4],"%s%s",currentDataMAC,currentProtectedData);
            cmeFree(currentDataMAC);
            cmeFree(currentProtectedData);
            cmeProtectDBSaltedValue(storageId,&currentProtectedData,cmeDefaultEncAlg,(char **)&hexStrSalt,orgKey,&written);         //storageId.
            cmeHMACByteString((const unsigned char *)currentProtectedData,(unsigned char **)&currentDataMAC,written,
                              &written2,cmeDefaultMACAlg,(char **)&hexStrSalt,orgKey);
            cmeStrConstrAppend((char **)&currentMACProtectedSaltedData[5],"%s%s",currentDataMAC,currentProtectedData);
            cmeFree(currentDataMAC);
            cmeFree(currentProtectedData);
            cmeProtectDBSaltedValue(orgResourceId,&currentProtectedData,cmeDefaultEncAlg,(char **)&hexStrSalt,orgKey,&written);     //orgResourceId.
            cmeHMACByteString((const unsigned char *)currentProtectedData,(unsigned char **)&currentDataMAC,written,
                              &written2,cmeDefaultMACAlg,(char **)&hexStrSalt,orgKey);
            cmeStrConstrAppend((char **)&currentMACProtectedSaltedData[6],"%s%s",currentDataMAC,currentProtectedData);
            cmeFree(currentDataMAC);
            cmeFree(currentProtectedData);
            cmeProtectDBSaltedValue(lastModified,&currentProtectedData,cmeDefaultEncAlg,(char **)&hexStrSalt,orgKey,&written);      //lastModified.
            cmeHMACByteString((const unsigned char *)currentProtectedData,(unsigned char **)&currentDataMAC,written,
                              &written2,cmeDefaultMACAlg,(char **)&hexStrSalt,orgKey);
            cmeStrConstrAppend((char **)&currentMACProtectedSaltedData[7],"%s%s",currentDataMAC,currentProtectedData);
            cmeFree(currentDataMAC);
            cmeFree(currentProtectedData);
            cmeProtectDBSaltedValue(columnId,&currentProtectedData,cmeDefaultEncAlg,(char **)&hexStrSalt,orgKey,&written);          //columnId.
            cmeHMACByteString((const unsigned char *)currentProtectedData,(unsigned char **)&currentDataMAC,written,
                              &written2,cmeDefaultMACAlg,(char **)&hexStrSalt,orgKey);
            cmeStrConstrAppend((char **)&currentMACProtectedSaltedData[8],"%s%s",currentDataMAC,currentProtectedData);
            cmeFree(currentDataMAC);
            cmeFree(currentProtectedData);
            cmeProtectDBSaltedValue(totalParts,&currentProtectedData,cmeDefaultEncAlg,(char **)&hexStrSalt,orgKey,&written);        //totalParts.
            cmeHMACByteString((const unsigned char *)currentProtectedData,(unsigned char **)&currentDataMAC,written,
                              &written2,cmeDefaultMACAlg,(char **)&hexStrSalt,orgKey);
            cmeStrConstrAppend((char **)&currentMACProtectedSaltedData[9],"%s%s",currentDataMAC,currentProtectedData);
            cmeFree(currentDataMAC);
            cmeFree(currentProtectedData);
            cmeProtectDBSaltedValue(SQLDBfNames[cont],&currentProtectedData,cmeDefaultEncAlg,(char **)&hexStrSalt,orgKey,&written);     //columnFile.
            cmeHMACByteString((const unsigned char *)currentProtectedData,(unsigned char **)&currentDataMAC,written,
                              &written2,cmeDefaultMACAlg,(char **)&hexStrSalt,orgKey);
            cmeStrConstrAppend((char **)&currentMACProtectedSaltedData[10],"%s%s",currentDataMAC,currentProtectedData);
            cmeFree(currentDataMAC);
            cmeFree(currentProtectedData);
            cmeProtectDBSaltedValue(SQLDBpartMAC[cont],&currentProtectedData,cmeDefaultEncAlg,(char **)&hexStrSalt,orgKey,&written);    //partMAC.
            cmeHMACByteString((const unsigned char *)currentProtectedData,(unsigned char **)&currentDataMAC,written,
                              &written2,cmeDefaultMACAlg,(char **)&hexStrSalt,orgKey);
            cmeStrConstrAppend((char **)&currentMACProtectedSaltedData[11],"%s%s",currentDataMAC,currentProtectedData);
            cmeFree(currentDataMAC);
            cmeFree(currentProtectedData);
            cmeProtectDBSaltedValue(partId,&currentProtectedData,cmeDefaultEncAlg,(char **)&hexStrSalt,orgKey,&written);            //partId.
            cmeHMACByteString((const unsigned char *)currentProtectedData,(unsigned char **)&currentDataMAC,written,
                              &written2,cmeDefaultMACAlg,(char **)&hexStrSalt,orgKey);
            cmeStrConstrAppend((char **)&currentMACProtectedSaltedData[12],"%s%s",currentDataMAC,currentProtectedData);
            cmeFree(currentDataMAC);
            cmeFree(currentProtectedData);
            cmeFree(documentIdLookup);
            cmeFree(storageIdLookup);
            cmeFree(orgResourceIdLookup);
            if (cmeGetProtectDBLookupValue(cmeIDDResourcesDBDocuments_documentId_name,documentId,orgKey,&documentIdLookup) ||
                cmeGetProtectDBLookupValue(cmeIDDResourcesDBDocuments_storageId_name,storageId,orgKey,&storageIdLookup) ||
                cmeGetProtectDBLookupValue(cmeIDDResourcesDBDocuments_orgResourceId_name,orgResourceId,orgKey,&orgResourceIdLookup))
            {
#ifdef ERROR_LOG
                fprintf(stderr,"CaumeDSE Error: cmeRegisterSecureDB(), cmeGetProtectDBLookupValue() Error, can't "
                        "compute document lookup values!\n");
#endif
                cmeRegisterSecureDBFree();
                return(2);
            }
            // Insert row in database:
            cmeStrConstrAppend(&sqlQuery,"BEGIN TRANSACTION; " //Parameters sanitized by protection (Encryption+B64 conversion).
                                "INSERT INTO documents (id, userId, orgId, salt, resourceInfo,"
                                " columnFile, type, documentId, storageId, orgResourceId, partMAC,"
                                " totalParts, partId, lastModified, columnId,"
                                " documentIdLookup, storageIdLookup, orgResourceIdLookup)"
                                "VALUES (NULL,'%s','%s','%s','%s','%s','%s','%s','%s','%s','%s','%s','%s','%s','%s','%s','%s','%s');"
                                "COMMIT;",currentMACProtectedSaltedData[0],currentMACProtectedSaltedData[1],hexStrSalt,
                                currentMACProtectedSaltedData[2],currentMACProtectedSaltedData[10],currentMACProtectedSaltedData[3],
                                currentMACProtectedSaltedData[4],currentMACProtectedSaltedData[5],currentMACProtectedSaltedData[6],
                                currentMACProtectedSaltedData[11],currentMACProtectedSaltedData[9],currentMACProtectedSaltedData[12],
                                currentMACProtectedSaltedData[7],currentMACProtectedSaltedData[8],
                                documentIdLookup,storageIdLookup,orgResourceIdLookup);
            if (cmeSQLRows(currentDB,sqlQuery,NULL,NULL)) //insert row.
            {
#ifdef ERROR_LOG
                fprintf(stderr,"CaumeDSE Error: cmeRegisterSecureDB(), cmeSQLRows() Error, can't "
                        "insert row in DB file %s!\n",currentDBName);
#endif
                cmeRegisterSecureDBFree();
                return(2);
            }
            cmeFree(sqlQuery);
            for (cont2=0;cont2<numDocumentDBProtectedCols;cont2++) //Clear protected values placeholders for next iteration.
            {
                cmeFree(currentMACProtectedSaltedData[cont2]);
            }
        }
    }
    result=cmeMemDBCreateOpen(&saveDB);
    if (result) //Error
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeSetupEngineAdminDBs(), cmeDBCreateOpen() failed "
                "with Engine Admin. DB file: %s!\n",currentDBName);
#endif
        cmeRegisterSecureDBFree();
        return(3);
    }
    //Shuffle encrypted registers in document table after this insertion (we will copy the other tables as well):
    //Process (copy+shuffle) table documents:
    result=cmeMemTable(currentDB, //cmeMemTable uses sqlite3_prepare_v2 which returns column names even for empty tables.
                       "SELECT userId, orgId, salt, resourceInfo, columnFile, type, documentId, storageId,"
                       " orgResourceId, partMAC, totalParts, partId, lastModified, columnId,"
                       " documentIdLookup, storageIdLookup, orgResourceIdLookup FROM documents;",
                       &sqlTable,&numRows,&numColumns); //We need to skip id, as it will be inserted by cmeMemTableToMemDB()
    if (result) //Error
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeRegisterSecureDB(), cmeMemTable() Error, can't "
                "'select * from documents' in ResourcesDB: %s!\n",currentDBName);
#endif
        cmeRegisterSecureDBFree();
        return(4);
    }
    else //Call Shuffling algorithm; ignore first row (headers); first column (id) has already been ignored in SELECT FROM documents.
    {
        cmeMemTableShuffle(sqlTable,numRows,numColumns,1,0);
    }
    result=cmeMemTableToMemDB(saveDB,(const char **)sqlTable,numRows,numColumns,"documents");
    cmeMemTableFinal(sqlTable);
    sqlTable=NULL;
    //Process (copy) table users:
    result=cmeMemTable(currentDB,"SELECT userId, orgId, salt, resourceInfo, certificate, publicKey,"
                       "userResourceId, basicAuthPwdHash, oauthConsumerKey, oauthConsumerSecret, orgResourceId FROM users;",
                       &sqlTable,&numRows,&numColumns); //We need to skip id, as it will be inserted by cmeMemTableToMemDB()
    if (result) //Error
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeRegisterSecureDB(), cmeMemTable() Error, can't "
                "'select * from users' in ResourcesDB: %s!\n",currentDBName);
#endif
        cmeRegisterSecureDBFree();
        return(5);
    }
    result=cmeMemTableToMemDB(saveDB,(const char **)sqlTable,numRows,numColumns,"users");
    cmeMemTableFinal(sqlTable);
    sqlTable=NULL;
    //Process (copy) table organizations:
    result=cmeMemTable(currentDB,"SELECT userId, orgId, salt, resourceInfo, certificate,"
                       "publicKey, orgResourceId FROM organizations;",
                       &sqlTable,&numRows,&numColumns); //We need to skip id, as it will be inserted by cmeMemTableToMemDB()
    if (result) //Error
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeRegisterSecureDB(), cmeMemTable() Error, can't "
                "'select * from organizations' in ResourcesDB: %s!\n",currentDBName);
#endif
        cmeRegisterSecureDBFree();
        return(6);
    }
    result=cmeMemTableToMemDB(saveDB,(const char **)sqlTable,numRows,numColumns,"organizations");
    cmeMemTableFinal(sqlTable);
    sqlTable=NULL;
    //Process (copy) table storage:
    result=cmeMemTable(currentDB,"SELECT userId, orgId, salt, resourceInfo, location, type, storageId, "
                       "accessPath, accessUser, accessPassword, orgResourceId FROM storage;",
                       &sqlTable,&numRows,&numColumns); //We need to skip id, as it will be inserted by cmeMemTableToMemDB()
    if (result) //Error
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeRegisterSecureDB(), cmeMemTable() Error, can't "
                "'select * from storage' in ResourcesDB: %s!\n",currentDBName);
#endif
        cmeRegisterSecureDBFree();
        return(7);
    }
    result=cmeMemTableToMemDB(saveDB,(const char **)sqlTable,numRows,numColumns,"storage");
    cmeMemTableFinal(sqlTable);
    sqlTable=NULL;
    //Process (copy) table filterWhitelist:
    result=cmeMemTable(currentDB,"SELECT userId, orgId, salt, _get, _post, _put, _delete, _head, "
                       "_options, userResourceId, orgResourceId FROM filterWhitelist;",
                       &sqlTable,&numRows,&numColumns); //We need to skip id, as it will be inserted by cmeMemTableToMemDB()
    if (result) //Error
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeRegisterSecureDB(), cmeMemTable() Error, can't "
                "'select * from filterWhitelist' in ResourcesDB: %s!\n",currentDBName);
#endif
        cmeRegisterSecureDBFree();
        return(8);
    }
    if (numColumns)
    {
        result=cmeMemTableToMemDB(saveDB,(const char **)sqlTable,numRows,numColumns,"filterWhitelist");
    }
    else
    {
        result=cmeMemTableToMemDB(saveDB,resourcesDBFilterColumns,0,11,"filterWhitelist");
    }
    cmeMemTableFinal(sqlTable);
    sqlTable=NULL;
    //Process (copy) table filterBlacklist:
    result=cmeMemTable(currentDB,"SELECT userId, orgId, salt, _get, _post, _put, _delete, _head, "
                       "_options, userResourceId, orgResourceId FROM filterBlacklist;",
                       &sqlTable,&numRows,&numColumns); //We need to skip id, as it will be inserted by cmeMemTableToMemDB()
    if (result) //Error
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeRegisterSecureDB(), cmeMemTable() Error, can't "
                "'select * from filterBlacklist' in ResourcesDB: %s!\n",currentDBName);
#endif
        cmeRegisterSecureDBFree();
        return(9);
    }
    if (numColumns)
    {
        result=cmeMemTableToMemDB(saveDB,(const char **)sqlTable,numRows,numColumns,"filterBlacklist");
    }
    else
    {
        result=cmeMemTableToMemDB(saveDB,resourcesDBFilterColumns,0,11,"filterBlacklist");
    }
    cmeMemTableFinal(sqlTable);
    sqlTable=NULL;
    //Save new ResourcesDB file and end:
    cmeMemDBLoadOrSave(saveDB,currentDBName,1);
    cmeRegisterSecureDBFree();
    return(0);
}

int cmeWebServiceSetup (unsigned short port, int useSSL, const char *sslKeyFile, const char *sslCertFile, const char *caCertFile,
                        unsigned int numThreads)
{
    int result;
    int daemonErrno=0;
    int stopHandlersInstalled=0;
    unsigned int nThreads = numThreads ? numThreads : (unsigned int)cmeDefaultMaxThreads;
    unsigned int connectionLimit = nThreads*4;
    struct sigaction oldIntAction;
    struct sigaction oldTermAction;
    struct MHD_Daemon *webServiceDaemon=NULL;
    char *key_pem=NULL;
    char *cert_pem=NULL;
    char *ca_pem=NULL;
    #define cmeWebServiceSetupFree() \
        { \
            if (webServiceDaemon) \
            { \
                MHD_stop_daemon (webServiceDaemon); \
                webServiceDaemon=NULL; \
            } \
            if (stopHandlersInstalled) \
            { \
                cmeWebServiceRestoreStopHandler(&oldIntAction,&oldTermAction); \
                stopHandlersInstalled=0; \
            } \
            cmeFree(key_pem); \
            cmeFree(cert_pem); \
            cmeFree(ca_pem); \
        } //Local free() macro.

    cmeHTTPSStorageInit();
    if (useSSL) //HTTPS
    {
        result=cmeLoadRequiredWebServiceFile(&key_pem,sslKeyFile,"HTTPS private key");
        if (!result)
        {
            result=cmeLoadRequiredWebServiceFile(&cert_pem,sslCertFile,"HTTPS certificate");
        }
        if (!result)
        {
            result=cmeLoadRequiredWebServiceFile(&ca_pem,caCertFile,"HTTPS CA certificate");
        }
        if (result)
        {
            cmeWebServiceSetupFree();
            return (1);
        }
        errno=0;
        webServiceDaemon = MHD_start_daemon(MHD_USE_INTERNAL_POLLING_THREAD | MHD_USE_SSL,
                                            port,NULL,NULL,
                                            (MHD_AccessHandlerCallback)&cmeWebServiceAnswerConnection,NULL,
                                            MHD_OPTION_NOTIFY_COMPLETED,&cmeWebServiceRequestCompleted,NULL,
                                            MHD_OPTION_THREAD_POOL_SIZE,nThreads,
                                            MHD_OPTION_CONNECTION_LIMIT,connectionLimit,
                                            MHD_OPTION_HTTPS_MEM_KEY,key_pem,
                                            MHD_OPTION_HTTPS_MEM_CERT,cert_pem,
                                            MHD_OPTION_HTTPS_MEM_TRUST,ca_pem,    //root CA certificate = engine certificate; CA certifies organization, and organization certifies user.
                                            MHD_OPTION_END);
        daemonErrno=errno;

        if (NULL == webServiceDaemon) //Error
        {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeWebServiceSetup(), Error, can't "
                "start HTTPS server on port %d. Cert path: %s. Key path: %s. "
                "CA path: %s. Flags: MHD_USE_INTERNAL_POLLING_THREAD|MHD_USE_SSL. "
                "threads=%u connectionLimit=%u errno=%d (%s).\n",
                port,sslCertFile,sslKeyFile,caCertFile,nThreads,connectionLimit,
                daemonErrno,strerror(daemonErrno));
#endif
            cmeWebServiceSetupFree();
            return (2);
        }
    }
    else  //HTTP
    {
        errno=0;
        webServiceDaemon = MHD_start_daemon(MHD_USE_INTERNAL_POLLING_THREAD,
                                            port, NULL, NULL,
                                            (MHD_AccessHandlerCallback)&cmeWebServiceAnswerConnection,NULL,
                                            MHD_OPTION_NOTIFY_COMPLETED,&cmeWebServiceRequestCompleted,NULL,
                                            MHD_OPTION_THREAD_POOL_SIZE,nThreads,
                                            MHD_OPTION_CONNECTION_LIMIT,connectionLimit,
                                            MHD_OPTION_END);
        daemonErrno=errno;
        if (NULL == webServiceDaemon)
        {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeWebServiceSetup(), Error, can't "
                "start HTTP server on port %d. Flags: MHD_USE_INTERNAL_POLLING_THREAD. "
                "threads=%u connectionLimit=%u errno=%d (%s).\n",
                port,nThreads,connectionLimit,daemonErrno,strerror(daemonErrno));
#endif
            cmeWebServiceSetupFree();
            return (3);
        }
    }
    cmeWebServiceStopRequested=0;
#ifdef DEBUG
    fprintf(stdout,"CaumeDSE Debug: cmeWebServiceSetup(), auth profile: tlsAuthentication=%s httpTlsAuthBypass=%s build=DEBUG.\n",
            cmeUseTLSAuthentication ? "enabled" : "disabled",
            cmeBypassTLSAuthenticationInHTTP ? "enabled" : "disabled");
    if ((!useSSL)&&(cmeUseTLSAuthentication)&&(cmeBypassTLSAuthenticationInHTTP))
    {
        fprintf(stdout,"CaumeDSE Debug: cmeWebServiceSetup(), WARNING: HTTP TLS authentication bypass active for DEBUG/test profile only.\n");
    }
    fprintf(stdout,"CaumeDSE Debug: cmeWebServiceSetup(), %s server started on port %d.\n",
            useSSL ? "HTTPS" : "HTTP",port);
#endif
    if (cmeWebServiceInstallStopHandler(&oldIntAction,&oldTermAction))
    {
        cmeWebServiceSetupFree();
        return(4);
    }
    stopHandlersInstalled=1;
    cmeWebServiceWaitForStop();
#ifdef DEBUG
    fprintf(stdout,"CaumeDSE Debug: cmeWebServiceSetup(), %s server stopped on port %d.\n",
            useSSL ? "HTTPS" : "HTTP",port);
#endif
    cmeWebServiceSetupFree();
    return(0);
}

int cmeWebServiceInitAdminSetup (const char *orgKey)
{   //IDD version 1.0.21
    int cont,cont2,result;
    int numResultRegisterCols=0;
    int numResultRegisters=0;
    const int numTables=20;                                             //Constant: number of tables in DB
    const int numColumns=cmeIDDRolesDBAnyTableNumCols-2;                  //Constant: number of columns in table, ignoring id & salt
    const char *tableNames[20]={"documents","users","roleTables","parserScripts","outputDocuments","content",
                                "contentRows","contentColumns","dbNames","dbTables","tableRows","tableColumns",
                                "organizations","storage","documentTypes","engineCommands","transactions","meta",
                                "filterWhitelist","filterBlacklist"}; //Note: also    const char *tableNames[]=...
    const char *columnNamesToMatch[2]={cmeIDDRolesDBAnyTable_userResourceId_name,cmeIDDRolesDBAnyTable_orgResourceId_name};
    const char *columnNames[10]={cmeIDDRolesDBAnyTable__get_name,cmeIDDRolesDBAnyTable__post_name,
                                 cmeIDDRolesDBAnyTable__put_name,cmeIDDRolesDBAnyTable__delete_name,
                                 cmeIDDRolesDBAnyTable__head_name,cmeIDDRolesDBAnyTable__options_name,
                                 cmeIDDRolesDBAnyTable_userResourceId_name,cmeIDDRolesDBAnyTable_orgResourceId_name,
                                 cmeIDDanydb_userId_name,cmeIDDanydb_orgId_name};
    char *columnValues[10]={"1","1","1","1","1","1",NULL,NULL,NULL,NULL};
    char *columnValuesFWL[10]={".*",".*",".*",".*",".*",".*",NULL,NULL,NULL,NULL};
    char *columnValuesFBL[10]={"","","","","","",NULL,NULL,NULL,NULL};
    char *columnValuesToMatch[2]={NULL,NULL};
    sqlite3 *pDB=NULL;
    char *dbFilePath=NULL;
    char **resultRegisterCols=NULL;
    #define cmeWebServiceInitAdminSetupFree() \
        { \
            cmeFree(dbFilePath); \
            if (pDB) \
            { \
                cmeDBClose(pDB); \
                pDB=NULL; \
            } \
            if (resultRegisterCols) \
            { \
               for (cont=0; cont<numResultRegisterCols*(numResultRegisters+1);cont++) \
               { \
                   cmeFree(resultRegisterCols[cont]); \
               } \
               cmeFree(resultRegisterCols); \
            } \
            for (cont=6;cont<10;cont++) \
            { \
                cmeFree(columnValues[cont]); \
                cmeFree(columnValuesFWL[cont]); \
                cmeFree(columnValuesFBL[cont]); \
            } \
            for (cont=0;cont<2;cont++) \
            { \
                cmeFree(columnValuesToMatch[cont]); \
            } \
        } //Local free() macro.

    cmeStrConstrAppend(&(columnValues[6]),"%s",cmeAdminDefaultUserId);
    cmeStrConstrAppend(&(columnValues[7]),"%s",cmeAdminDefaultOrgId);
    cmeStrConstrAppend(&(columnValues[8]),"%s",cmeAdminDefaultUserId);
    cmeStrConstrAppend(&(columnValues[9]),"%s",cmeAdminDefaultOrgId);
    cmeStrConstrAppend(&(columnValuesFWL[6]),"%s",cmeAdminDefaultUserId);  //Filter Whitelist values
    cmeStrConstrAppend(&(columnValuesFWL[7]),"%s",cmeAdminDefaultOrgId);
    cmeStrConstrAppend(&(columnValuesFWL[8]),"%s",cmeAdminDefaultUserId);
    cmeStrConstrAppend(&(columnValuesFWL[9]),"%s",cmeAdminDefaultOrgId);
    cmeStrConstrAppend(&(columnValuesFBL[6]),"%s",cmeAdminDefaultUserId);  //Filter Blacklist values
    cmeStrConstrAppend(&(columnValuesFBL[7]),"%s",cmeAdminDefaultOrgId);
    cmeStrConstrAppend(&(columnValuesFBL[8]),"%s",cmeAdminDefaultUserId);
    cmeStrConstrAppend(&(columnValuesFBL[9]),"%s",cmeAdminDefaultOrgId);
    cmeStrConstrAppend(&(columnValuesToMatch[0]),"%s",cmeAdminDefaultUserId);
    cmeStrConstrAppend(&(columnValuesToMatch[1]),"%s",cmeAdminDefaultOrgId);
    cmeStrConstrAppend(&dbFilePath,"%s%s",cmeDefaultFilePath,cmeDefaultRolesDBName);
    result=cmeDBOpen(dbFilePath,&pDB);
    if (result) //Error
    {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeWebServiceInitAdminSetup(), can't open RolesDB!"
                    " File: '%s'!\n",dbFilePath);
#endif
                cmeWebServiceInitAdminSetupFree();
                return(1);
    }
    for (cont=0;cont<numTables;cont++) //No error -> process all tableNames in RolesDB
    {
        if (resultRegisterCols)
        {
            for (cont2=0;cont2<numResultRegisterCols*(numResultRegisters+1);cont2++)
                cmeFree(resultRegisterCols[cont2]);
            cmeFree(resultRegisterCols);
        }
        result=cmeGetUnprotectDBRegisters(pDB,tableNames[cont],columnNamesToMatch,(const char **)columnValuesToMatch,
                                          2,&resultRegisterCols,&numResultRegisterCols,&numResultRegisters,orgKey); //Check if role doesn't exist.
        if(numResultRegisters>0) //Role is already in DB -> Warning
        {
#ifdef DEBUG
            fprintf(stderr,"CaumeDSE Debug: cmeWebServiceInitAdminSetup(), Warning, role already exists!"
                    " User: '%s', Organization: '%s', TableName: '%s'!\n",cmeAdminDefaultUserId,cmeAdminDefaultOrgId,tableNames[cont]);
#endif
        }
        else
        { //Add role to DB
            if (strcmp(tableNames[cont],"filterWhitelist")==0) //Process filterWhitelist
            {
                result=cmePostProtectDBRegister(pDB,tableNames[cont],columnNames,(const char **)columnValuesFWL,
                                                numColumns,orgKey);
            }
            else if (strcmp(tableNames[cont],"filterBlacklist")==0) //Process filterWhitelist
            {
                result=cmePostProtectDBRegister(pDB,tableNames[cont],columnNames,(const char **)columnValuesFBL,
                                                numColumns,orgKey);
            }
            else //Process all other tables
            {
                result=cmePostProtectDBRegister(pDB,tableNames[cont],columnNames,(const char **)columnValues,
                                                numColumns,orgKey);
            }
            if (result) //Error
            {
#ifdef ERROR_LOG
                fprintf(stderr,"CaumeDSE Error: cmeWebServiceInitAdminSetup(), Error, Can't create new role!"
                        " User: '%s', Organization: '%s', TableName: '%s'.\n",cmeAdminDefaultUserId,cmeAdminDefaultOrgId,tableNames[cont]);
#endif
                cmeWebServiceInitAdminSetupFree();
                return(2);
            }
            else //Ok
            {
#ifdef DEBUG
                fprintf(stdout,"CaumeDSE Debug: cmeWebServiceInitAdminSetup(), POST of new role successful."
                        " User: '%s', Organization: '%s', TableName: '%s'.\n",cmeAdminDefaultUserId,cmeAdminDefaultOrgId,tableNames[cont]);
#endif
            }
        }
    }
    cmeWebServiceInitAdminSetupFree();
    return(0);
}

int cmeWebServiceCheckPermissions (const char *method, const char *url, const char **urlElements, const int numUrlElements,
                                   char **responseText, int *responseCode, const char *userId, const char *orgId, const char *orgKey)
{// IDD ver. 1.0.21
    int result,cont,cont2;
    int numResultRegisterCols=0;
    int numResultRegisters=0;
    int numColumnValues=0;
    int numWhitelistConfigured=0;
    int numWhitelistMatches=0;
    int numBlacklistMatches=0;
    const int numValidRoleTables=20;     // # of roleTable names to be parsed.
    char *ptrStrChar=NULL;
    char *lcaseMethod=NULL;
    sqlite3 *pDB=NULL;
    char *dbFilePath=NULL;
    char **columnNames=NULL;
    char **columnValues=NULL;
    char *currentTableName=NULL;
    char **resultRegisterCols=NULL;
    const char *validRoleTableNames[20]={"documents","users","roleTables","parserScripts","outputDocuments","content",
                                         "contentRows","contentColumns","dbNames","dbTables","tableRows","tableColumns",
                                         "organizations","storage","documentTypes","engineCommands","transactions","meta",
                                         "filterWhitelist","filterBlacklist"};
    #define cmeWebServiceCheckPermissionsFree() \
        { \
            cmeFree(dbFilePath); \
            cmeFree(currentTableName); \
            cmeFree(lcaseMethod); \
            if (pDB) \
            { \
                cmeDBClose(pDB); \
                pDB=NULL; \
            } \
            if (numColumnValues) \
            { \
                for (cont=0;cont<numColumnValues;cont++) \
                { \
                    cmeFree(columnNames[cont]); \
                    cmeFree(columnValues[cont]); \
                } \
                cmeFree(columnNames); \
                cmeFree(columnValues); \
            } \
            if (numResultRegisterCols) \
            { \
                cmeWebServiceFreeResultRegisterCols(&resultRegisterCols,numResultRegisterCols,numResultRegisters); \
            } \
        } //Local free() macro.

    *responseCode=0;
    //Check that all resource classes listed in the URL are valid:
    for (cont=0; cont<numUrlElements; cont++) //Process all URL elements starting from level 0 (organizations, dbNames...). Note that Web site is not included in URL.
    {
        cmeFree(currentTableName);
        if (!(cont&1)) //Even #; means that the urlElement at this position is a classname that can be looked up used as a roleTableName.
        {
            cmeStrConstrAppend(&currentTableName,"%s",urlElements[cont]);
            result=1;
            for(cont2=0;cont2<numValidRoleTables;cont2++) //Verify that the roleTableName is valid
            {
                if (!strcmp(validRoleTableNames[cont2],currentTableName)) //Match!
                {
                    result=0;
                    break;
                }
            }
            if (result) //Error; tableName not found.
            {
                cmeStrConstrAppend(responseText,"<b>403 FORBIDDEN roleTableName %s not found!</b><br>"
                                   "METHOD: '%s' URL: '%s'."
                                   " Latest IDD version: <code>%s</code>",currentTableName,method,url,
                                   cmeInternalDBDefinitionsVersion);
#ifdef ERROR_LOG
                fprintf(stderr,"CaumeDSE Error: cmeWebServiceCheckPermissions(), Resource class '%s' "
                        "not found!. Method: '%s', URL: '%s'!\n",currentTableName,method,url);
#endif
                cmeWebServiceCheckPermissionsFree();
                *responseCode=403;
                return(1);
            }
        }
    }
    cmeFree(currentTableName);
    if (!((numUrlElements-1)&1)) //Even #; means that the urlElement at this position is a classname that can be looked up as a roleTableName.
    {
        cmeStrConstrAppend(&currentTableName,"%s",urlElements[numUrlElements-1]);
    }
    else //Odd #; means that we should use the previous position to use the corresponding classname as a roleTableName.
    {
        cmeStrConstrAppend(&currentTableName,"%s",urlElements[numUrlElements-2]);
    }
    cmeStrConstrAppend(&lcaseMethod,"%s",method);
    ptrStrChar=lcaseMethod;
    while (*ptrStrChar) //Convert to lowercase the method string to get an appropriate column.
    {
        *ptrStrChar=tolower(*ptrStrChar);
        ptrStrChar++;
    }
    ptrStrChar=NULL;
    //Reserve memory:
    columnNames=(char **)malloc(sizeof(char *)*3);
    columnValues=(char **)malloc(sizeof(char *)*3);
    for (cont=0;cont<3;cont++) //reset pointers. Needed by cmeStrConstrAppend().
    {
        columnNames[cont]=NULL;
        columnValues[cont]=NULL;
    }
    cmeStrConstrAppend(&(columnNames[0]),"_%s",lcaseMethod);
    cmeStrConstrAppend(&(columnValues[0]),"1");
    cmeStrConstrAppend(&(columnNames[1]),"userResourceId");
    cmeStrConstrAppend(&(columnValues[1]),"%s",userId);
    cmeStrConstrAppend(&(columnNames[2]),"orgResourceId");
    cmeStrConstrAppend(&(columnValues[2]),"%s",orgId);
    numColumnValues=3;
    cmeStrConstrAppend(&dbFilePath,"%s%s",cmeDefaultFilePath,cmeDefaultRolesDBName);
    result=cmeDBOpen(dbFilePath,&pDB);
    if (!result) //if OK
    {   //Verify that the user (userId+orgId) has permissions for the requested action (roleTable + method) with the current orgKey:
        result=cmeGetUnprotectDBRegisters(pDB,currentTableName,(const char **)columnNames,(const char **)columnValues,
                                          numColumnValues,&resultRegisterCols,&numResultRegisterCols,&numResultRegisters,orgKey);
        if (!result) //OK
        {
            if (numResultRegisters) // Found >0
            {
                if ((numUrlElements>=4)&&(!strcmp(urlElements[0],"organizations"))&&(!strcmp(urlElements[2],"users")))
                {
                    if (resultRegisterCols)
                    {
                        cmeWebServiceFreeResultRegisterCols(&resultRegisterCols,numResultRegisterCols,numResultRegisters);
                        numResultRegisterCols=0;
                        numResultRegisters=0;
                    }
                    if (pDB)
                    {
                        cmeDBClose(pDB);
                        pDB=NULL;
                    }
                    cmeFree(dbFilePath);
                    dbFilePath=NULL;
                    cmeStrConstrAppend(&dbFilePath,"%s%s",cmeDefaultFilePath,cmeDefaultResourcesDBName);
                    result=cmeDBOpen(dbFilePath,&pDB);
                    if (!result)
                    {
                        result=cmeWebServiceCountRegexFilterMatches(pDB,"filterBlacklist",columnNames[0],
                                                                    urlElements[1],urlElements[3],orgKey,
                                                                    NULL,&numBlacklistMatches);
                    }
                    if ((!result)&&(numBlacklistMatches))
                    {
                        cmeStrConstrAppend(responseText,"<b>403 FORBIDDEN request matches filterBlacklist.</b><br>"
                                           "METHOD: '%s' URL: '%s'."
                                           " Latest IDD version: <code>%s</code>",method,url,
                                           cmeInternalDBDefinitionsVersion);
                        *responseCode=403;
                        cmeWebServiceCheckPermissionsFree();
                        return(6);
                    }
                    if (!result)
                    {
                        result=cmeWebServiceCountRegexFilterMatches(pDB,"filterWhitelist",columnNames[0],
                                                                    urlElements[1],urlElements[3],orgKey,
                                                                    &numWhitelistConfigured,&numWhitelistMatches);
                    }
                    if (result)
                    {
                        cmeStrConstrAppend(responseText,"<b>500 ERROR Internal server error.</b><br>"
                                           "Internal server error number '%d'."
                                           "METHOD: '%s' URL: '%s'."
                                           " Latest IDD version: <code>%s</code>",result,method,url,
                                           cmeInternalDBDefinitionsVersion);
                        *responseCode=500;
                        cmeWebServiceCheckPermissionsFree();
                        return(4);
                    }
                    if ((numWhitelistConfigured)&&(!numWhitelistMatches))
                    {
                        cmeStrConstrAppend(responseText,"<b>403 FORBIDDEN request does not match filterWhitelist.</b><br>"
                                           "METHOD: '%s' URL: '%s'."
                                           " Latest IDD version: <code>%s</code>",method,url,
                                           cmeInternalDBDefinitionsVersion);
                        *responseCode=403;
                        cmeWebServiceCheckPermissionsFree();
                        return(5);
                    }
                }
                *responseCode=200;
#ifdef DEBUG
                fprintf(stdout,"CaumeDSE Debug: cmeWebServiceCheckPermissions(), Permissions validated successfully!");
#endif
                cmeWebServiceCheckPermissionsFree();
                return(0);
            }
            else //Found 0
            {
                cmeStrConstrAppend(responseText,"<b>403 FORBIDDEN user doesn't have permission to perform request!</b><br>"
                                   "METHOD: '%s' URL: '%s'."
                                   " Latest IDD version: <code>%s</code>",method,url,
                                   cmeInternalDBDefinitionsVersion);
#ifdef DEBUG
                fprintf(stdout,"CaumeDSE Debug: cmeWebServiceCheckPermissions(), Unauthorized; no roles records"
                    "found in roleTable: '%s' , Method: '%s', URL: '%s'!\n",currentTableName,method,url);
#endif
                *responseCode=403;
                cmeWebServiceCheckPermissionsFree();
                return(2);
            }
        }
        else //Error
        {

            cmeStrConstrAppend(responseText,"<b>500 ERROR Internal server error.</b><br>"
                               "Internal server error number '%d'."
                               "METHOD: '%s' URL: '%s'."
                                "%sLatest IDD version: <code>%s</code>",result,method,url,cmeWSMsgRoleTableOptions,
                                cmeInternalDBDefinitionsVersion);
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeWebServiceCheckPermissions(), Error in cmeGetUnprotectDBRegisters() '%d'."
                    " Method: '%s', URL: '%s', can't process table: %s !\n",result,method,url,currentTableName);
#endif
            cmeWebServiceCheckPermissionsFree();
            *responseCode=500;
            return(3);
        }
    }
    else //DB Error
    {
        cmeStrConstrAppend(responseText,"<b>500 ERROR Internal server error.</b><br>"
                           "Internal server error number '%d'."
                           "METHOD: '%s' URL: '%s'."
                            "%sLatest IDD version: <code>%s</code>",result,method,url,cmeWSMsgRoleTableOptions,
                            cmeInternalDBDefinitionsVersion);
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeWebServiceCheckPermissions(), Error, internal server error '%d'."
                " Method: '%s', URL: '%s', can't open dbfile: %s !\n",result,method,url,dbFilePath);
#endif
        cmeWebServiceCheckPermissionsFree();
        *responseCode=500;
        return(4);
    }
}

int cmeWebServiceInitOrgSetup (const char *orgKey)
{   //IDD version 1.0.21
    int cont,result;
    int numResultRegisterCols=0;
    int numResultRegisters=0;
    const int numColumns=cmeIDDResourcesDBOrganizationsNumCols-2;       //Constant: number of columns in table, ignoring id & salt
    const char *tableName=cmeIDDResourcesDBOrganizationsTableName;
    const char *columnNamesToMatch[1]={cmeIDDResourcesDBOrganizations_orgResourceId_name};
    const char *columnNames[6]={cmeIDDResourcesDBOrganizations_resourceInfo_name,
                                cmeIDDResourcesDBOrganizations_certificate_name,
                                cmeIDDResourcesDBOrganizations_publicKey_name,
                                cmeIDDResourcesDBOrganizations_orgResourceId_name,
                                cmeIDDanydb_userId_name,cmeIDDanydb_orgId_name};
    char *columnValues[6]={NULL,NULL,NULL,NULL,NULL,NULL};
    char *columnValuesToMatch[1]={NULL};
    sqlite3 *pDB=NULL;
    char *dbFilePath=NULL;
    char **resultRegisterCols=NULL;
    #define cmeWebServiceInitOrgSetupFree() \
        { \
            cmeFree(dbFilePath); \
            if (pDB) \
            { \
                cmeDBClose(pDB); \
                pDB=NULL; \
            } \
            if (resultRegisterCols) \
            { \
               for (cont=0; cont<numResultRegisterCols*(numResultRegisters+1);cont++) \
               { \
                   cmeFree(resultRegisterCols[cont]); \
               } \
               cmeFree(resultRegisterCols); \
            } \
            for (cont=0;cont<6;cont++) \
            { \
                cmeFree(columnValues[cont]); \
            } \
            for (cont=0;cont<1;cont++) \
            { \
                cmeFree(columnValuesToMatch[cont]); \
            } \
        } //Local free() macro.

    cmeStrConstrAppend(&(columnValues[0]),"Default DSE organization");
    cmeStrConstrAppend(&(columnValues[1]),"TBD");
    cmeStrConstrAppend(&(columnValues[2]),"TBD");
    cmeStrConstrAppend(&(columnValues[3]),"%s",cmeAdminDefaultOrgId);              //orgResourceId
    cmeStrConstrAppend(&(columnValues[4]),"%s",cmeAdminDefaultUserId);
    cmeStrConstrAppend(&(columnValues[5]),"%s",cmeAdminDefaultOrgId);              //orgId
    cmeStrConstrAppend(&(columnValuesToMatch[0]),"%s",cmeAdminDefaultOrgId);
    cmeStrConstrAppend(&dbFilePath,"%s%s",cmeDefaultFilePath,cmeDefaultResourcesDBName);
    result=cmeDBOpen(dbFilePath,&pDB);
    if (result) //Error
    {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeWebServiceInitOrgSetup(), can't open ResourcesDB!"
                    " File: '%s'!\n",dbFilePath);
#endif
                return(1);
    }
    result=cmeGetUnprotectDBRegisters(pDB,tableName,columnNamesToMatch,(const char **)columnValuesToMatch,1,
                                      &resultRegisterCols,&numResultRegisterCols,&numResultRegisters,orgKey); //Check if organization doesn't exist.
    if(numResultRegisters>0) //organization (with same orgKey) is already in DB -> Error
    {
#ifdef DEBUG
        fprintf(stderr,"CaumeDSE Debug: cmeWebServiceInitOrgSetup(), Error, organization already exists!"
                " User: '%s', Organization: '%s', TableName: '%s'!\n",cmeAdminDefaultUserId,cmeAdminDefaultOrgId,tableName);
#endif
    }
    else
    { //Add organization to DB
        result=cmePostProtectDBRegister(pDB,tableName,columnNames,(const char **)columnValues,numColumns,orgKey);
        if (result) //Error
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeWebServiceInitOrgSetup(), Error, Can't create new organization!"
                    " User: '%s', Organization: '%s', TableName: '%s'.\n",cmeAdminDefaultUserId,cmeAdminDefaultOrgId,tableName);
#endif
            cmeWebServiceInitOrgSetupFree();
            return(2);
        }
        else //Ok
        {
#ifdef DEBUG
            fprintf(stdout,"CaumeDSE Debug: cmeWebServiceInitOrgSetup(), POST of new organization successful."
                    " User: '%s', Organization: '%s', TableName: '%s'.\n",cmeAdminDefaultUserId,cmeAdminDefaultOrgId,tableName);
#endif
        }
    }
    cmeWebServiceInitOrgSetupFree();
    return(0);
}

int cmeWebServiceInitStorageSetup (const char *orgKey)
{   //IDD version 1.0.21
    int cont,result;
    int numResultRegisterCols=0;
    int numResultRegisters=0;
    const int numColumns=cmeIDDResourcesDBStorageNumCols-2;       //Constant: number of columns in table, ignoring id & salt
    const char *tableName=cmeIDDResourcesDBStorageTableName;
    const char *columnNamesToMatch[2]={cmeIDDResourcesDBStorage_storageId_name,cmeIDDResourcesDBStorage_orgResourceId_name};
    const char *columnNames[10]={cmeIDDResourcesDBStorage_resourceInfo_name,cmeIDDResourcesDBStorage_location_name,
                                 cmeIDDResourcesDBStorage_type_name,cmeIDDResourcesDBStorage_storageId_name,
                                 cmeIDDResourcesDBStorage_accessPath_name,cmeIDDResourcesDBStorage_accessUser_name,
                                 cmeIDDResourcesDBStorage_accessPassword_name,cmeIDDResourcesDBStorage_orgResourceId_name,
                                 cmeIDDanydb_userId_name,cmeIDDanydb_orgId_name};
    char *columnValues[10]={NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL};
    char *columnValuesToMatch[2]={NULL,NULL};
    sqlite3 *pDB=NULL;
    char *dbFilePath=NULL;
    char **resultRegisterCols=NULL;
    #define cmeWebServiceInitStorageSetupFree() \
        { \
            cmeFree(dbFilePath); \
            if (pDB) \
            { \
                cmeDBClose(pDB); \
                pDB=NULL; \
            } \
            if (resultRegisterCols) \
            { \
               for (cont=0; cont<numResultRegisterCols*(numResultRegisters+1);cont++) \
               { \
                   cmeFree(resultRegisterCols[cont]); \
               } \
               cmeFree(resultRegisterCols); \
            } \
            for (cont=0;cont<10;cont++) \
            { \
                cmeFree(columnValues[cont]); \
            } \
            for (cont=0;cont<2;cont++) \
            { \
                cmeFree(columnValuesToMatch[cont]); \
            } \
        } //Local free() macro.

    cmeStrConstrAppend(&(columnValues[0]),"Default DSE storage");
    cmeStrConstrAppend(&(columnValues[1]),"localhost");
    cmeStrConstrAppend(&(columnValues[2]),"local");
    cmeStrConstrAppend(&(columnValues[3]),"%s",cmeAdminDefaultStorageId);          //storageId
    cmeStrConstrAppend(&(columnValues[4]),"%s",cmeAdminDefaultStoragePath);
    cmeStrConstrAppend(&(columnValues[5]),"N/A");
    cmeStrConstrAppend(&(columnValues[6]),"N/A");
    cmeStrConstrAppend(&(columnValues[7]),"%s",cmeAdminDefaultOrgId);              //orgResourceId
    cmeStrConstrAppend(&(columnValues[8]),"%s",cmeAdminDefaultUserId);
    cmeStrConstrAppend(&(columnValues[9]),"%s",cmeAdminDefaultOrgId);              //orgId
    cmeStrConstrAppend(&(columnValuesToMatch[0]),"%s",cmeAdminDefaultStorageId);
    cmeStrConstrAppend(&(columnValuesToMatch[1]),"%s",cmeAdminDefaultOrgId);
    cmeStrConstrAppend(&dbFilePath,"%s%s",cmeDefaultFilePath,cmeDefaultResourcesDBName);
    result=cmeDBOpen(dbFilePath,&pDB);
    if (result) //Error
    {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeWebServiceInitStorageSetup(), can't open ResourcesDB!"
                    " File: '%s'!\n",dbFilePath);
#endif
                return(1);
    }
    result=cmeGetUnprotectDBRegisters(pDB,tableName,columnNamesToMatch,(const char **)columnValuesToMatch,2,
                                      &resultRegisterCols,&numResultRegisterCols,&numResultRegisters,orgKey); //Check if storage doesn't exist.
    if(numResultRegisters>0) //organization (with same orgKey) is already in DB -> Error
    {
#ifdef DEBUG
        fprintf(stderr,"CaumeDSE Debug: cmeWebServiceInitStorageSetup(), Error, storage already exists!"
                " User: '%s', Organization: '%s', Storage: '%s', TableName: '%s'!\n",cmeAdminDefaultUserId,cmeAdminDefaultOrgId,cmeAdminDefaultStorageId,tableName);
#endif
    }
    else
    { //Add organization to DB
        result=cmePostProtectDBRegister(pDB,tableName,columnNames,(const char **)columnValues,numColumns,orgKey);
        if (result) //Error
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeWebServiceInitStorageSetup(), Error, Can't create new storage!"
                    " User: '%s', Organization: '%s', Storage: '%s', TableName: '%s'!\n",cmeAdminDefaultUserId,cmeAdminDefaultOrgId,cmeAdminDefaultStorageId,tableName);
#endif
            cmeWebServiceInitStorageSetupFree();
            return(2);
        }
        else //Ok
        {
#ifdef DEBUG
            fprintf(stdout,"CaumeDSE Debug: cmeWebServiceInitStorageSetup(), POST of new storage successful."
                    " User: '%s', Organization: '%s', Storage: '%s', TableName: '%s'!\n",cmeAdminDefaultUserId,cmeAdminDefaultOrgId,cmeAdminDefaultStorageId,tableName);
#endif
        }
    }
    cmeWebServiceInitStorageSetupFree();
    return(0);
}

int cmeWebServiceInitAdminIdSetup (const char *orgKey)
{   //IDD version 1.0.21
    int cont,result;
    int numResultRegisterCols=0;
    int numResultRegisters=0;
    const int numColumns=cmeIDDResourcesDBUsersNumCols-2;       //Constant: number of columns in table, ignoring id & salt
    const char *tableName=cmeIDDResourcesDBUsersTableName;
    const char *columnNamesToMatch[2]={cmeIDDResourcesDBUsers_userResourceId_name,cmeIDDResourcesDBUsers_orgResourceId_name};
    const char *columnNames[10]={cmeIDDResourcesDBUsers_resourceInfo_name,cmeIDDResourcesDBUsers_certificate_name,
                                 cmeIDDResourcesDBUsers_publicKey_name,cmeIDDResourcesDBUsers_userResourceId_name,
                                 cmeIDDResourcesDBUsers_basicAuthPwdHash_name,cmeIDDResourcesDBUsers_oauthConsumerKey_name,
                                 cmeIDDResourcesDBUsers_oauthConsumerSecret_name,cmeIDDResourcesDBUsers_orgResourceId_name,
                                 cmeIDDanydb_userId_name,cmeIDDanydb_orgId_name};
    char *columnValues[10]={NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL};
    char *columnValuesToMatch[2]={NULL,NULL};
    sqlite3 *pDB=NULL;
    char *dbFilePath=NULL;
    char **resultRegisterCols=NULL;
    #define cmeWebServiceInitAdminIdSetupFree() \
        do { \
            cmeFree(dbFilePath); \
            if (pDB) \
            { \
                cmeDBClose(pDB); \
                pDB=NULL; \
            } \
            if (resultRegisterCols) \
            { \
               for (cont=0; cont<numResultRegisterCols*(numResultRegisters+1);cont++) \
               { \
                   cmeFree(resultRegisterCols[cont]); \
               } \
               cmeFree(resultRegisterCols); \
            } \
            for (cont=0;cont<10;cont++) \
            { \
                cmeFree(columnValues[cont]); \
            } \
            for (cont=0;cont<2;cont++) \
            { \
                cmeFree(columnValuesToMatch[cont]); \
            } \
        } while (0); //Local free() macro.

    cmeStrConstrAppend(&(columnValues[0]),"Default DSE administrator");
    cmeStrConstrAppend(&(columnValues[1]),"TBD");
    cmeStrConstrAppend(&(columnValues[2]),"TBD");
    cmeStrConstrAppend(&(columnValues[3]),"%s",cmeAdminDefaultUserId);          //userResourceId
    cmeStrConstrAppend(&(columnValues[4]),"TBD");
    cmeStrConstrAppend(&(columnValues[5]),"TBD");
    cmeStrConstrAppend(&(columnValues[6]),"TBD");
    cmeStrConstrAppend(&(columnValues[7]),"%s",cmeAdminDefaultOrgId);              //orgResourceId
    cmeStrConstrAppend(&(columnValues[8]),"%s",cmeAdminDefaultUserId);
    cmeStrConstrAppend(&(columnValues[9]),"%s",cmeAdminDefaultOrgId);              //orgId
    cmeStrConstrAppend(&(columnValuesToMatch[0]),"%s",cmeAdminDefaultUserId);
    cmeStrConstrAppend(&(columnValuesToMatch[1]),"%s",cmeAdminDefaultOrgId);
    cmeStrConstrAppend(&dbFilePath,"%s%s",cmeDefaultFilePath,cmeDefaultResourcesDBName);
    result=cmeDBOpen(dbFilePath,&pDB);
    if (result) //Error
    {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeWebServiceInitAdminIdSetup(), can't open ResourcesDB!"
                    " File: '%s'!\n",dbFilePath);
#endif
                return(1);
    }
    result=cmeGetUnprotectDBRegisters(pDB,tableName,columnNamesToMatch,(const char **)columnValuesToMatch,2,
                                      &resultRegisterCols,&numResultRegisterCols,&numResultRegisters,orgKey); //Check if user doesn't exist.
    if(numResultRegisters>0) //organization (with same orgKey) is already in DB -> Error
    {
#ifdef DEBUG
        fprintf(stderr,"CaumeDSE Debug: cmeWebServiceInitAdminIdSetup(), Error, user already exists!"
                " User: '%s', Organization: '%s', TableName: '%s'!\n",cmeAdminDefaultUserId,cmeAdminDefaultOrgId,tableName);
#endif
    }
    else
    { //Add organization to DB
        result=cmePostProtectDBRegister(pDB,tableName,columnNames,(const char **)columnValues,numColumns,orgKey);
        if (result) //Error
        {
#ifdef ERROR_LOG
            fprintf(stderr,"CaumeDSE Error: cmeWebServiceInitAdminIdSetup(), Error, Can't create new user!"
                    " User: '%s', Organization: '%s', TableName: '%s'!\n",cmeAdminDefaultUserId,cmeAdminDefaultOrgId,tableName);
#endif
            cmeWebServiceInitAdminIdSetupFree();
            return(2);
        }
        else //Ok
        {
#ifdef DEBUG
            fprintf(stdout,"CaumeDSE Debug: cmeWebServiceInitAdminIdSetup(), POST of new user successful."
                    " User: '%s', Organization: '%s', TableName: '%s'!\n",cmeAdminDefaultUserId,cmeAdminDefaultOrgId,tableName);
#endif
        }
    }
    cmeWebServiceInitAdminIdSetupFree();
    return(0);
}

void cmeWebServiceStart ()
{
    if (cmeSetupEngineAdminDBs())
    {
#ifdef ERROR_LOG
        fprintf(stderr,"CaumeDSE Error: cmeWebServiceStart(), can't initialize EngineAdmin databases.\n");
#endif
        return;
    }
    printf("--- Running Web server HTTPS, port %d\n",cmeWebServiceHttpsPort);
    while (1)
    {
        cmeWebServiceSetup(cmeWebServiceHttpsPort,1,cmeDefaultHTTPSKeyFile,cmeDefaultHTTPSCertFile,cmeDefaultCACertFile,0);
    }
}
