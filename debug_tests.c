/***
Copyright 2010-2026 by Omar Alejandro Herrera Reyna

    Caume Data Security Engine, also known as CaumeDSE is released under the
    GNU General Public License by the Copyright holder, with the additional
    exemption that compiling, linking, and/or using OpenSSL is allowed.

***/
#include "common.h"
#include "engine_admin.h"
#include "function_tests.h"
#include "runtime.h"

static void cmeDebugTestsPrintUsage(const char *programName)
{
    printf("Usage: %s [--web-service http|https [--data-dir PRIVATE_DIRECTORY]] | --capabilities\n",
           programName ? programName : "CaumeDSE-debug-tests");
}

static int cmeDebugTestsRunWebService(const char *protocol)
{
    const char *httpEnv=getenv("CDSE_DEBUG_TEST_HTTP_PORT");
    const char *httpsEnv=getenv("CDSE_DEBUG_TEST_HTTPS_PORT");
    int port=0;
    char *end=NULL;
    const char *selected=NULL;
    long parsed;

    selected=!strcmp(protocol,"http") ? httpEnv : httpsEnv;
    if (selected && *selected)
    {
        errno=0;
        parsed=strtol(selected,&end,10);
        if (errno || end==selected || *end || parsed<1 || parsed>65535)
        {
            fputs("Invalid DEBUG web service port; expected 1-65535.\n",stderr);
            return(2);
        }
        port=(int)parsed;
    }

    if (!strcmp(protocol,"http"))
    {
        if (!port) port=cmeDefaultWebservicePort;
        printf("--- Running DEBUG HTTP web service on port %d\n",port);
        if (cmeSetupEngineAdminDBs())
        {
            fprintf(stderr,"CaumeDSE Error: debug_tests(), can't initialize EngineAdmin databases.\n");
            return(1);
        }
        return(cmeWebServiceSetup((unsigned short)port,0,NULL,NULL,NULL,0));
    }
    if (!strcmp(protocol,"https"))
    {
        if (!port) port=cmeDefaultWebServiceSSLPort;
        printf("--- Running DEBUG HTTPS web service on port %d\n",port);
        if (cmeSetupEngineAdminDBs())
        {
            fprintf(stderr,"CaumeDSE Error: debug_tests(), can't initialize EngineAdmin databases.\n");
            return(1);
        }
        return(cmeWebServiceSetup((unsigned short)port,1,cmeDefaultHTTPSKeyFile,
                                  cmeDefaultHTTPSCertFile,cmeDefaultCACertFile,0));
    }
    fprintf(stderr,"CaumeDSE Error: unknown web service protocol '%s'.\n",protocol);
    return(2);
}

int main(int argc, char *argv[], char *env[])
{
    unsigned char *bufIn=NULL;
    unsigned char *bufOut=NULL;
    char *title=NULL;
    int webServiceMode=0;
#if defined(DEBUG) && defined(CDSE_ENABLE_HTTPS_STORAGE)
    const char *s3Command=NULL;
#endif
    const char *webServiceProtocol=NULL;
    const char *dataDirectory=NULL;
    int result=0;
    #define debugTestsFree() \
        do { \
            cmeFree(title); \
            cmeEndRuntime(&bufIn,&bufOut,&cdsePerl); \
            PERL_SYS_TERM(); \
        } while (0)

    if (argc>1)
    {
        if (argc==2 && !strcmp(argv[1],"--capabilities"))
        {
#ifdef DEBUG
            printf("{\"debugBuild\":true,\"isolatedDataDir\":true,\"httpTlsAuthBypass\":%s}\n",
                   BYPASS_TLS_IN_HTTP ? "true" : "false");
#else
            puts("{\"debugBuild\":false,\"isolatedDataDir\":false,\"httpTlsAuthBypass\":false}");
#endif
            return(0);
        }
        if ((!strcmp(argv[1],"--help"))||(!strcmp(argv[1],"-h")))
        {
            cmeDebugTestsPrintUsage(argv[0]);
            return(0);
        }
        if ((!strcmp(argv[1],"--web-service"))&&(argc==3 ||
            (argc==5 && !strcmp(argv[3],"--data-dir"))))
        {
            webServiceMode=1;
            webServiceProtocol=argv[2];
            if (strcmp(webServiceProtocol,"http") && strcmp(webServiceProtocol,"https")) return(2);
            if (argc==5) dataDirectory=argv[4];
        }
#if defined(DEBUG) && defined(CDSE_ENABLE_HTTPS_STORAGE)
        else if (((!strcmp(argv[1],"--cancel-s3-upload") || !strcmp(argv[1],"--cleanup-s3-upload") ||
                   !strcmp(argv[1],"--stage-s3-delete") || !strcmp(argv[1],"--reserve-s3-delete") ||
                   !strcmp(argv[1],"--cleanup-s3-delete") || !strcmp(argv[1],"--cancel-azure-upload") ||
                   !strcmp(argv[1],"--cleanup-azure-upload") || !strcmp(argv[1],"--stage-azure-delete") ||
                   !strcmp(argv[1],"--reserve-azure-delete") || !strcmp(argv[1],"--cleanup-azure-delete") ||
                   !strcmp(argv[1],"--cancel-gcs-upload") || !strcmp(argv[1],"--cleanup-gcs-upload") ||
                   !strcmp(argv[1],"--stage-gcs-delete") || !strcmp(argv[1],"--reserve-gcs-delete") ||
                   !strcmp(argv[1],"--cleanup-gcs-delete")) && argc==8) ||
                 ((!strcmp(argv[1],"--stage-s3-upload") || !strcmp(argv[1],"--publish-s3-upload") ||
                   !strcmp(argv[1],"--stage-azure-upload") || !strcmp(argv[1],"--publish-azure-upload") ||
                   !strcmp(argv[1],"--stage-gcs-upload") || !strcmp(argv[1],"--publish-gcs-upload")) &&
                  (argc==9 || (argc==10 && !strcmp(argv[9],"replace")))))
        {
            s3Command=argv[1];
            dataDirectory=argv[2];
        }
#endif
        else
        {
            fprintf(stderr,"CaumeDSE Error: invalid debug test option.\n");
            cmeDebugTestsPrintUsage(argv[0]);
            return(2);
        }
    }

    if (dataDirectory)
    {
#ifdef DEBUG
        if (cmeSetDebugTestDataDirectory(dataDirectory))
        {
            fputs("DEBUG data directory must be an owned private directory, not a link.\n",stderr);
            return(2);
        }
        if (cmeCloudStorageSetTestOrigin(getenv("CDSE_DEBUG_TEST_S3_PORT"),getenv("CDSE_DEBUG_TEST_S3_CA"),cmeArchiveS3) ||
            cmeCloudStorageSetTestOrigin(getenv("CDSE_DEBUG_TEST_AZURE_PORT"),getenv("CDSE_DEBUG_TEST_AZURE_CA"),cmeArchiveAzure) ||
            cmeCloudStorageSetTestOrigin(getenv("CDSE_DEBUG_TEST_GCS_PORT"),getenv("CDSE_DEBUG_TEST_GCS_CA"),cmeArchiveGCS))
        {
            fputs("Invalid DEBUG cloud archive loopback fixture configuration.\n",stderr);
            return(2);
        }
#ifdef CDSE_ENABLE_HTTPS_STORAGE
        if (cmeCloudStorageSetS3Sandbox(getenv("CDSE_DEBUG_TEST_S3_AWS_SCOPE")))
        {
            fputs("Invalid DEBUG AWS archive sandbox scope.\n",stderr);
            return(2);
        }
        if (cmeCloudStorageSetAzureSandbox(getenv("CDSE_DEBUG_TEST_AZURE_SANDBOX_SCOPE")))
        {
            fputs("Invalid DEBUG Azure archive sandbox scope.\n",stderr);
            return(2);
        }
        if (cmeCloudStorageSetGCSSandbox(getenv("CDSE_DEBUG_TEST_GCS_SANDBOX_SCOPE")))
        {
            fputs("Invalid DEBUG GCS archive sandbox scope.\n",stderr);
            return(2);
        }
#endif
        cmeAdminKeyAutoConfirm=1;
#else
        fputs("Isolated data directories require a DEBUG build.\n",stderr);
        return(2);
#endif
    }
    if (webServiceMode) setvbuf(stdout,NULL,_IOLBF,0);

    PERL_SYS_INIT3(&argc,&argv,&env);
    if (cmeSetupRuntime(&bufIn,&bufOut,&cdsePerl))
    {
        PERL_SYS_TERM();
        return(1);
    }
    cmeStrConstrAppend(&title,"Caume Data Security Engine DEBUG tests, ver. %s - %s.\n",
                       cmeEngineVersion,cmeCopyright);
    printf("%s",title);

    if (webServiceMode)
    {
        result=cmeDebugTestsRunWebService(webServiceProtocol);
        debugTestsFree();
        return(result);
    }
#if defined(DEBUG) && defined(CDSE_ENABLE_HTTPS_STORAGE)
    if (s3Command)
    {
        int publish=!strcmp(s3Command,"--publish-s3-upload");
        int deleteCleanup=!strcmp(s3Command,"--cleanup-s3-delete");
        int cleanup=deleteCleanup || !strcmp(s3Command,"--cleanup-s3-upload");
        cmeArchiveDebugDeleteMode deleteMode=!strcmp(s3Command,"--stage-s3-delete") ? cmeArchiveDebugDeleteStage :
            (!strcmp(s3Command,"--reserve-s3-delete") ? cmeArchiveDebugDeleteReserve :
            (deleteCleanup ? cmeArchiveDebugDeleteCleanup : cmeArchiveDebugDeleteNone));
        const char *label=deleteMode==cmeArchiveDebugDeleteStage ? "delete intent" : (cleanup ? "cleanup" :
                          (argc==8 ? "reservation" : (publish ? "publication" : "staging")));
        cmeHTTPSStorageInit();
        if (!strcmp(s3Command,"--stage-gcs-upload") || !strcmp(s3Command,"--publish-gcs-upload") ||
            !strcmp(s3Command,"--cancel-gcs-upload") || !strcmp(s3Command,"--cleanup-gcs-upload") ||
            !strcmp(s3Command,"--stage-gcs-delete") || !strcmp(s3Command,"--reserve-gcs-delete") ||
            !strcmp(s3Command,"--cleanup-gcs-delete"))
        {
            int replace=argc==10;
            publish=!strcmp(s3Command,"--publish-gcs-upload");
            deleteCleanup=!strcmp(s3Command,"--cleanup-gcs-delete");
            cleanup=deleteCleanup || !strcmp(s3Command,"--cleanup-gcs-upload");
            deleteMode=!strcmp(s3Command,"--stage-gcs-delete") ? cmeArchiveDebugDeleteStage :
                (!strcmp(s3Command,"--reserve-gcs-delete") ? cmeArchiveDebugDeleteReserve :
                (deleteCleanup ? cmeArchiveDebugDeleteCleanup : cmeArchiveDebugDeleteNone));
            result=cmeGCSDebugUpload(argv[3],argv[4],argv[5],argv[6],argv[7],argv[8],
                                     getenv("CDSE_DEBUG_TEST_GCS_ORG_KEY"),publish,replace,cleanup,deleteMode);
            label=deleteMode==cmeArchiveDebugDeleteStage ? "delete intent" : (cleanup ? "cleanup" :
                (argc==8 ? "reservation" : (publish ? "publication" : "staging")));
            printf("GCS %s status %d\n",label,result);
            debugTestsFree();
            return(result==204 || result==(publish ? (replace ? 200 : 201) : 202) ? 0 : 1);
        }
        if (!strcmp(s3Command,"--stage-azure-upload") || !strcmp(s3Command,"--publish-azure-upload") ||
            !strcmp(s3Command,"--cancel-azure-upload") || !strcmp(s3Command,"--cleanup-azure-upload") ||
            !strcmp(s3Command,"--stage-azure-delete") || !strcmp(s3Command,"--reserve-azure-delete") ||
            !strcmp(s3Command,"--cleanup-azure-delete"))
        {
            deleteCleanup=!strcmp(s3Command,"--cleanup-azure-delete");
            deleteMode=!strcmp(s3Command,"--stage-azure-delete") ? cmeArchiveDebugDeleteStage :
                (!strcmp(s3Command,"--reserve-azure-delete") ? cmeArchiveDebugDeleteReserve :
                (deleteCleanup ? cmeArchiveDebugDeleteCleanup : cmeArchiveDebugDeleteNone));
            publish=!strcmp(s3Command,"--publish-azure-upload");
            cleanup=deleteCleanup || !strcmp(s3Command,"--cleanup-azure-upload");
            result=cmeAzureDebugUpload(argv[3],argv[4],argv[5],argv[6],argv[7],argv[8],
                                       getenv("CDSE_DEBUG_TEST_AZURE_ORG_KEY"),publish,argc==10,cleanup,deleteMode);
            label=deleteMode==cmeArchiveDebugDeleteStage ? "delete intent" : (cleanup ? "cleanup" : (argc==8 ? "reservation" :
                (publish ? "publication" : "staging")));
            printf("Azure %s status %d\n",label,result);
            debugTestsFree();
            return((result==204 || (publish ? (result==200 || result==201) : result==202)) ? 0 : 1);
        }
        result=cmeS3DebugUpload(argv[3],argv[4],argv[5],argv[6],argv[7],argv[8],getenv("CDSE_DEBUG_TEST_S3_ORG_KEY"),
                                publish,argc==10,cleanup,deleteMode);
        printf("S3 %s status %d\n",label,result);
        debugTestsFree();
        return((result==204 || (publish ? (result==200 || result==201) : result==202)) ? 0 : 1);
    }
#endif

    testCryptoSymmetricGCM();
    testCryptoSymmetricGCM_ByteString();
    testEngMgmnt();
    testCryptoSymmetric(bufIn,bufOut);
    testCryptoReprotectDBValue();
    testHerraduraIndependent();
    testCryptoDigest_Str(bufIn);
    testCryptoHMAC();
    testPerl(cdsePerl);
    testDB(cdsePerl);
    testCSV();
    testJSONResponses();
    testWebServices();

    debugTestsFree();
    return(0);
}
