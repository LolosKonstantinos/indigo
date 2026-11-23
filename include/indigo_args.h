#ifndef INDIGO_INDIGO_ARGS_H
#define INDIGO_INDIGO_ARGS_H

typedef struct {
    char *long_name;
    char short_name;
} rule_arg_t;

//short flags
#define INDIGO_ARG_SHORT_MESSAGE  'm'
#define INDIGO_ARG_SD_MESSAGE     "Message a specified device or group"
#define INDIGO_ARG_ST_MESSAGE     DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_SHORT_VERSION  'v'
#define INDIGO_ARG_SD_VERSION     "Show the version of the current indigo installation"
#define INDIGO_ARG_ST_VERSION     DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_SHORT_DEVICE   'd'
#define INDIGO_ARG_SD_DEVICE      "Specify that an object refered to is a remote device"
#define INDIGO_ARG_ST_DEVICE      DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_SHORT_INFO     'i'
#define INDIGO_ARG_SD_INFO        "Get information on given object"
#define INDIGO_ARG_ST_INFO        DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_SHORT_FILE     'f'
#define INDIGO_ARG_SD_FILE        "Specify that an object refered to is a file"
#define INDIGO_ARG_ST_FILE        DIPLOMAT_OPTION_TYPE_STRING

#define INDIGO_ARG_SHORT_ADDRESS  'a'
#define INDIGO_ARG_SD_ADDRESS     "Specify the address of the object to be used"
#define INDIGO_ARG_ST_ADDRESS      DIPLOMAT_OPTION_TYPE_STRING

#define INDIGO_ARG_SHORT_PROGRESS 'p'
#define INDIGO_ARG_SD_PROGRESS    "Show the progress on the specified process"
#define INDIGO_ARG_ST_PROGRESS     DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_SHORT_STATUS   's'
#define INDIGO_ARG_SD_STATUS      "Show the current status of an object. By default shows application status"
#define INDIGO_ARG_ST_STATUS      DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_SHORT_TRUST    't'
#define INDIGO_ARG_SD_TRUST       "Update the trust level of a device. [values 0 to 3 inclusive with 0 being least trust]"
#define INDIGO_ARG_ST_TRUST       DIPLOMAT_OPTION_TYPE_INT

static char indigo_short_flags[] = {
    INDIGO_ARG_SHORT_MESSAGE ,
    INDIGO_ARG_SHORT_VERSION ,
    INDIGO_ARG_SHORT_DEVICE  ,
    INDIGO_ARG_SHORT_INFO    ,
    INDIGO_ARG_SHORT_FILE    ,
    INDIGO_ARG_SHORT_ADDRESS ,
    INDIGO_ARG_SHORT_PROGRESS,
    INDIGO_ARG_SHORT_STATUS  ,
    INDIGO_ARG_SHORT_TRUST   ,
    '\0'
};
static char *indigo_short_flag_descriptions[] = {
    INDIGO_ARG_SD_MESSAGE ,
    INDIGO_ARG_SD_VERSION ,
    INDIGO_ARG_SD_DEVICE  ,
    INDIGO_ARG_SD_INFO    ,
    INDIGO_ARG_SD_FILE    ,
    INDIGO_ARG_SD_ADDRESS ,
    INDIGO_ARG_SD_PROGRESS,
    INDIGO_ARG_SD_STATUS  ,
    INDIGO_ARG_SD_TRUST
};

static char indigo_short_flag_types[] = {
    INDIGO_ARG_ST_MESSAGE ,
    INDIGO_ARG_ST_VERSION ,
    INDIGO_ARG_ST_DEVICE  ,
    INDIGO_ARG_ST_INFO    ,
    INDIGO_ARG_ST_FILE    ,
    INDIGO_ARG_ST_ADDRESS ,
    INDIGO_ARG_ST_PROGRESS,
    INDIGO_ARG_ST_STATUS  ,
    INDIGO_ARG_ST_TRUST
};

//long flags
#define INDIGO_ARG_LONG_NO_PLUGIN        "no_plugin"
#define INDIGO_ARG_LD_NO_PLUGIN          "Prevent plugin loading"
#define INDIGO_ARG_LT_NO_PLUGIN          DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_LONG_SINGLE_PROCESS  "single_process"
#define INDIGO_ARG_LD_SINGLE_PROCESS    "Contain the whole operation in a single process"
#define INDIGO_ARG_LT_SINGLE_PROCESS    DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_LONG_INFO            "info"
#define INDIGO_ARG_LD_INFO              "Get information on given object"
#define INDIGO_ARG_LT_INFO              DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_LONG_DEVICE          "device"
#define INDIGO_ARG_LD_DEVICE            "Specify that an object refered to is a remote device"
#define INDIGO_ARG_LT_DEVICE            DIPLOMAT_OPTION_TYPE_STRING

#define INDIGO_ARG_LONG_FILE            "file"
#define INDIGO_ARG_LD_FILE              "Specify that an object refered to is a file"
#define INDIGO_ARG_LT_FILE              DIPLOMAT_OPTION_TYPE_STRING

#define INDIGO_ARG_LONG_IPV4            "ipv4"
#define INDIGO_ARG_LD_IPV4              "Prefer ipv4 when possible"
#define INDIGO_ARG_LT_IPV4              DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_LONG_IPV6            "ipv6"
#define INDIGO_ARG_LD_IPV6              "Prefer ipv6 when possible"
#define INDIGO_ARG_LT_IPV6              DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_LONG_PORT            "port"
#define INDIGO_ARG_LD_PORT              "Specify the port used"
#define INDIGO_ARG_LT_PORT              DIPLOMAT_OPTION_TYPE_INT

#define INDIGO_ARG_LONG_PROGRESS        "progress"
#define INDIGO_ARG_LD_PROGRESS          "Show progress on the specified operation"
#define INDIGO_ARG_LT_PROGRESS          DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_LONG_STATUS          "status"
#define INDIGO_ARG_LD_STATUS            "Show the current status of an object. By default shows application status"
#define INDIGO_ARG_LT_STATUS            DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_LONG_COMPRESS        "compress"
#define INDIGO_ARG_LD_COMPRESS           "Compress files before being sent or while received"
#define INDIGO_ARG_LT_COMPRESS           DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_LONG_RAW_OUTPUT      "raw_output"
#define INDIGO_ARG_LD_RAW_OUTPUT        "Standard output is machine readable and easily parceable"
#define INDIGO_ARG_LT_RAW_OUTPUT        DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_LONG_MEMORY          "memory"
#define INDIGO_ARG_LD_MEMORY            "Control memory usage. [H]igh, [N]ormal, [L]ow, [U]ltra low"
#define INDIGO_ARG_LT_MEMORY            DIPLOMAT_OPTION_TYPE_STRING

#define INDIGO_ARG_LONG_RENEW_KEYS      "renew_keys"
#define INDIGO_ARG_LD_RENEW_KEYS        "Old signature keys (old id) discarded and new ones are created"
#define INDIGO_ARG_LT_RENEW_KEYS        DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_LONG_VERSION         "version"
#define INDIGO_ARG_LD_VERSION           "Show the version of the current indigo installation"
#define INDIGO_ARG_LT_VERSION           DIPLOMAT_OPTION_TYPE_BOOL

static char *indigo_long_flags[] = {
     INDIGO_ARG_LONG_NO_PLUGIN
    ,INDIGO_ARG_LONG_SINGLE_PROCESS
    ,INDIGO_ARG_LONG_INFO
    ,INDIGO_ARG_LONG_DEVICE
    ,INDIGO_ARG_LONG_FILE
    ,INDIGO_ARG_LONG_IPV4
    ,INDIGO_ARG_LONG_IPV6
    ,INDIGO_ARG_LONG_PORT
    ,INDIGO_ARG_LONG_PROGRESS
    ,INDIGO_ARG_LONG_STATUS
    ,INDIGO_ARG_LONG_COMPRESS
    ,INDIGO_ARG_LONG_RAW_OUTPUT
    ,INDIGO_ARG_LONG_MEMORY
    ,INDIGO_ARG_LONG_RENEW_KEYS
    ,NULL
};

static char *indigo_long_flag_descriptions[] = {
     INDIGO_ARG_LD_NO_PLUGIN
    ,INDIGO_ARG_LD_SINGLE_PROCESS
    ,INDIGO_ARG_LD_INFO
    ,INDIGO_ARG_LD_DEVICE
    ,INDIGO_ARG_LD_FILE
    ,INDIGO_ARG_LD_IPV4
    ,INDIGO_ARG_LD_IPV6
    ,INDIGO_ARG_LD_PORT
    ,INDIGO_ARG_LD_PROGRESS
    ,INDIGO_ARG_LD_STATUS
    ,INDIGO_ARG_LD_COMPRESS
    ,INDIGO_ARG_LD_RAW_OUTPUT
    ,INDIGO_ARG_LD_MEMORY
    ,INDIGO_ARG_LD_RENEW_KEYS
};

static char indigo_long_flag_types[] = {
    INDIGO_ARG_LT_NO_PLUGIN
   ,INDIGO_ARG_LT_SINGLE_PROCESS
   ,INDIGO_ARG_LT_INFO
   ,INDIGO_ARG_LT_DEVICE
   ,INDIGO_ARG_LT_FILE
   ,INDIGO_ARG_LT_IPV4
   ,INDIGO_ARG_LT_IPV6
   ,INDIGO_ARG_LT_PORT
   ,INDIGO_ARG_LT_PROGRESS
   ,INDIGO_ARG_LT_STATUS
   ,INDIGO_ARG_LT_COMPRESS
   ,INDIGO_ARG_LT_RAW_OUTPUT
   ,INDIGO_ARG_LT_MEMORY
   ,INDIGO_ARG_LT_RENEW_KEYS
};

static char *indigo_short_alias_table[] = {
    NULL                    ,
    INDIGO_ARG_LONG_VERSION ,
    NULL                    ,
    INDIGO_ARG_LONG_DEVICE  ,
    INDIGO_ARG_LONG_INFO    ,
    INDIGO_ARG_LONG_FILE    ,
    NULL                    ,
    INDIGO_ARG_LONG_PROGRESS,
    INDIGO_ARG_LONG_STATUS  ,
    NULL
};

//commands
#define INDIGO_ARG_COM_LIST     "list"
#define INDIGO_ARG_CD_LIST      "Print a list of specified objects. By default prints available devices"
#define INDIGO_ARG_CT_LIST      DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_COM_START     "start"
#define INDIGO_ARG_CD_START      "Start the indigo daemon"
#define INDIGO_ARG_CT_START      DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_COM_RESTART   "restart"
#define INDIGO_ARG_CD_RESTART    "Restart the indigo daemon"
#define INDIGO_ARG_CT_RESTART    DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_COM_STOP     "stop"
#define INDIGO_ARG_CD_STOP      "Stop the indigo daemon"
#define INDIGO_ARG_CT_STOP      DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_COM_SEND     "send"
#define INDIGO_ARG_CD_SEND      "send a specified file to specified recepient(s)"
#define INDIGO_ARG_CT_SEND      DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_COM_RECEIVE   "receive"
#define INDIGO_ARG_CD_RECEIVE    "receive a specified file from specified a sender"
#define INDIGO_ARG_CT_RECEIVE    DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_COM_UPDATE    "update"
#define INDIGO_ARG_CD_UPDATE     "install the latest indigo version"
#define INDIGO_ARG_CT_UPDATE     DIPLOMAT_OPTION_TYPE_BOOL

#define INDIGO_ARG_COM_INSTALL   "install"
#define INDIGO_ARG_CD_INSTALL    "install a specified plugin"
#define INDIGO_ARG_CT_INSTALL    DIPLOMAT_OPTION_TYPE_BOOL

static char *indigo_commands[] = {
     INDIGO_ARG_COM_LIST
    ,INDIGO_ARG_COM_START
    ,INDIGO_ARG_COM_RESTART
    ,INDIGO_ARG_COM_STOP
    ,INDIGO_ARG_COM_SEND
    ,INDIGO_ARG_COM_RECEIVE
    ,INDIGO_ARG_COM_UPDATE
    ,INDIGO_ARG_COM_INSTALL
    ,NULL
};

static char *indigo_command_descriptions[] = {
    INDIGO_ARG_CD_LIST
   ,INDIGO_ARG_CD_START
   ,INDIGO_ARG_CD_RESTART
   ,INDIGO_ARG_CD_STOP
   ,INDIGO_ARG_CD_SEND
   ,INDIGO_ARG_CD_RECEIVE
   ,INDIGO_ARG_CD_UPDATE
   ,INDIGO_ARG_CD_INSTALL
};

static char indigo_command_types[] = {
    INDIGO_ARG_CT_LIST
   ,INDIGO_ARG_CT_START
   ,INDIGO_ARG_CT_RESTART
   ,INDIGO_ARG_CT_STOP
   ,INDIGO_ARG_CT_SEND
   ,INDIGO_ARG_CT_RECEIVE
   ,INDIGO_ARG_CT_UPDATE
   ,INDIGO_ARG_CT_INSTALL
};

//incompleteness rules
static rule_arg_t indigo_incomplete_args[] = {
    {.long_name = NULL,                     .short_name = INDIGO_ARG_SHORT_MESSAGE},
    {.long_name = INDIGO_ARG_LONG_DEVICE,   .short_name = INDIGO_ARG_SHORT_DEVICE},
    {.long_name = INDIGO_ARG_LONG_INFO,     .short_name = INDIGO_ARG_SHORT_INFO},
    {.long_name = INDIGO_ARG_LONG_FILE,     .short_name = INDIGO_ARG_SHORT_FILE},
    {.long_name = NULL,                     .short_name = INDIGO_ARG_SHORT_TRUST},
};
static const int indigo_incomplete_args_count = 5;

static char *indigo_incomplete_commands[] = {
    INDIGO_ARG_COM_SEND,
    INDIGO_ARG_COM_RECEIVE,
    NULL
};


//dependency rules
static rule_arg_t indigo_dependent_args[][2] = {
    {
        {.long_name = INDIGO_ARG_LONG_DEVICE,   .short_name = INDIGO_ARG_SHORT_DEVICE},
        {.long_name = NULL,                     .short_name = INDIGO_ARG_SHORT_MESSAGE}
    },
    {
        {.long_name = INDIGO_ARG_LONG_DEVICE,   .short_name = INDIGO_ARG_SHORT_DEVICE},
        {.long_name = INDIGO_ARG_LONG_INFO,     .short_name = INDIGO_ARG_SHORT_INFO}
    },
    {
        {.long_name = INDIGO_ARG_LONG_DEVICE,   .short_name = INDIGO_ARG_SHORT_DEVICE},
        {.long_name = INDIGO_ARG_LONG_STATUS,   .short_name = INDIGO_ARG_SHORT_STATUS}
    },
    {
        {.long_name = INDIGO_ARG_LONG_DEVICE,   .short_name = INDIGO_ARG_SHORT_DEVICE},
        {.long_name = NULL,                     .short_name = INDIGO_ARG_SHORT_TRUST}
    },
    {
        {.long_name = NULL,                     .short_name = INDIGO_ARG_SHORT_ADDRESS},
        {.long_name = INDIGO_ARG_LONG_DEVICE,   .short_name = INDIGO_ARG_SHORT_DEVICE}
    },
{
        {.long_name = INDIGO_ARG_LONG_FILE,     .short_name = INDIGO_ARG_SHORT_FILE},
        {.long_name = INDIGO_ARG_LONG_INFO,     .short_name = INDIGO_ARG_SHORT_INFO}
    },
    {
        {.long_name = INDIGO_ARG_LONG_FILE,   .short_name = INDIGO_ARG_SHORT_FILE},
        {.long_name = INDIGO_ARG_LONG_STATUS,   .short_name = INDIGO_ARG_SHORT_STATUS}
    },
};
static const int indigo_dependent_rule_count = 7;

static rule_arg_t indigo_dependent_command_args[][2] = {
    {
        {.long_name = INDIGO_ARG_LONG_DEVICE,   .short_name = INDIGO_ARG_SHORT_DEVICE},
        {.long_name = INDIGO_ARG_COM_SEND,      .short_name = '\0'}
    },
    {
        {.long_name = INDIGO_ARG_LONG_DEVICE,   .short_name = INDIGO_ARG_SHORT_DEVICE},
        {.long_name = INDIGO_ARG_COM_RECEIVE,    .short_name = '\0'}
    },
    {
        {.long_name = NULL,                     .short_name = INDIGO_ARG_SHORT_ADDRESS},
        {.long_name = INDIGO_ARG_COM_RECEIVE,   .short_name = '\0'}
    },
    {
        {.long_name = NULL,                     .short_name = INDIGO_ARG_SHORT_ADDRESS},
        {.long_name = INDIGO_ARG_COM_SEND,   .short_name = '\0'}
    },
    {
        {.long_name = INDIGO_ARG_LONG_FILE,   .short_name = INDIGO_ARG_SHORT_FILE},
        {.long_name = INDIGO_ARG_COM_SEND,   .short_name = '\0'}
    }
};

static const int indigo_dependent_command_rule_count = 5;


#endif // INDIGO_INDIGO_ARGS_H
