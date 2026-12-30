/*Copyright (c) 2026 Lolos Konstantinos

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

#include <config.h>
#include <sodium/crypto_sign.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <glib-2.0/glib.h>
#include <glib-2.0/glib/gstdio.h>
#include <fcntl.h>
#include <errno.h>
#include <log.h>

#ifdef __linux__
#include <sys/types.h>
#endif

#include "binary_tree.h"
#include "indigo_errors.h"
#include "indigo_types.h"

static pthread_mutex_t database_mutex = PTHREAD_MUTEX_INITIALIZER;
static sqlite3 *database = NULL;

int load_username(char username[MAX_USERNAME_LEN * sizeof(uint32_t) + 1])
{
    FILE *fp = NULL;
    int file_descriptor;
    size_t ret;
    size_t size;
    char filename[PATH_MAX];

    get_source_dir(filename);
    strcat(filename, "/" INDIGO_USER_DIR);
    g_mkdir_with_parents(filename, 0755);
    strcat(filename, "/" INDIGO_USERNAME_FILE_NAME);

    if (access(filename, F_OK)) {
        // if the file does not exist we create it
        log_warn("[load_username] username file does not exist and thus it is created");
        file_descriptor = open(filename, O_RDWR | O_CREAT, S_IRUSR + S_IWUSR + S_IRGRP + S_IWGRP + S_IROTH);
        if (file_descriptor == -1) {
            log_error("[load_username] failed to open file %s as username file | return %d | errno %d", filename,
                      INDIGO_ERROR_CAN_NOT_OPEN_FILE, errno);
            return INDIGO_ERROR_CAN_NOT_OPEN_FILE;
        }
        fp = fdopen(file_descriptor, "r+");
        if (!fp) {
            log_error("[load_username] failed to open file %s as username file | return %d | errno %d", filename,
                      INDIGO_ERROR_CAN_NOT_OPEN_FILE, errno);
            close(file_descriptor);
            return INDIGO_ERROR_CAN_NOT_OPEN_FILE;
        }
    }
    else {
        fp = fopen(filename, "r+");
        if (!fp) {
            log_error("[load_username] failed to open file %s as username file | return %d | errno %d", filename,
                      INDIGO_ERROR_CAN_NOT_OPEN_FILE, errno);
            return INDIGO_ERROR_CAN_NOT_OPEN_FILE;
        }
    }
    fseek(fp, 0, SEEK_END);
    size = ftell(fp);
    fseek(fp, 0, SEEK_SET);

    if (size == 0) {
        strcpy(username, "FAT_AND_UGLY");
        fprintf(fp, "%s", username);
        log_info("[load_username] user probably tried to delete username, "
                 "they shouldn't mess with config dir if they can't do it right");
        fclose(fp);
        return 1;
    }
    if (size > MAX_USERNAME_LEN * sizeof(uint32_t))
        return INDIGO_ERROR_INCOMPATIBLE_FILE;

    memset(username, 0, sizeof(uint32_t) * MAX_USERNAME_LEN + 1);

    ret = fread(username, 1, MAX_USERNAME_LEN * sizeof(uint32_t), fp);
    if (ret != size) {
        fclose(fp);
        log_error("[load_username] fread read less bytes than username file | return %d | errno %d", INDIGO_ERROR,
                  errno);
        return INDIGO_ERROR;
        // todo: handle error better
    }

    fclose(fp);
    return 0;
}
int validate_username(char username[MAX_USERNAME_LEN * sizeof(uint32_t) + 1])
{
    return g_utf8_validate(username, MAX_USERNAME_LEN * sizeof(uint32_t), NULL);
}
int sanitize_username(char username[MAX_USERNAME_LEN * sizeof(uint32_t) + 1])
{
    char *valid_username;
    username[MAX_USERNAME_LEN * sizeof(uint32_t)] = '\0';
    valid_username = g_utf8_make_valid(username, -1);
    if (!valid_username) {
        log_error("[sanitize_username] g_utf8_make_valid() failed. probably not enough memory");
        return -1;
    }
    strncpy(username, valid_username, MAX_USERNAME_LEN * sizeof(uint32_t));

    if (g_utf8_strlen(username, -1) > MAX_USERNAME_LEN) {
        *(g_utf8_offset_to_pointer(username, MAX_USERNAME_LEN)) = '\0';
    }

    username[MAX_USERNAME_LEN * sizeof(uint32_t)] = '\0';
    g_free(valid_username);
    return 0;
}

int set_username(char username[MAX_USERNAME_LEN * sizeof(uint32_t) + 1])
{
    FILE *fp = NULL;
    size_t ret;
    char filename[PATH_MAX];

    get_source_dir(filename);
    strcat(filename, "/"INDIGO_USER_DIR);
    g_mkdir_with_parents(INDIGO_USER_DIR, 0755);

    fp = fopen(strcat(filename, "/"INDIGO_USERNAME_FILE_NAME), "w");
    if (!fp) {
        log_error("[set_username] failed to open file %s as username file | return %d | errno %d", filename,
                  INDIGO_ERROR_CAN_NOT_OPEN_FILE, errno);
        return INDIGO_ERROR_CAN_NOT_OPEN_FILE;
    }
    username[MAX_USERNAME_LEN * sizeof(uint32_t)] = '\0';

    ret = fwrite(username, 1, strlen(username), fp);
    if (ret != strlen(username)) {
        log_error("[set_username] failed to write username (%s) to file | return %d | errno %d", username, INDIGO_ERROR,
                  errno);
        fclose(fp);
        return INDIGO_ERROR;
        // todo: handle error better
    }
    fclose(fp);
    return 0;
}

int get_source_dir(char path[PATH_MAX])
{
#ifdef _WIN32
    char *dir;
    char *utf8_xpath;
    WCHAR xpath[PATH_MAX];
    DWORD len = GetModuleFileNameW(NULL, xpath, PATH_MAX);
    if (len > 0) {
        utf8_xpath = g_utf16_to_utf8(xpath, -1, NULL, NULL, NULL);
        dir = g_path_get_dirname(utf8_xpath);
        strncpy(path, dir, PATH_MAX - 1);
        g_free(dir);
        g_free(utf8_xpath);
        path[PATH_MAX - 1] = '\0';
        return 0;
    }
    log_error("GetModuleFileNameW() failed to load executables name | return -1");
    return -1;
#endif
#ifdef __linux__
    char *dir;
    char xpath[PATH_MAX];
    ssize_t ret = readlink("/proc/self/exe", xpath, PATH_MAX - 1);
    if (ret == -1) {
        memset(path, 0, PATH_MAX);
        log_error("[get_source_dir] readlink() failed to read /proc/self/exe link | return -1| errno %d", errno);
        return -1;
    }
    xpath[ret] = '\0';
    dir = g_path_get_dirname(xpath);
    if (!dir)
        return -1;
    strncpy(path, dir, PATH_MAX - 1);
    g_free(dir);
    path[PATH_MAX - 1] = '\0';

    return 0;
#endif
}

int move_to_downloads(char path[PATH_MAX], char new_file_name[NAME_MAX])
{
    char new_path[PATH_MAX];
    char file_serial[65];
#ifdef _WIN32
    const char *profile = getenv("USERPROFILE");
    if (!profile) {
        log_error("getenv failed to get USERPROFILE | return -1");
        return -1;
    }
    snprintf(new_path, PATH_MAX - 1, "%s\\Downloads\\%s", profile, new_file_name);
#else
    const char *home = getenv("HOME");
    if (!home) {
        return -1;
    }
    snprintf(new_path, PATH_MAX - 1, "%s/Downloads/%s", home, new_file_name);
#endif
    new_path[PATH_MAX - 1] = '\0';
    if (rename(path, new_path)) {
        log_error("[move_to_downloads] rename failed to rename %s to %s | return -1 | errno %d", path, new_path, errno);
        return -1;
        // if file already exists we add a (n) at the end
        // if (strlen(new_path) >= PATH_MAX - 1) {
        //     for (uint32_t i = 0; i < UINT_MAX; ++i) {
        //         snprintf(file_serial, 64, "%x", i);
        //
        //         // remove the extension if it exists
        //         // append the serial
        //         // append the extension
        //         // check if the file exists
        //     }
        // }
    }
    return 0;
}

FILE *load_log_file()
{
    char xpath[PATH_MAX];
    FILE *log_file;

    get_source_dir(xpath);
    strncat(xpath, "/", PATH_MAX - strlen(xpath));
    strncat(xpath, INDIGO_CONFIG_DIR, PATH_MAX - 1);
    xpath[PATH_MAX - 1] = '\0';
    g_mkdir_with_parents(xpath, 0755);
    strncat(xpath, "/", PATH_MAX - strlen(xpath));
    strncat(xpath, INDIGO_LOG_FILE_NAME, PATH_MAX - strlen(xpath));
    xpath[PATH_MAX - 1] = '\0';

    log_file = fopen(xpath, "w");
    if (!log_file) {
        return NULL;
    }
    return log_file;
}

void remove_path_sep(char *path, ssize_t max_len)
{
    ssize_t idx = 0;
    if (max_len < 0) {
        //for negative max_len we assume the string is null terminated
        while (path[idx] != '\0') {
            path[idx] = path[idx] == '/' ? '-' : path[idx];
            ++idx;
        }
    }
    else {
        for (idx = 0; idx < max_len; ++idx) {
            path[idx] = path[idx] == '/' ? '-' : path[idx];
        }
    }
}

int open_database()
{
    char xpath [PATH_MAX] = {0};
    int ret;

    ret = get_source_dir(xpath);
    if (!ret) {
        return -1;
    }

    strcat(xpath, "/"INDIGO_DATABASE_DIR"/"INDIGO_DATABASE_FILE_NAME);

    ret = sqlite3_open(xpath, &database);
    if (ret != SQLITE_OK) {
        log_error("[open_database] open_database failed to open database | return -1");
        close_database();
        return -1;
    }
    return 0;
}

void close_database()
{
    sqlite3_close(database);
}

inline void database_lock()
{
    pthread_mutex_lock(&database_mutex);
}
inline void database_unlock()
{
    pthread_mutex_unlock(&database_mutex);
}

int ensure_database_tables()
{
    int ret;
    char *err_msg = NULL;
    const char *sql_query =
                        "CREATE TABLE IF NOT EXISTS devices ("
                            "id BLOB PRIMARY KEY NOT NULL "
                                "CHECK (typeof(id) = 'blob' AND length(id) = 32), "
                            "username TEXT NOT NULL, "
                            "trust INTEGER NOT NULL, "
                            "last_seen INTEGER NOT NULL, "
                            "files_sent INTEGER NOT NULL, "
                            "files_received INTEGER NOT NULL "
                        ") WITHOUT ROWID;";

    database_lock();

    ret = sqlite3_exec(database, sql_query, NULL, NULL, &err_msg);

    database_unlock();

    if (ret != SQLITE_OK) {
        log_error("[ensure_database_tables] failed to run SQL query : %s", err_msg ? err_msg : "error was null");
        sqlite3_free(err_msg);
        return -1;
    }

    return 0;
}

int device_exists(const unsigned char id[crypto_sign_PUBLICKEYBYTES])
{
    int ret;
    sqlite3_stmt *stmt;
    char found = 0;
    const char *sql_query =
        "SELECT 1 FROM devices "
        "WHERE id = ?1";

    database_lock();

    ret = sqlite3_prepare_v2(database, sql_query, -1, &stmt, 0);
    if (ret != SQLITE_OK) {
        log_error("[device_exists] Failed to prepare statement: %s", sqlite3_errmsg(database));
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_blob(stmt, 1, id, crypto_sign_PUBLICKEYBYTES, SQLITE_STATIC);
    if (ret != SQLITE_OK) {
        log_error("[device_exists] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_step(stmt);
    if (ret == SQLITE_ROW) {
        found = 1;
    }
    else if (ret != SQLITE_DONE) {
        log_error("[device_exists] sql query failed: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    sqlite3_finalize(stmt);

    database_unlock();

    return found;
}

int get_device_username(char username[MAX_USERNAME_LEN * sizeof(uint32_t) + 1],
    unsigned char id[crypto_sign_PUBLICKEYBYTES])
{
    int ret;
    sqlite3_stmt *stmt;
    const char *stored_username = NULL;
    const char *sql_query =
        "SELECT username FROM devices "
        "WHERE id = ?1";

    database_lock();

    ret = sqlite3_prepare_v2(database, sql_query, -1, &stmt, 0);
    if (ret != SQLITE_OK) {
        log_error("[get_device_username] Failed to prepare statement: %s", sqlite3_errmsg(database));
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_blob(stmt, 1, id, crypto_sign_PUBLICKEYBYTES, SQLITE_STATIC);
    if (ret != SQLITE_OK) {
        log_error("[get_device_username] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_step(stmt);
    if (ret == SQLITE_ROW) {
        stored_username = (const char *)sqlite3_column_text(stmt, 0);
        if (stored_username == NULL) {
            log_error("[get_device_username] username is null: %s", sqlite3_errmsg(database));
            sqlite3_finalize(stmt);
            database_unlock();
            return -1;
        }

        strncpy(username, stored_username, MAX_USERNAME_LEN * sizeof(uint32_t));
        username[MAX_USERNAME_LEN * sizeof(uint32_t)] = '\0';
    }
    else if (ret == SQLITE_DONE) {
        log_warn("[get_device_username] device does not exist");
        sqlite3_finalize(stmt);
        database_unlock();
        return 1;
    }
    else {
        log_error("[get_device_username] sql query failed: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    sqlite3_finalize(stmt);

    database_unlock();

    return 0;
}

int get_device_trust(uint64_t *trust, unsigned char id[crypto_sign_PUBLICKEYBYTES])
{
    int ret;
    sqlite3_stmt *stmt;
    char found = 0;
    const char *sql_query =
        "SELECT trust FROM devices "
        "WHERE id = ?1";

    if (!trust || !id) {
        log_error("[get_device_trust] out parameter is null, wrong usage");
        return -1;
    }

    database_lock();

    ret = sqlite3_prepare_v2(database, sql_query, -1, &stmt, 0);
    if (ret != SQLITE_OK) {
        log_error("[get_device_trust] Failed to prepare statement: %s", sqlite3_errmsg(database));
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_blob(stmt, 1, id, crypto_sign_PUBLICKEYBYTES, SQLITE_STATIC);
    if (ret != SQLITE_OK) {
        log_error("[get_device_trust] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_step(stmt);
    if (ret == SQLITE_ROW) {
        *trust = sqlite3_column_int64(stmt, 0);
    }
    else if (ret == SQLITE_DONE) {
        log_warn("[get_device_trust] device does not exist");
        sqlite3_finalize(stmt);
        database_unlock();
        return 1;
    }
    else {
        log_error("[get_device_trust] sql query failed: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    sqlite3_finalize(stmt);

    database_unlock();

    return 0;
}

int get_device_timestamp(uint64_t *timestamp, unsigned char id[crypto_sign_PUBLICKEYBYTES])
{
    int ret;
    sqlite3_stmt *stmt;
    char found = 0;
    const char *sql_query =
        "SELECT trust FROM devices "
        "WHERE id = ?1";

    if (!timestamp || !id) {
        log_error("[get_device_trust] out parameter is null, wrong usage");
        return -1;
    }

    database_lock();

    ret = sqlite3_prepare_v2(database, sql_query, -1, &stmt, 0);
    if (ret != SQLITE_OK) {
        log_error("[get_device_trust] Failed to prepare statement: %s", sqlite3_errmsg(database));
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_blob(stmt, 1, id, crypto_sign_PUBLICKEYBYTES, SQLITE_STATIC);
    if (ret != SQLITE_OK) {
        log_error("[get_device_trust] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_step(stmt);
    if (ret == SQLITE_ROW) {
        *timestamp = sqlite3_column_int64(stmt, 0);
    }
    else if (ret == SQLITE_DONE) {
        log_warn("[get_device_trust] device does not exist");
        sqlite3_finalize(stmt);
        database_unlock();
        return 1;
    }
    else {
        log_error("[get_device_trust] sql query failed: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    sqlite3_finalize(stmt);

    database_unlock();

    return 0;
}
int get_device_files_sent(uint64_t *count, unsigned char id[crypto_sign_PUBLICKEYBYTES])
{
    int ret;
    sqlite3_stmt *stmt;
    char found = 0;
    const char *sql_query =
        "SELECT trust FROM devices "
        "WHERE id = ?1";

    if (!count || !id) {
        log_error("[get_device_trust] out parameter is null, wrong usage");
        return -1;
    }

    database_lock();

    ret = sqlite3_prepare_v2(database, sql_query, -1, &stmt, 0);
    if (ret != SQLITE_OK) {
        log_error("[get_device_trust] Failed to prepare statement: %s", sqlite3_errmsg(database));
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_blob(stmt, 1, id, crypto_sign_PUBLICKEYBYTES, SQLITE_STATIC);
    if (ret != SQLITE_OK) {
        log_error("[get_device_trust] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_step(stmt);
    if (ret == SQLITE_ROW) {
        *count = sqlite3_column_int64(stmt, 0);
    }
    else if (ret == SQLITE_DONE) {
        log_warn("[get_device_trust] device does not exist");
        sqlite3_finalize(stmt);
        database_unlock();
        return 1;
    }
    else {
        log_error("[get_device_trust] sql query failed: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    sqlite3_finalize(stmt);

    database_unlock();

    return 0;
}
int get_devices_files_received(uint64_t *count, unsigned char id[crypto_sign_PUBLICKEYBYTES])
{
    int ret;
    sqlite3_stmt *stmt;
    char found = 0;
    const char *sql_query =
        "SELECT trust FROM devices "
        "WHERE id = ?1";

    if (!count || !id) {
        log_error("[get_device_trust] out parameter is null, wrong usage");
        return -1;
    }

    database_lock();

    ret = sqlite3_prepare_v2(database, sql_query, -1, &stmt, 0);
    if (ret != SQLITE_OK) {
        log_error("[get_device_trust] Failed to prepare statement: %s", sqlite3_errmsg(database));
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_blob(stmt, 1, id, crypto_sign_PUBLICKEYBYTES, SQLITE_STATIC);
    if (ret != SQLITE_OK) {
        log_error("[get_device_trust] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_step(stmt);
    if (ret == SQLITE_ROW) {
        *count = sqlite3_column_int64(stmt, 0);
    }
    else if (ret == SQLITE_DONE) {
        log_warn("[get_device_trust] device does not exist");
        sqlite3_finalize(stmt);
        database_unlock();
        return 1;
    }
    else {
        log_error("[get_device_trust] sql query failed: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    sqlite3_finalize(stmt);

    database_unlock();

    return 0;
}

int set_device_username(char username[MAX_USERNAME_LEN * sizeof(uint32_t) + 1], unsigned char id[crypto_sign_PUBLICKEYBYTES])
{
    int ret;
    sqlite3_stmt *stmt;
    const char *stored_username = NULL;
    const char *sql_query =
        "UPDATE devices "
        "SET username = ?1"
        "WHERE id = ?2";

    if (!username || !id) {
        log_error("[set_device_trust] out parameter is null, wrong usage");
        return -1;
    }
    username[MAX_USERNAME_LEN * sizeof(uint32_t)] = '\0';

    database_lock();

    ret = sqlite3_prepare_v2(database, sql_query, -1, &stmt, 0);
    if (ret != SQLITE_OK) {
        log_error("[set_device_username] Failed to prepare statement: %s", sqlite3_errmsg(database));
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_text(stmt, 1, username, -1, SQLITE_STATIC);
    if (ret != SQLITE_OK) {
        log_error("[set_device_username] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_blob(stmt, 2, id, crypto_sign_PUBLICKEYBYTES, SQLITE_STATIC);
    if (ret != SQLITE_OK) {
        log_error("[set_device_username] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_step(stmt);
    if (ret != SQLITE_DONE) {
        log_warn("[set_device_username] query failed: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    sqlite3_finalize(stmt);

    database_unlock();

    return 0;
}

int set_device_trust(uint64_t trust, unsigned char id[crypto_sign_PUBLICKEYBYTES])
{
    int ret;
    sqlite3_stmt *stmt;
    const char *sql_query =
        "UPDATE devices "
        "SET trust = ?1"
        "WHERE id = ?2";

    if (!trust || !id) {
        log_error("[set_device_trust] out parameter is null, wrong usage");
        return -1;
    }

    database_lock();

    ret = sqlite3_prepare_v2(database, sql_query, -1, &stmt, 0);
    if (ret != SQLITE_OK) {
        log_error("[set_device_trust] Failed to prepare statement: %s", sqlite3_errmsg(database));
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_int64(stmt, 1, (sqlite_int64)trust);
    if (ret != SQLITE_OK) {
        log_error("[set_device_trust] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_blob(stmt, 2, id, crypto_sign_PUBLICKEYBYTES, SQLITE_STATIC);
    if (ret != SQLITE_OK) {
        log_error("[set_device_trust] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_step(stmt);
    if (ret != SQLITE_DONE) {
        log_warn("[set_device_trust] query failed: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    sqlite3_finalize(stmt);

    database_unlock();

    return 0;
}
int set_device_timestamp(uint64_t timestamp, unsigned char id[crypto_sign_PUBLICKEYBYTES])
{
    int ret;
    sqlite3_stmt *stmt;
    const char *sql_query =
        "UPDATE devices "
        "SET timestamp = ?1"
        "WHERE id = ?2";

    if (!timestamp || !id) {
        log_error("[set_device_timestamp] out parameter is null, wrong usage");
        return -1;
    }

    database_lock();

    ret = sqlite3_prepare_v2(database, sql_query, -1, &stmt, 0);
    if (ret != SQLITE_OK) {
        log_error("[set_device_timestamp] Failed to prepare statement: %s", sqlite3_errmsg(database));
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_int64(stmt, 1, (sqlite_int64)timestamp);
    if (ret != SQLITE_OK) {
        log_error("[set_device_timestamp] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_blob(stmt, 2, id, crypto_sign_PUBLICKEYBYTES, SQLITE_STATIC);
    if (ret != SQLITE_OK) {
        log_error("[set_device_timestamp] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_step(stmt);
    if (ret != SQLITE_DONE) {
        log_warn("[set_device_timestamp] query failed: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    sqlite3_finalize(stmt);

    database_unlock();

    return 0;
}
int set_device_files_sent(uint64_t count, unsigned char id[crypto_sign_PUBLICKEYBYTES])
{
    int ret;
    sqlite3_stmt *stmt;
    const char *sql_query =
        "UPDATE devices "
        "SET files_sent = ?1"
        "WHERE id = ?2";

    if (!count || !id) {
        log_error("[set_device_files_sent] out parameter is null, wrong usage");
        return -1;
    }

    database_lock();

    ret = sqlite3_prepare_v2(database, sql_query, -1, &stmt, 0);
    if (ret != SQLITE_OK) {
        log_error("[set_device_files_sent] Failed to prepare statement: %s", sqlite3_errmsg(database));
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_int64(stmt, 1, (sqlite_int64)count);
    if (ret != SQLITE_OK) {
        log_error("[set_device_files_sent] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_blob(stmt, 2, id, crypto_sign_PUBLICKEYBYTES, SQLITE_STATIC);
    if (ret != SQLITE_OK) {
        log_error("[set_device_files_sent] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_step(stmt);
    if (ret != SQLITE_DONE) {
        log_warn("[set_device_files_sent] query failed: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    sqlite3_finalize(stmt);

    database_unlock();

    return 0;
}
int set_devices_files_received(uint64_t count, unsigned char id[crypto_sign_PUBLICKEYBYTES])
{
    int ret;
    sqlite3_stmt *stmt;
    const char *sql_query =
        "UPDATE devices "
        "SET files_received = ?1"
        "WHERE id = ?2";

    if (!count || !id) {
        log_error("[set_devices_files_received] out parameter is null, wrong usage");
        return -1;
    }

    database_lock();

    ret = sqlite3_prepare_v2(database, sql_query, -1, &stmt, 0);
    if (ret != SQLITE_OK) {
        log_error("[set_devices_files_received] Failed to prepare statement: %s", sqlite3_errmsg(database));
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_int64(stmt, 1, (sqlite_int64)count);
    if (ret != SQLITE_OK) {
        log_error("[set_devices_files_received] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_blob(stmt, 2, id, crypto_sign_PUBLICKEYBYTES, SQLITE_STATIC);
    if (ret != SQLITE_OK) {
        log_error("[set_devices_files_received] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_step(stmt);
    if (ret != SQLITE_DONE) {
        log_warn("[set_devices_files_received] query failed: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    sqlite3_finalize(stmt);

    database_unlock();

    return 0;
}

int increment_device_files_sent(unsigned char id[crypto_sign_PUBLICKEYBYTES])
{
    int ret;
    sqlite3_stmt *stmt;
    const char *sql_query =
        "UPDATE devices "
        "SET files_sent = files_sent + 1"
        "WHERE id = ?1";

    if (!id) {
        log_error("[increment_device_files_sent] out parameter is null, wrong usage");
        return -1;
    }

    database_lock();

    ret = sqlite3_prepare_v2(database, sql_query, -1, &stmt, 0);
    if (ret != SQLITE_OK) {
        log_error("[increment_device_files_sent] Failed to prepare statement: %s", sqlite3_errmsg(database));
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_blob(stmt, 1, id, crypto_sign_PUBLICKEYBYTES, SQLITE_STATIC);
    if (ret != SQLITE_OK) {
        log_error("[increment_device_files_sent] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_step(stmt);
    if (ret != SQLITE_DONE) {
        log_warn("[increment_device_files_sent] query failed: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    sqlite3_finalize(stmt);

    database_unlock();

    return 0;
}
int increment_devices_files_received(unsigned char id[crypto_sign_PUBLICKEYBYTES])
{
    int ret;
    sqlite3_stmt *stmt;
    const char *sql_query =
        "UPDATE devices "
        "SET files_received = files_received + 1"
        "WHERE id = ?1";

    if (!id) {
        log_error("[increment_devices_files_received] out parameter is null, wrong usage");
        return -1;
    }

    database_lock();

    ret = sqlite3_prepare_v2(database, sql_query, -1, &stmt, 0);
    if (ret != SQLITE_OK) {
        log_error("[increment_devices_files_received] Failed to prepare statement: %s", sqlite3_errmsg(database));
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_blob(stmt, 1, id, crypto_sign_PUBLICKEYBYTES, SQLITE_STATIC);
    if (ret != SQLITE_OK) {
        log_error("[increment_devices_files_received] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_step(stmt);
    if (ret != SQLITE_DONE) {
        log_warn("[increment_devices_files_received] query failed: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    sqlite3_finalize(stmt);

    database_unlock();

    return 0;
}

int insert_device(unsigned char id[crypto_sign_PUBLICKEYBYTES],
                  char username[MAX_USERNAME_LEN * sizeof(uint32_t) + 1],
                  uint64_t trust)
{
    int ret;
    sqlite3_stmt *stmt;
    const char *sql_query =
        "INSERT INTO devices "
        "(id,username,trust,last_seen,files_sent,files_received)"
        "VALUES (?1,?2,?3,?4,0,0)";

    if (!trust || !id || !username) {
        log_error("[insert_device] out parameter is null, wrong usage");
        return -1;
    }

    username[MAX_USERNAME_LEN * sizeof(uint32_t)] = '\0';

    database_lock();

    ret = sqlite3_prepare_v2(database, sql_query, -1, &stmt, 0);
    if (ret != SQLITE_OK) {
        log_error("[insert_device] Failed to prepare statement: %s", sqlite3_errmsg(database));
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_blob(stmt, 1, id, crypto_sign_PUBLICKEYBYTES, SQLITE_STATIC);
    if (ret != SQLITE_OK) {
        log_error("[insert_device] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_text(stmt, 2, username, -1, SQLITE_STATIC);
    if (ret != SQLITE_OK) {
        log_error("[insert_device] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_int64(stmt, 3, (sqlite_int64)trust);
    if (ret != SQLITE_OK) {
        log_error("[insert_device] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_int64(stmt, 4, (sqlite_int64)time(NULL));
    if (ret != SQLITE_OK) {
        log_error("[insert_device] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_step(stmt);
    if (ret != SQLITE_DONE) {
        log_error("[insert_device] query failed: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    sqlite3_finalize(stmt);
    database_unlock();

    return 0;

}
int delete_device(unsigned char id[crypto_sign_PUBLICKEYBYTES])
{
    int ret;
    sqlite3_stmt *stmt;
    const char *sql_query =
        "DELETE FROM devices"
        "WHERE id=?1;";

    if (!id) {
        log_error("[insert_device] out parameter is null, wrong usage");
        return -1;
    }

    database_lock();

    ret = sqlite3_prepare_v2(database, sql_query, -1, &stmt, 0);
    if (ret != SQLITE_OK) {
        log_error("[insert_device] Failed to prepare statement: %s", sqlite3_errmsg(database));
        database_unlock();
        return -1;
    }

    ret = sqlite3_bind_blob(stmt, 1, id, crypto_sign_PUBLICKEYBYTES, SQLITE_STATIC);
    if (ret != SQLITE_OK) {
        log_error("[insert_device] Failed to bind statement: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    ret = sqlite3_step(stmt);
    if (ret != SQLITE_DONE) {
        log_error("[insert_device] query failed: %s", sqlite3_errmsg(database));
        sqlite3_finalize(stmt);
        database_unlock();
        return -1;
    }

    sqlite3_finalize(stmt);
    database_unlock();

    return 0;
}