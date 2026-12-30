/*
Copyright (c) 2026 Lolos Konstantinos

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

#ifndef INDIGO_CONFIG_H
#define INDIGO_CONFIG_H

#ifdef __cplusplus
extern "C" {
#endif

#include <sqlite3.h>
#include <indigo_types.h>
#include <binary_tree.h>
#include <pthread.h>

#define INDIGO_DEVICES_TABLE "devices"

/*THIS LIBRARY CONTAINS ALL FUNCTIONS AND TYPES CONCERNING USER AND PROGRAM DATA MANAGEMENT*/

/*USERNAME FUNCTIONS*/
int load_username(char username[MAX_USERNAME_LEN * sizeof(uint32_t) + 1]);
int set_username(char username[MAX_USERNAME_LEN * sizeof(uint32_t) + 1]);
int validate_username(char username[MAX_USERNAME_LEN * sizeof(uint32_t) + 1]);
int sanitize_username(char username[MAX_USERNAME_LEN * sizeof(uint32_t) + 1]);

/*SETTINGS STRUCTURES AND DEFINITIONS*/
typedef struct settings_t {
    char example;
} settings_t;

/*SETTINGS FUNCTIONS*/
int load_settings(settings_t *settings);
int set_settings(settings_t *settings, uint64_t option, void *value);

/*THE FUNCTIONS BELLOW ARE THE DATABASE REPLACEMENT FOR THE FUNCTIONS ABOVE*/

int open_database();
void close_database();

void database_lock();
void database_unlock();

int ensure_database_tables();


int device_exists(const unsigned char id[crypto_sign_PUBLICKEYBYTES]);

int get_device_username(char username[MAX_USERNAME_LEN * sizeof(uint32_t) + 1], unsigned char id[crypto_sign_PUBLICKEYBYTES]);
int get_device_trust(uint64_t *trust, unsigned char id[crypto_sign_PUBLICKEYBYTES]);
int get_device_timestamp(uint64_t *timestamp, unsigned char id[crypto_sign_PUBLICKEYBYTES]);
int get_device_files_sent(uint64_t *count, unsigned char id[crypto_sign_PUBLICKEYBYTES]);
int get_devices_files_received(uint64_t *count, unsigned char id[crypto_sign_PUBLICKEYBYTES]);

int set_device_username(char username[MAX_USERNAME_LEN * sizeof(uint32_t) + 1], unsigned char id[crypto_sign_PUBLICKEYBYTES]);
int set_device_trust(uint64_t trust, unsigned char id[crypto_sign_PUBLICKEYBYTES]);
int set_device_timestamp(uint64_t timestamp, unsigned char id[crypto_sign_PUBLICKEYBYTES]);
int set_device_files_sent(uint64_t count, unsigned char id[crypto_sign_PUBLICKEYBYTES]);
int set_devices_files_received(uint64_t count, unsigned char id[crypto_sign_PUBLICKEYBYTES]);

int increment_device_files_sent(unsigned char id[crypto_sign_PUBLICKEYBYTES]);
int increment_devices_files_received(unsigned char id[crypto_sign_PUBLICKEYBYTES]);

int insert_device(unsigned char id[crypto_sign_PUBLICKEYBYTES],
                  char username[MAX_USERNAME_LEN * sizeof(uint32_t) + 1],
                  uint64_t trust);
int delete_device(unsigned char id[crypto_sign_PUBLICKEYBYTES]);


/*PATH UTILS*/
int get_source_dir(char path[PATH_MAX]);
int move_to_downloads(char path[PATH_MAX], char new_file_name[NAME_MAX]);
FILE *load_log_file();
void remove_path_sep(char *path, ssize_t max_len);

#ifdef __cplusplus
}
#endif

#endif // INDIGO_CONFIG_H
