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
#ifndef INDIGO_DUCKTABLE_H
#define INDIGO_DUCKTABLE_H

/*
 * Ducktable is a hash table implementation.
 * The following text describes the internals of this data structure.
 * The ducktable stores "blocks" of metadata that describe the data cells stored.
 * Each block hash BLOCK_SIZE bytes (typically 16, but can be 32 or 64 if 32 and 64 byte vector instructions are supported)
 * Each byte of the block corresponds to one cell in the data array.
 * (the 5th byte in the second block corresponds to the 21st cell of data)
 * For the value of the bytes of the block the following apply:
 * 1) the MSB is 1 if the byte holds a special value like BLOCK_EMPTY and BLOCK_DEAD
 * 2) the MSB is 0 if the byte holds the 7 LSBs of the hash of the related data cell
 *
 * The value of BLOCK_EMPTY means that the corresponding data cell is empty.
 * The value of BLOCK_DEAD means that the corresponding data cell held data, but it was later deleted.
 *
 * the ducktable opaque struct has the following fields
 *  uint64_t bucket_count
 *  uint64_t data_size
 *  int key_size
 *  int key_offset
 *  uint8_t hash_bits
 *
 *  bucket_count is the number of elements in the table.
 *  key_size is the size in bytes of the user-defined key.
 *  key_offset is the offset the key hash in the user data
 *  hash_bits is the bit length of the big hash
 *
 *  we always hash the key of the user data.
 *  the 7 lowest bits comprise the "small hash" and is the value we store in the block array.
 *  the 57 highest bits comprise the "big hash", we keep hash_bits number of bits from the big hash.
 *
 *  the big hash is the index of the block (in the block array) that the user data belongs.
 *
 *  we place user data in the first empty or dead cell after the first cell of the block it belongs
 *
 *  hashes are NOT indexes in the data array.
 *
 *  After we have the hash of the key of the user data we find the corresponding block,
 *  and we try to find matching small hashes.
 *
 *  A matching small hash does not guarantee successful search but is a good indicator that helps reduce key comparisons.
 *
 *  After small hash matches we compare the keys of the matches.
 *
 *  if we don't find a successful key comparison we move to the next block in a circular way.
 *
 *  if we haven't found the key yet but there is an empty cell then the key does not exist in the table
 *
 */

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

#ifndef FORCE_INLINE
#define FORCE_INLINE inline __attribute__((always_inline))
#endif

//error codes
#define DT_OK         ( 0)
#define DT_ERROR      (-1)
#define DT_EXISTS     ( 2)
#define DT_NOT_EXISTS ( 3)
#define DT_FOUND      ( 1)
#define DT_NOT_FOUND  ( 0)
#define DT_NO         ( 0)
#define DT_YES        ( 1)
#define DT_FULL       (-2)
#define DT_INVALID    (-3)

typedef struct ducktable_t ducktable_t;
typedef struct ducktable_iterator_t ducktable_iterator_t;

ducktable_t *new_ducktable(int key_size, int key_offset, int data_size, uint64_t init_size);
void free_ducktable(ducktable_t *ducktable);

/*Search Functions*/

//Determine if a key exist the ducktable.
//
//Returns boolean DT_FOUND and DT_NOT_FOUND.
int ducktable_search(ducktable_t *ducktable, const char *key);
//Determine if a key exists in the ducktable,
//while returning a copy of the found data.
//
//Returns boolean DT_FOUND and DT_NOT_FOUND
//and copies the associated data
int ducktable_retrieve(ducktable_t *ducktable, const char *key, void *data);
//Determine if a key exists in the ducktable,
//while returning the pointer of the found data.
//
//Returns boolean DT_FOUND and DT_NOT_FOUND
//and the address of the associated data via pointer
//
//NOTE: the returned pointer is valid for as long the ducktable is unmodified
int ducktable_access(ducktable_t *ducktable, const char *key, void **data);

int ducktable_insert(ducktable_t *ducktable, const char *data);
int ducktable_remove(ducktable_t *ducktable, const char *key);

void ducktable_lock(ducktable_t *ducktable);
void ducktable_unlock(ducktable_t *ducktable);

/*Thread Safe variants
 * these functions should be the exact same, but they lock and unlock automatically.
 * essentially these are convenience functions
 * NOTE: do NOT call these functions while the table is locked
 */

int ducktable_insert_ts(ducktable_t *ducktable, const char *data);
int ducktable_remove_ts(ducktable_t *ducktable, const char *key);
int ducktable_search_ts(ducktable_t *ducktable, const char *key);
int ducktable_retrieve_ts(ducktable_t *ducktable, const char *key, void *data);

// void ducktable_read_lock(ducktable_t *ducktable);
// void ducktable_write_lock(ducktable_t *ducktable);

int ducktable_rehash(ducktable_t *ducktable);

/*NOTE on iterator usage
 * if thread safe behavior is needed
 * lock the ducktable before creating the iterator
 * and unlock when you have freed the iterator.
 *
 * IMPORTANT: DO NOT call any ducktable function,
 *            other than the iterator functions,
 *            while iterating though the table.
 */

int new_ducktable_iterator(ducktable_t *goosetable,ducktable_iterator_t **iterator);
void free_ducktable_iterator(ducktable_iterator_t **iterator);
int ducktable_has_next(ducktable_iterator_t *iterator);
void *ducktable_next(ducktable_iterator_t *iterator);
int ducktable_iterator_remove_current(ducktable_iterator_t *iterator);

#ifdef __cplusplus
}
#endif
#endif // INDIGO_DUCKTABLE_H
