/*
 * blocklist.c — Portable file-path blocklist implementation.
 *
 * Sorted singly-linked list keyed by normalized (uppercase, backslash) path.
 * Chosen over AVL tree for simplicity in v1 — the blocklist is typically
 * small (tens of entries, not thousands), so O(n) traversal is fine.
 * If profiling shows this is a bottleneck, swap to AVL without changing
 * the public API.
 *
 * Thread safety: every public function acquires the caller-provided lock.
 * The lock granularity is coarse (one lock per blocklist) which is correct
 * for a minifilter pre-create callback where the critical section is a
 * fast string comparison.
 *
 * ZERO disk I/O in any function.  This code is safe to call from
 * IRP_MJ_CREATE pre-callbacks at any IRQL <= DISPATCH_LEVEL when used
 * with a spinlock.
 *
 * Copyright (c) 2026 Sentinel Project. All rights reserved.
 */

#include "blocklist.h"

/* ----------------------------------------------------------------------- */
/* Path normalization                                                      */
/* ----------------------------------------------------------------------- */

/*
 * Normalize a path: uppercase every character, convert '/' to '\\'.
 * Does NOT resolve symlinks or junctions (that would require I/O).
 */
int bl_normalize_path(WCHAR *dst, const WCHAR *src)
{
    size_t i;

    if (!dst || !src) return BL_ERR_NULL_ARG;

    for (i = 0; i < SENTINEL_MAX_PATH - 1; i++) {
        WCHAR ch = src[i];
        if (ch == L'\0') break;

        /* Uppercase: ASCII range only for performance.
         * Full Unicode case-folding is not needed for NTFS paths. */
        if (ch >= L'a' && ch <= L'z')
            ch = ch - L'a' + L'A';

        /* Normalize forward slash to backslash. */
        if (ch == L'/')
            ch = L'\\';

        dst[i] = ch;
    }

    if (i >= SENTINEL_MAX_PATH - 1 && src[i] != L'\0')
        return BL_ERR_PATH_TOO_LONG;

    dst[i] = L'\0';
    return BL_SUCCESS;
}

int bl_normalize_path_n(WCHAR *dst, const WCHAR *src, size_t wchar_len)
{
    size_t i;

    if (!dst || !src) return BL_ERR_NULL_ARG;

    if (wchar_len >= SENTINEL_MAX_PATH)
        return BL_ERR_PATH_TOO_LONG;

    for (i = 0; i < wchar_len; i++) {
        WCHAR ch = src[i];
        if (ch == L'\0') break;

        if (ch >= L'a' && ch <= L'z')
            ch = ch - L'a' + L'A';

        if (ch == L'/')
            ch = L'\\';

        dst[i] = ch;
    }

    dst[i] = L'\0';
    return BL_SUCCESS;
}

/* ----------------------------------------------------------------------- */
/* Internal: compare two normalized paths.                                 */
/* Returns <0, 0, or >0 (like wcscmp).                                    */
/* ----------------------------------------------------------------------- */

static int bl_compare(const WCHAR *a, const WCHAR *b)
{
    /* Both are already normalized (uppercase), so direct compare is correct. */
    size_t i;
    for (i = 0; i < SENTINEL_MAX_PATH; i++) {
        if (a[i] != b[i])
            return (int)a[i] - (int)b[i];
        if (a[i] == L'\0')
            return 0;
    }
    return 0;
}

/* ----------------------------------------------------------------------- */
/* Public API                                                              */
/* ----------------------------------------------------------------------- */

int blocklist_init(
    BLOCKLIST   *bl,
    bl_alloc_fn  alloc_fn,
    bl_free_fn   free_fn,
    void        *alloc_ctx,
    bl_lock_fn   lock_fn,
    bl_unlock_fn unlock_fn,
    void        *lock_ctx)
{
    if (!bl || !alloc_fn || !free_fn || !lock_fn || !unlock_fn)
        return BL_ERR_NULL_ARG;

    bl->head      = NULL;
    bl->count     = 0;
    bl->alloc     = alloc_fn;
    bl->free_fn   = free_fn;
    bl->alloc_ctx = alloc_ctx;
    bl->lock      = lock_fn;
    bl->unlock    = unlock_fn;
    bl->lock_ctx  = lock_ctx;

    return BL_SUCCESS;
}

void blocklist_destroy(BLOCKLIST *bl)
{
    BL_ENTRY *cur, *next;
    unsigned long lock_state;

    if (!bl) return;

    lock_state = bl->lock(bl->lock_ctx);

    cur = bl->head;
    while (cur) {
        next = cur->next;
        bl->free_fn(bl->alloc_ctx, cur);
        cur = next;
    }
    bl->head  = NULL;
    bl->count = 0;

    bl->unlock(bl->lock_ctx, lock_state);
}

int blocklist_add(BLOCKLIST *bl, const WCHAR *path)
{
    WCHAR *normalized;
    BL_ENTRY *entry, *cur, *prev;
    unsigned long lock_state;
    int cmp, rc;

    if (!bl || !path) return BL_ERR_NULL_ARG;

    normalized = (WCHAR *)bl->alloc(bl->alloc_ctx, SENTINEL_MAX_PATH * sizeof(WCHAR));
    if (!normalized) return BL_ERR_ALLOC_FAIL;

    rc = bl_normalize_path(normalized, path);
    if (rc != BL_SUCCESS) {
        bl->free_fn(bl->alloc_ctx, normalized);
        return rc;
    }

    lock_state = bl->lock(bl->lock_ctx);

    /* Walk the sorted list to find the insert point. */
    prev = NULL;
    cur  = bl->head;
    while (cur) {
        cmp = bl_compare(normalized, cur->path);
        if (cmp == 0) {
            /* Duplicate. */
            bl->unlock(bl->lock_ctx, lock_state);
            bl->free_fn(bl->alloc_ctx, normalized);
            return BL_ERR_DUPLICATE;
        }
        if (cmp < 0)
            break;  /* Insert before cur. */
        prev = cur;
        cur  = cur->next;
    }

    /* Allocate new entry. */
    entry = (BL_ENTRY *)bl->alloc(bl->alloc_ctx, sizeof(BL_ENTRY));
    if (!entry) {
        bl->unlock(bl->lock_ctx, lock_state);
        bl->free_fn(bl->alloc_ctx, normalized);
        return BL_ERR_ALLOC_FAIL;
    }

    /* Copy normalized path. */
    memcpy(entry->path, normalized, SENTINEL_MAX_PATH * sizeof(WCHAR));
    entry->next = cur;

    /* Link into list. */
    if (prev)
        prev->next = entry;
    else
        bl->head = entry;

    bl->count++;
    bl->unlock(bl->lock_ctx, lock_state);
    bl->free_fn(bl->alloc_ctx, normalized);
    return BL_SUCCESS;
}

int blocklist_remove(BLOCKLIST *bl, const WCHAR *path)
{
    WCHAR *normalized;
    BL_ENTRY *cur, *prev;
    unsigned long lock_state;
    int cmp, rc;

    if (!bl || !path) return BL_ERR_NULL_ARG;

    normalized = (WCHAR *)bl->alloc(bl->alloc_ctx, SENTINEL_MAX_PATH * sizeof(WCHAR));
    if (!normalized) return BL_ERR_ALLOC_FAIL;

    rc = bl_normalize_path(normalized, path);
    if (rc != BL_SUCCESS) {
        bl->free_fn(bl->alloc_ctx, normalized);
        return rc;
    }

    lock_state = bl->lock(bl->lock_ctx);

    prev = NULL;
    cur  = bl->head;
    while (cur) {
        cmp = bl_compare(normalized, cur->path);
        if (cmp == 0) {
            /* Found — unlink and free. */
            if (prev)
                prev->next = cur->next;
            else
                bl->head = cur->next;

            bl->free_fn(bl->alloc_ctx, cur);
            bl->count--;
            bl->unlock(bl->lock_ctx, lock_state);
            bl->free_fn(bl->alloc_ctx, normalized);
            return BL_SUCCESS;
        }
        if (cmp < 0)
            break;  /* Past the sorted position — not found. */
        prev = cur;
        cur  = cur->next;
    }

    bl->unlock(bl->lock_ctx, lock_state);
    bl->free_fn(bl->alloc_ctx, normalized);
    return BL_ERR_NOT_FOUND;
}

static int blocklist_lookup_normalized(BLOCKLIST *bl, const WCHAR *normalized)
{
    BL_ENTRY *cur;
    unsigned long lock_state;
    int cmp;

    lock_state = bl->lock(bl->lock_ctx);

    cur = bl->head;
    while (cur) {
        cmp = bl_compare(normalized, cur->path);
        if (cmp == 0) {
            bl->unlock(bl->lock_ctx, lock_state);
            return 1;  /* BLOCKED */
        }
        if (cmp < 0)
            break;  /* Past sorted position. */
        cur = cur->next;
    }

    bl->unlock(bl->lock_ctx, lock_state);
    return 0;  /* NOT BLOCKED */
}

int blocklist_contains(BLOCKLIST *bl, const WCHAR *path)
{
    WCHAR *normalized;
    int rc, found;

    if (!bl || !path) return 0;

    normalized = (WCHAR *)bl->alloc(bl->alloc_ctx, SENTINEL_MAX_PATH * sizeof(WCHAR));
    if (!normalized) return 0;

    rc = bl_normalize_path(normalized, path);
    if (rc != BL_SUCCESS) {
        bl->free_fn(bl->alloc_ctx, normalized);
        return 0;
    }

    found = blocklist_lookup_normalized(bl, normalized);
    bl->free_fn(bl->alloc_ctx, normalized);
    return found;
}

int blocklist_contains_n(BLOCKLIST *bl, const WCHAR *path, size_t wchar_len)
{
    WCHAR *normalized;
    int rc, found;

    if (!bl || !path) return 0;

    normalized = (WCHAR *)bl->alloc(bl->alloc_ctx, SENTINEL_MAX_PATH * sizeof(WCHAR));
    if (!normalized) return 0;

    rc = bl_normalize_path_n(normalized, path, wchar_len);
    if (rc != BL_SUCCESS) {
        bl->free_fn(bl->alloc_ctx, normalized);
        return 0;
    }

    found = blocklist_lookup_normalized(bl, normalized);
    bl->free_fn(bl->alloc_ctx, normalized);
    return found;
}

unsigned int blocklist_count(BLOCKLIST *bl)
{
    unsigned int n;
    unsigned long lock_state;
    if (!bl) return 0;

    lock_state = bl->lock(bl->lock_ctx);
    n = bl->count;
    bl->unlock(bl->lock_ctx, lock_state);
    return n;
}
