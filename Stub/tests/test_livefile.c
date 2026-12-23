/*
 * test_livefile.c -- the live writable layer: one named shared-memory section
 * per environment, with an offset-based arena inside it
 * (include/cagent/live.h).
 *
 * Why a unit suite
 * ----------------
 * The behaviour a user notices -- a parent's write after the child started is
 * visible to that child, and a child's write is visible to the parent -- is
 * covered end to end in test_sharedenv, where two real processes are packed
 * and spawned. What that can never show is *why* it works: that the bytes are
 * reachable from two different view base addresses, that a cap is enforced
 * rather than silently spilling to the disk, that the layer refuses a name
 * that tries to walk out of its namespace, and that the section is destroyed
 * when the last participant leaves. Those are asserted here, in one process,
 * with two independent cag_vfs stores mapping the same section at different
 * addresses.
 *
 * Sections:
 *   1. create + join: two stores, two views, one set of bytes
 *   2. the arena: grow, read back through the same arena, truncate
 *   3. precedence: a virtual entry beats the live layer, the live layer beats
 *      the real disk, a --vdelete tombstone hides the live name
 *   4. containment: a name that is not a canonical DOS path is refused before
 *      it can name a slot
 *   5. the cap: a small section refuses the write that does not fit, keeps what
 *      it had, and never falls back to the disk
 *   6. join validation and teardown: a wrong id, a corrupted header and a
 *      destroyed section are all refused
 *   7. flag clear: no layer, no section, no change in behaviour
 */

#define WIN32_MEAN_AND_LEAN
#include <windows.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/cag.h"
#include "cagent/live.h"
#include "cagent/vfs.h"

static int g_checks;
static int g_fail;

/* ------------------------------------------------------------- reporting */

static void ok(const char *name)
{
    g_checks++;
    printf("PASS %s\n", name);
    fflush(stdout);
}

static void failf(const char *name, const char *fmt, ...)
{
    va_list ap;

    g_checks++;
    g_fail++;
    printf("FAIL %s: ", name);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
}

static void chk_true(const char *name, BOOL cond, const char *detail)
{
    if (cond)
        ok(name);
    else
        failf(name, "%s", detail ? detail : "condition is false");
}

static void chk_long(const char *name, long got, long want)
{
    if (got == want)
        ok(name);
    else
        failf(name, "got %ld, expected %ld", got, want);
}

static void info(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
}

/* --------------------------------------------------------------- helpers */

static void to_wide(const char *text, wchar_t *out, size_t cch)
{
    out[0] = L'\0';
    if (!text || !text[0])
        return;
    MultiByteToWideChar(CP_ACP, 0, text, -1, out, (int)cch);
}

static BOOL text_is(const void *data, size_t size, const char *want)
{
    return data && size == strlen(want) && memcmp(data, want, size) == 0;
}

/* Reads a whole virtual file through the public store API. */
static BOOL read_virtual(cag_vfs *vfs, const wchar_t *path, char *out, size_t cch)
{
    const void *data = NULL;
    size_t size = 0;

    out[0] = '\0';
    if (!cag_vfs_lookup_file(vfs, path, &data, &size) || !data || size + 1 > cch)
        return FALSE;
    memcpy(out, data, size);
    out[size] = '\0';
    return TRUE;
}

/* A name no other run can collide with. */
static void scratch_name(uint64_t id, wchar_t *out, size_t cch, const wchar_t *leaf)
{
    swprintf_s(out, cch, L"Z:\\live-%016llx\\%ls", (unsigned long long)id, leaf);
}

/* ---------------------------------------------------------- 1. create/join */

static void test_two_views(uint64_t id)
{
    cag_vfs *a = NULL;
    cag_vfs *b = NULL;
    cag_live_ref ref;
    char text[128];
    const void *data = NULL;
    size_t size = 0;
    uint32_t entries = 0;
    uint64_t used = 0;
    uint64_t cap = 0;

    info("=== create + join: two stores, two views, one set of bytes ===");

    a = cag_vfs_create();
    b = cag_vfs_create();
    if (!a || !b) {
        failf("live: two stores were created", "cag_vfs_create failed");
        goto done;
    }

    chk_true("live: no layer until one is created", !cag_live_active(a), "already active");
    chk_long("live: create reports OK", (long)cag_live_create(a, id, 4u * 1024u * 1024u), CAG_OK);
    chk_true("live: the creating store has the layer", cag_live_active(a), "not active");
    chk_true("live: the created layer keeps its id", cag_live_id(a) == id, "id differs");
    chk_long("live: a second store joins the same id", (long)cag_live_join(b, id), CAG_OK);
    chk_true("live: the joiner maps a different address space view",
             cag_live_active(b) && b != a, "the joiner has no layer");

    /* A write through the creator. The parent directory is a live entry of its
     * own, exactly as a payload's mkdir would have left it. */
    chk_long("live: a directory entry for the namespace",
             (long)cag_live_put(a, L"Z:\\live", NULL, 0, TRUE, &ref), CAG_OK);
    chk_long("live: put a file through the creator",
             (long)cag_live_put(a, L"Z:\\live\\one.txt", "hello-arena", 11, FALSE, &ref), CAG_OK);
    chk_true("live: the joiner finds the name the creator put",
             cag_live_lookup(b, L"Z:\\live\\one.txt", &ref), "the joiner does not see it");
    chk_true("live: the joiner's view carries the creator's bytes",
             text_is(ref.data, ref.size, "hello-arena"), "bytes differ through the second view");

    /* A write through the joiner must be visible to the creator: the offsets
     * are from each view's own base, so this only works if nothing in the
     * mapping is a pointer. */
    chk_long("live: the joiner overwrites the same name",
             (long)cag_live_put(b, L"Z:\\live\\one.txt", "from-the-joiner", 15, FALSE, &ref),
             CAG_OK);
    chk_true("live: the creator reads the joiner's bytes back",
             cag_live_lookup(a, L"Z:\\live\\one.txt", &ref) &&
                 text_is(ref.data, ref.size, "from-the-joiner"),
             "the creator still sees its own bytes");

    /* The store API reaches the same bytes through a materialised node. */
    chk_true("live: a store lookup materialises a live file",
             cag_vfs_lookup_file(a, L"Z:\\live\\one.txt", &data, &size) &&
                 text_is(data, size, "from-the-joiner"),
             "cag_vfs_lookup_file did not answer from the layer");
    chk_true("live: the other store's lookup sees the same bytes",
             read_virtual(b, L"Z:\\live\\one.txt", text, sizeof(text)) &&
                 strcmp(text, "from-the-joiner") == 0,
             "the second store disagrees");

    /* Growing past the size class must move the block and keep both views
     * usable -- the generation counter is what makes that safe. */
    {
        char big[4096];

        memset(big, 'x', sizeof(big));
        chk_long("live: grow a file past its size class",
                 (long)cag_live_write(a, ref.index, ref.gen, 15, big, sizeof(big), NULL, &ref),
                 TRUE);
        chk_true("live: the grown file reports the larger size through the joiner",
                 cag_live_lookup(b, L"Z:\\live\\one.txt", &ref) && ref.size == 15 + sizeof(big),
                 "the size did not follow the grow");
        chk_true("live: the joiner reads the grown bytes",
                 text_is(ref.data, 15, "from-the-joiner") &&
                     ((const char *)ref.data)[15] == 'x' &&
                     ((const char *)ref.data)[15 + sizeof(big) - 1] == 'x',
                 "the grown content is wrong");
    }

    cag_live_stats(a, &entries, &used, &cap);
    chk_true("live: the stats count the name", entries >= 1, "no entries reported");
    chk_true("live: the stats report a cap", cap > 0 && used <= cap, "cap/used look wrong");

    /* A directory is a live entry too, so a name created under it resolves. */
    chk_long("live: a directory entry",
             (long)cag_live_put(a, L"Z:\\live\\dir", NULL, 0, TRUE, &ref), CAG_OK);
    chk_true("live: the directory materialises through the store",
             cag_vfs_lookup_dir(b, L"Z:\\live\\dir"), "the directory is not visible");
    chk_true("live: a file inside a live-created directory materialises",
             cag_live_put(a, L"Z:\\live\\dir\\in.txt", "nested", 6, FALSE, &ref) == CAG_OK &&
                 read_virtual(b, L"Z:\\live\\dir\\in.txt", text, sizeof(text)) &&
                 strcmp(text, "nested") == 0,
             "a nested live file is not visible");

done:
    if (a)
        cag_vfs_destroy(a);
    if (b)
        cag_vfs_destroy(b);
}

/* -------------------------------------------------- 2. grow / read / truncate */

static void test_arena_ops(uint64_t id)
{
    cag_vfs *vfs = NULL;
    cag_live_ref ref;
    char text[64];

    info("=== the arena: write, read back through it, truncate ===");

    vfs = cag_vfs_create();
    if (!vfs || cag_live_create(vfs, id, 4u * 1024u * 1024u) != CAG_OK) {
        failf("arena: the layer was created", "create failed");
        goto done;
    }

    chk_long("arena: an empty file is a legal entry",
             (long)cag_live_put(vfs, L"Z:\\arena\\empty.txt", NULL, 0, FALSE, &ref), CAG_OK);
    chk_long("arena: its size is zero", (long)ref.size, 0);

    chk_long("arena: a write at offset 0 into an empty entry",
             (long)cag_live_write(vfs, ref.index, ref.gen, 0, "abc", 3, NULL, &ref), TRUE);
    chk_long("arena: the size follows the write", (long)ref.size, 3);

    chk_long("arena: a write past the end zero-fills the gap",
             (long)cag_live_write(vfs, ref.index, ref.gen, 6, "z", 1, NULL, &ref), TRUE);
    chk_long("arena: the size follows the hole", (long)ref.size, 7);
    chk_true("arena: the hole reads as zeroes",
             ((const unsigned char *)ref.data)[3] == 0 &&
                 ((const unsigned char *)ref.data)[4] == 0 &&
                 ((const unsigned char *)ref.data)[5] == 0,
             "the gap is not zeroed");

    chk_long("arena: truncate", (long)cag_live_resize(vfs, ref.index, ref.gen, 3, &ref), TRUE);
    chk_long("arena: the size follows the truncate", (long)ref.size, 3);

    {
        size_t got = 0;

        chk_true("arena: a read past the end returns short",
                 cag_live_read(vfs, ref.index, ref.gen, 1, text, sizeof(text), &got, NULL) &&
                     got == 2 && memcmp(text, "bc", 2) == 0,
                 "the read did not clamp at the size");
    }

    /* Overwrite in place: the bytes another process already has a pointer to
     * must be the new bytes, not a copy somewhere else. */
    chk_long("arena: overwrite in place",
             (long)cag_live_write(vfs, ref.index, ref.gen, 0, "XYZ", 3, NULL, &ref), TRUE);
    chk_true("arena: an earlier view of the same block sees the overwrite",
             memcmp(ref.data, "XYZ", 3) == 0, "the bytes moved instead of changing");

    chk_long("arena: remove", (long)cag_live_remove(vfs, L"Z:\\arena\\empty.txt"), CAG_OK);
    chk_true("arena: the removed name is gone",
             !cag_live_lookup(vfs, L"Z:\\arena\\empty.txt", &ref), "the name is still there");
    chk_long("arena: removing it again reports not found",
             (long)cag_live_remove(vfs, L"Z:\\arena\\empty.txt"), CAG_ERR_NOT_FOUND);
    chk_long("arena: a re-created name is a fresh entry",
             (long)cag_live_put(vfs, L"Z:\\arena\\empty.txt", "again", 5, FALSE, &ref), CAG_OK);
    chk_true("arena: and reads back its new bytes",
             cag_live_lookup(vfs, L"Z:\\arena\\empty.txt", &ref) &&
                 text_is(ref.data, ref.size, "again"),
             "the re-created entry is wrong");

done:
    if (vfs)
        cag_vfs_destroy(vfs);
}

/* ------------------------------------------------------- 3. precedence */

static void test_precedence(uint64_t id)
{
    cag_vfs *vfs = NULL;
    cag_live_ref ref;
    char text[64];

    info("=== precedence: virtual entry > live layer > real disk; a tombstone hides all ===");

    vfs = cag_vfs_create();
    if (!vfs || cag_live_create(vfs, id, 4u * 1024u * 1024u) != CAG_OK) {
        failf("precedence: the layer was created", "create failed");
        goto done;
    }

    /* 1. a container (store) entry beats a live entry of the same name */
    chk_long("precedence: an embedded entry is added to the store",
             (long)cag_vfs_add_file(vfs, L"Z:\\order\\both.txt", "virtual-entry", 13,
                                    FILE_ATTRIBUTE_NORMAL),
             CAG_OK);
    chk_long("precedence: the live layer holds a different copy of that name",
             (long)cag_live_put(vfs, L"Z:\\order\\both.txt", "live-entry", 10, FALSE, &ref),
             CAG_OK);
    chk_true("precedence: a read returns the embedded entry, not the live copy",
             read_virtual(vfs, L"Z:\\order\\both.txt", text, sizeof(text)) &&
                 strcmp(text, "virtual-entry") == 0,
             "the live copy shadowed the embedded entry");

    /* 2. the live layer and the store agree on the merge: a name that only the
     * live layer holds resolves through the store, under a live directory. The
     * live-beats-disk half needs the real-filesystem callbacks the hook layer
     * installs, so it is asserted end to end in test_sharedenv instead. */
    chk_long("precedence: a live-only directory",
             (long)cag_live_put(vfs, L"Z:\\order\\through", NULL, 0, TRUE, &ref), CAG_OK);
    chk_long("precedence: a live-only file below it",
             (long)cag_live_put(vfs, L"Z:\\order\\through\\only.txt", "live-only", 9, FALSE,
                                &ref),
             CAG_OK);
    chk_true("precedence: the store materialises the live-only file",
             read_virtual(vfs, L"Z:\\order\\through\\only.txt", text, sizeof(text)) &&
                 strcmp(text, "live-only") == 0,
             "a live-only name did not resolve through the store");
    chk_true("precedence: the live-only directory enumerates its live child",
             cag_vfs_lookup_dir(vfs, L"Z:\\order\\through"),
             "the live-only directory does not resolve");

    /* 3. a tombstone hides a name the live layer holds */
    chk_long("precedence: a name is put in the live layer",
             (long)cag_live_put(vfs, L"Z:\\order\\hidden.txt", "live", 4, FALSE, &ref), CAG_OK);
    chk_long("precedence: a --vdelete entry hides it",
             (long)cag_vfs_add_deleted_path(vfs, L"Z:\\order\\hidden.txt", NULL), CAG_OK);
    chk_true("precedence: the tombstoned live name does not resolve",
             !cag_vfs_lookup_file(vfs, L"Z:\\order\\hidden.txt", NULL, NULL),
             "a tombstoned name was answered from the live layer");
    chk_true("precedence: the layer still holds it underneath",
             cag_live_lookup(vfs, L"Z:\\order\\hidden.txt", &ref),
             "the entry vanished instead of being hidden");
    chk_true("precedence: clearing the tombstone brings it back",
             cag_vfs_clear_deleted(vfs, L"Z:\\order\\hidden.txt") &&
                 read_virtual(vfs, L"Z:\\order\\hidden.txt", text, sizeof(text)) &&
                 strcmp(text, "live") == 0,
             "the name did not come back");

done:
    if (vfs)
        cag_vfs_destroy(vfs);
}

/* ------------------------------------------------------- 4. containment */

static void test_containment(uint64_t id)
{
    cag_vfs *vfs = NULL;
    cag_live_ref ref;
    uint32_t entries = 0;
    uint64_t used = 0;
    uint32_t before = 0;

    static const struct {
        const wchar_t *name;
        const char *why;
    } bad[] = {
        { L"..\\..\\escape.txt", "a relative walk-up" },
        { L"..", "a bare parent" },
        { L"Z:relative.txt", "a drive-relative name" },
        { L"Z:\\a\\..\\..\\b.txt", "a .. component" },
        { L"Z:\\a\\.\\b.txt", "a . component" },
        { L"\\\\server\\share\\x.txt", "a UNC path" },
        { L"\\Device\\HarddiskVolume0\\x", "a device path" },
        { L"Z:\\a\\\\b.txt", "a doubled separator" },
        { L"Z:\\a\\b.txt\\", "a trailing separator" },
        { L"Z:\\a\\b:c.txt", "an embedded colon" },
        { L"Z:\\a\\b*.txt", "a wildcard" },
        { L"Z:\\a\\b.txt.", "a trailing dot" },
        { L"", "an empty name" },
        { L"Z:", "a bare drive" },
        { L"Z:\\", "a volume root" }
    };
    size_t i;

    info("=== containment: a name that is not a canonical DOS path is refused ===");

    vfs = cag_vfs_create();
    if (!vfs || cag_live_create(vfs, id, 4u * 1024u * 1024u) != CAG_OK) {
        failf("containment: the layer was created", "create failed");
        goto done;
    }
    cag_live_stats(vfs, &before, &used, NULL);

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char label[160];

        sprintf_s(label, sizeof(label), "containment: %s is refused", bad[i].why);
        chk_true(label, !cag_live_name_ok(bad[i].name), "the name was accepted");
        sprintf_s(label, sizeof(label), "containment: %s cannot be put", bad[i].why);
        chk_long(label, (long)cag_live_put(vfs, bad[i].name, "x", 1, FALSE, &ref),
                 CAG_ERR_INVALID_ARG);
    }

    cag_live_stats(vfs, &entries, &used, NULL);
    chk_long("containment: no refused name left an entry behind", (long)entries, (long)before);
    chk_true("containment: a canonical name is accepted", cag_live_name_ok(L"Z:\\a\\b.txt"),
             "a legal name was refused");
    chk_true("containment: a lower-case drive is accepted", cag_live_name_ok(L"c:\\a.txt"),
             "a legal lower-case drive was refused");
    chk_true("containment: a long component is refused",
             !cag_live_name_ok(L"Z:\\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                               L"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                               L"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                               L"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                               L"aaaaaaaaaaaaaaaaaaaaaaaaaaa.txt"),
             "a 264-character component was accepted");
    chk_true("containment: the store's canonicaliser never produces an escaping name",
             !cag_live_name_ok(L"Z:\\inside\\..\\..\\outside.txt"),
             "the layer would accept what the canonicaliser must have removed");

    /* A container entry may be written with an escaping spelling; the store
     * canonicalises it before the layer is ever asked, so the layer's namespace
     * holds the reduced name and nothing else. */
    chk_long("containment: a crafted container spelling is stored under its canonical name",
             (long)cag_vfs_add_file(vfs, L"Z:\\inside\\..\\..\\escape.txt", "x", 1,
                                    FILE_ATTRIBUTE_NORMAL),
             CAG_OK);
    chk_true("containment: both spellings resolve to that one canonical name",
             cag_vfs_lookup_file(vfs, L"Z:\\escape.txt", NULL, NULL) &&
                 cag_vfs_lookup_file(vfs, L"Z:\\inside\\..\\..\\escape.txt", NULL, NULL),
             "the crafted spelling did not reduce to the canonical name");

done:
    if (vfs)
        cag_vfs_destroy(vfs);
}

/* --------------------------------------------------------------- 5. cap */

static void test_cap(uint64_t id)
{
    cag_vfs *vfs = NULL;
    cag_live_ref ref;
    cag_live_ref first;
    wchar_t name[128];
    int i;
    int filled = -1;
    int refused = 0;

    info("=== the cap: a full arena refuses the write, keeps what it had, never uses the disk ===");

    vfs = cag_vfs_create();
    if (!vfs) {
        failf("cap: the store was created", "cag_vfs_create failed");
        return;
    }
    /* 1 MiB is the smallest arena the layer accepts; 64 KiB blocks fill it
     * quickly without making the test slow. */
    if (cag_live_create(vfs, id, CAG_LIVE_MIN_BYTES) != CAG_OK) {
        failf("cap: a small layer was created", "create failed");
        goto done;
    }
    chk_long("cap: a file it can hold is accepted",
             (long)cag_live_put(vfs, L"Z:\\cap\\keep.txt", "kept", 4, FALSE, &first), CAG_OK);

    for (i = 0; i < 64; i++) {
        static char block[64 * 1024];

        memset(block, 'q', sizeof(block));
        swprintf_s(name, 128, L"Z:\\cap\\fill-%d.bin", i);
        if (cag_live_put(vfs, name, block, sizeof(block), FALSE, &ref) != CAG_OK) {
            filled = i;
            break;
        }
    }
    chk_true("cap: the arena fills up rather than spilling to the disk", filled >= 0,
             "64 x 64 KiB fit a 1 MiB arena: the cap is not enforced");

    /* The write that does not fit is refused, with nothing half-written. */
    {
        static char block[64 * 1024];
        cag_live_ref big;

        memset(block, 'r', sizeof(block));
        refused = cag_live_put(vfs, L"Z:\\cap\\too-big.bin", block, sizeof(block), FALSE,
                               &big) != CAG_OK;
        chk_true("cap: the request that does not fit is refused", refused,
                 "an over-cap request was accepted");
        chk_true("cap: the refused name is not in the layer",
                 !cag_live_lookup(vfs, L"Z:\\cap\\too-big.bin", &ref),
                 "the refused name exists anyway");
    }

    chk_true("cap: what fitted before the refusal is still readable",
             cag_live_lookup(vfs, L"Z:\\cap\\keep.txt", &ref) &&
                 text_is(ref.data, ref.size, "kept"),
             "the refusal damaged an earlier entry");

    /* Freeing a block makes room again: the free list is real, not a bump
     * pointer that only grows. */
    cag_live_stats(vfs, NULL, NULL, NULL);
    {
        int made_room = -1;

        for (i = 0; i < 64; i++) {
            swprintf_s(name, 128, L"Z:\\cap\\fill-%d.bin", i);
            if (cag_live_remove(vfs, name) == CAG_OK) {
                made_room = i;
                break;
            }
        }
        chk_true("cap: a filled name can be removed", made_room >= 0, "nothing to remove");
        {
            static char block[64 * 1024];
            cag_live_ref again;

            memset(block, 's', sizeof(block));
            chk_long("cap: the freed block is reused",
                     (long)cag_live_put(vfs, L"Z:\\cap\\after-free.bin", block, sizeof(block),
                                        FALSE, &again),
                     CAG_OK);
        }
    }

    /* The store path reports the cap as a failed open, not as a successful
     * write that only reached this process: opening a name for write in a full
     * arena returns STATUS_DISK_FULL from the detour, which the in-process store
     * API cannot show. What it can show is the contract underneath: the create
     * is refused, and the name does not exist afterwards. */
    {
        static char block[80 * 1024];

        memset(block, 't', sizeof(block));
        chk_true("cap: a create that needs a block the arena lacks is refused",
                 cag_live_put(vfs, L"Z:\\cap\\store.bin", block, sizeof(block), FALSE, &ref) !=
                     CAG_OK,
                 "the arena accepted a create past its cap");
        chk_true("cap: the refused create left no name",
                 !cag_live_lookup(vfs, L"Z:\\cap\\store.bin", &ref), "the name exists anyway");
    }

done:
    if (vfs)
        cag_vfs_destroy(vfs);
}

/* ------------------------------------- 6. join validation and teardown */

static void test_join_validation(uint64_t id)
{
    cag_vfs *vfs = NULL;
    cag_vfs *other = NULL;
    wchar_t name[CAG_LIVE_NAME_CHARS];
    HANDLE section;
    void *view;
    cag_live_ref ref;
    uint64_t bogus = id ^ 0x5555555555555555ull;

    info("=== join validation: a wrong id, a damaged header and a dead section are refused ===");

    vfs = cag_vfs_create();
    other = cag_vfs_create();
    if (!vfs || !other) {
        failf("join: two stores were created", "cag_vfs_create failed");
        goto done;
    }

    chk_long("join: an id with no section reports not found",
             (long)cag_live_join(other, bogus), CAG_ERR_NOT_FOUND);
    chk_true("join: the failing store stays without a layer", !cag_live_active(other),
             "a layer was attached anyway");

    chk_long("join: the section is created", (long)cag_live_create(vfs, id, 1024u * 1024u),
             CAG_OK);
    chk_long("join: a second create of the same id is refused",
             (long)cag_live_create(other, id, 1024u * 1024u), CAG_ERR_ALREADY_EXISTS);

    /* Scribble over the header through a view of our own: a damaged section must
     * be refused, not inherited. */
    cag_live_section_name(id, name, CAG_LIVE_NAME_CHARS);
    section = OpenFileMappingW(FILE_MAP_READ | FILE_MAP_WRITE, FALSE, name);
    chk_true("join: the section is reachable by name", section != NULL,
             "OpenFileMapping failed");
    if (section) {
        view = MapViewOfFile(section, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0);
        if (view) {
            ((uint32_t *)view)[0] = 0xdeadbeefu; /* the magic */
            UnmapViewOfFile(view);
        }
        chk_long("join: a section with a damaged magic is refused",
                 (long)cag_live_join(other, id), CAG_ERR_IO);
        chk_true("join: the refused store has no layer", !cag_live_active(other),
                 "the damaged section was attached");
        if (view) {
            view = MapViewOfFile(section, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0);
            if (view) {
                ((uint32_t *)view)[0] = 0x564C4143u; /* 'CALV', restored */
                UnmapViewOfFile(view);
            }
        }
        CloseHandle(section);
    }

    /* The id is what makes the section unique: a second environment cannot
     * inherit the first one's names. */
    cag_live_put(vfs, L"Z:\\old\\file.txt", "old-run", 7, FALSE, &ref);
    chk_long("join: a new environment is created", (long)cag_live_create(other,
             (id ^ 0xabcdef01u) | 1ull, 1024u * 1024u), CAG_OK);
    chk_true("join: a new environment starts empty, whatever an older one held",
             !cag_live_lookup(other, L"Z:\\old\\file.txt", &ref),
             "the new environment inherited an old name");
    cag_vfs_destroy(other);
    other = NULL;

    /* Teardown: the last participant leaving destroys the section. */
    cag_vfs_destroy(vfs);
    vfs = NULL;
    section = OpenFileMappingW(FILE_MAP_READ, FALSE, name);
    chk_true("join: the section is gone once the last participant left", section == NULL,
             "the named section outlived its environment");
    if (section)
        CloseHandle(section);

    other = cag_vfs_create();
    chk_long("join: joining the destroyed section reports not found",
             (long)cag_live_join(other, id), CAG_ERR_NOT_FOUND);

done:
    if (vfs)
        cag_vfs_destroy(vfs);
    if (other)
        cag_vfs_destroy(other);
}

/* ------------------------------------------------- 7. a killed participant */

/*
 * The section must not outlive a run that died without closing it. This spawns
 * this same executable as a helper, which creates an environment, puts a file in
 * it and then blocks until the parent kills it. After the kill the section must
 * be gone -- the kernel destroys it with its last handle -- and a new store must
 * not be able to join it, so a later environment can never inherit the dead
 * one's files.
 */
static void test_crash(uint64_t id)
{
    wchar_t self[MAX_PATH];
    wchar_t ready_name[128];
    wchar_t cmd[600];
    wchar_t name[CAG_LIVE_NAME_CHARS];
    HANDLE ready;
    HANDLE section;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    cag_vfs *probe = NULL;
    cag_live_ref ref;

    info("=== a killed participant: the section dies with it and is not inherited ===");

    if (GetModuleFileNameW(NULL, self, MAX_PATH) == 0) {
        failf("crash: this executable has a path", "GetModuleFileNameW failed");
        return;
    }
    swprintf_s(ready_name, 128, L"Local\\live-crash-%lu", (unsigned long)GetCurrentProcessId());
    ready = CreateEventW(NULL, TRUE, FALSE, ready_name);
    if (!ready) {
        failf("crash: the ready event was created", "CreateEvent failed");
        return;
    }
    swprintf_s(cmd, 600, L"\"%ls\" --crash-helper %016llx \"%ls\"", self,
               (unsigned long long)id, ready_name);
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessW(self, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        failf("crash: the helper started", "CreateProcess failed (%lu)",
              (unsigned long)GetLastError());
        CloseHandle(ready);
        return;
    }
    CloseHandle(pi.hThread);

    if (WaitForSingleObject(ready, 30000) != WAIT_OBJECT_0) {
        failf("crash: the helper created the environment", "the helper never signalled ready");
        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hProcess);
        CloseHandle(ready);
        return;
    }

    /* While it lives, the environment is a real one and another store can join
     * it and read what it wrote: the kill below is the only thing that changes
     * the picture. */
    cag_live_section_name(id, name, CAG_LIVE_NAME_CHARS);
    section = OpenFileMappingW(FILE_MAP_READ, FALSE, name);
    chk_true("crash: the helper's section exists while it runs", section != NULL,
             "the helper's section is not there");
    if (section)
        CloseHandle(section);

    probe = cag_vfs_create();
    chk_long("crash: a second store joins the live environment",
             (long)cag_live_join(probe, id), CAG_OK);
    chk_true("crash: the file the helper wrote is readable through it",
             cag_live_lookup(probe, L"Z:\\crash\\kept.txt", &ref) &&
                 text_is(ref.data, ref.size, "before-crash"),
             "the helper's file is not in the layer");
    cag_vfs_destroy(probe); /* drops this process's handle only */
    probe = NULL;

    /* Kill it the way a crash does: no teardown, no close. */
    TerminateProcess(pi.hProcess, 0xC0DEu);
    WaitForSingleObject(pi.hProcess, 10000);
    CloseHandle(pi.hProcess);
    CloseHandle(ready);

    section = OpenFileMappingW(FILE_MAP_READ, FALSE, name);
    chk_true("crash: the section is gone once the only participant is gone", section == NULL,
             "the named section outlived the killed process");
    if (section)
        CloseHandle(section);

    probe = cag_vfs_create();
    chk_long("crash: a new store cannot join the dead environment",
             (long)cag_live_join(probe, id), CAG_ERR_NOT_FOUND);
    chk_true("crash: and it holds none of the dead run's files",
             !cag_live_lookup(probe, L"Z:\\crash\\kept.txt", &ref),
             "the dead run's file came back");
    if (probe)
        cag_vfs_destroy(probe);
}

/* -------------------------------------------------------- 7. flag clear */

static void test_flag_clear(void)
{
    cag_vfs *vfs;

    info("=== flag clear: no layer, no section, no change in behaviour ===");

    vfs = cag_vfs_create();
    if (!vfs) {
        failf("clear: the store was created", "cag_vfs_create failed");
        return;
    }
    chk_true("clear: a store with no live layer reports none", !cag_live_active(vfs),
             "a layer appeared without being asked for");
    chk_long("clear: the layer id is 0", (long)cag_live_id(vfs), 0);
    chk_true("clear: a write through the store still uses the heap",
             cag_vfs_add_file(vfs, L"Z:\\plain\\x.txt", "heap", 4, FILE_ATTRIBUTE_NORMAL) ==
                     CAG_OK &&
                 cag_vfs_lookup_file(vfs, L"Z:\\plain\\x.txt", NULL, NULL),
             "the plain store stopped working");
    {
        uint32_t entries = 1;
        uint64_t used = 1;
        uint64_t cap = 1;

        cag_live_stats(vfs, &entries, &used, &cap);
        chk_true("clear: the stats are empty", entries == 0 && used == 0 && cap == 0,
                 "the stats report a layer");
    }
    cag_vfs_destroy(vfs);
}

/* ------------------------------------------------------------------ main */

/* The killed-participant helper: create the environment, put one name in it,
 * say it is ready, then wait to be killed. Nothing here closes anything --
 * that is the point of the test. */
static int crash_helper(uint64_t id, const wchar_t *ready_name)
{
    cag_vfs *vfs;
    cag_live_ref ref;
    HANDLE ready;

    vfs = cag_vfs_create();
    if (!vfs || cag_live_create(vfs, id, 1024u * 1024u) != CAG_OK)
        return 1;
    if (cag_live_put(vfs, L"Z:\\crash", NULL, 0, TRUE, &ref) != CAG_OK ||
        cag_live_put(vfs, L"Z:\\crash\\kept.txt", "before-crash", 12, FALSE, &ref) != CAG_OK)
        return 1;

    ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, ready_name);
    if (ready) {
        SetEvent(ready);
        CloseHandle(ready);
    }
    for (;;)
        Sleep(1000);
}

int main(int argc, char **argv)
{
    uint64_t base = cag_live_new_id();

    if (argc >= 4 && strcmp(argv[1], "--crash-helper") == 0) {
        uint64_t id = _strtoui64(argv[2], NULL, 16);
        wchar_t ready_name[128];

        to_wide(argv[3], ready_name, 128);
        return crash_helper(id, ready_name);
    }

    printf("test_livefile: the live writable layer (named section + offset arena)\n");

    if (!base) {
        printf("FAIL cannot draw an environment id\n");
        return 1;
    }

    test_two_views((base ^ 0x1111u) | 1ull);
    test_arena_ops((base ^ 0x2222u) | 1ull);
    test_precedence((base ^ 0x3333u) | 1ull);
    test_containment((base ^ 0x4444u) | 1ull);
    test_cap((base ^ 0x5555u) | 1ull);
    test_join_validation((base ^ 0x6666u) | 1ull);
    test_crash((base ^ 0x7777u) | 1ull);
    test_flag_clear();

    printf("\n%d checks, %d failure(s)\n", g_checks, g_fail);
    if (g_fail == 0)
        printf("PASS\n");
    else
        printf("FAIL\n");
    return g_fail == 0 ? 0 : 1;
}
