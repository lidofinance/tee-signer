/*
 * Runs consensus-specs ssz_static vectors for the containers the core
 * implements. For each case: snappy-decode serialized.ssz_snappy, SSZ-decode,
 * re-encode (must match byte for byte), hash_tree_root (must match roots.yaml).
 *
 * Four containers do not go through an SSZ decoder of the core:
 *   AggregateAndProof: sc_decode_aggregate_and_proof gives the root and the
 *   fields the signer reads. The form (phase0, Electra, Gloas) follows the
 *   fork directory.
 *   ContributionAndProof: sc_decode_contribution_and_proof gives the root
 *   and the fields the signer reads.
 *   SyncAggregatorSelectionData: the core takes its two fields as numbers.
 *   ExecutionPayloadEnvelope: the core takes it as sc_payload_envelope, with
 *   the variable-size fields as roots. The test splits the spec SSZ, hashes
 *   those fields with the small merkleization below, and the core computes
 *   the payload and envelope roots from the result.
 *
 * The vectors directory holds only the containers of SSZ_CONTAINERS
 * (scripts/common.sh, extracted by scripts/fetch.sh). A container directory
 * with no entry in CONTAINERS below fails the run, and so does an entry that
 * no fork of the minimal vectors has cases for: the two lists cannot drift
 * apart unseen.
 *
 * The minimal vectors are downloaded. The mainnet cases whose root depends on
 * the preset are in the repo (tests/data/ssz_static_mainnet).
 *
 * The counts file (tests/data/ssz_static_counts.txt) names the number of
 * cases of every preset, fork and container at the pinned release. The run
 * fails on any other number, on a pair the file does not name and on a named
 * pair with no cases: a fork, a suite or a container cannot go missing
 * unseen.
 *
 * usage: test_ssz_static <minimal|mainnet> <path to tests/<preset>> <counts file>
 */
#include "testutil.h"

/* 0, or -1 decode failed, -2 re-encode mismatch, -3 no rule for this fork. */
typedef int (*run_fn)(const char *fork, const uint8_t *ssz, size_t len, uint8_t root[32]);

/* The preset of the vectors: it sets the bit list and bit vector sizes. */
static const sc_preset *g_preset;

#define DEFINE_RUN(NAME, TYPE, LEN)                                                \
    static int run_##NAME(const char *fork, const uint8_t *ssz, size_t len,        \
                          uint8_t root[32])                                        \
    {                                                                              \
        TYPE v;                                                                    \
        uint8_t enc[LEN];                                                          \
        (void)fork;                                                                \
        if (sc_ssz_decode_##NAME(ssz, len, &v) != SC_OK)                           \
            return -1;                                                             \
        sc_ssz_encode_##NAME(&v, enc);                                             \
        if (memcmp(enc, ssz, LEN) != 0)                                            \
            return -2;                                                             \
        sc_htr_##NAME(&v, root);                                                   \
        return 0;                                                                  \
    }

DEFINE_RUN(checkpoint, sc_checkpoint, SC_SSZ_CHECKPOINT_LEN)
DEFINE_RUN(attestation_data, sc_attestation_data, SC_SSZ_ATTESTATION_DATA_LEN)
DEFINE_RUN(beacon_block_header, sc_beacon_block_header, SC_SSZ_BEACON_BLOCK_HEADER_LEN)
DEFINE_RUN(voluntary_exit, sc_voluntary_exit, SC_SSZ_VOLUNTARY_EXIT_LEN)
DEFINE_RUN(fork_data, sc_fork_data, SC_SSZ_FORK_DATA_LEN)
DEFINE_RUN(signing_data, sc_signing_data, SC_SSZ_SIGNING_DATA_LEN)
DEFINE_RUN(payload_attestation_data, sc_payload_attestation_data, SC_SSZ_PAYLOAD_ATTESTATION_DATA_LEN)
DEFINE_RUN(proposer_preferences, sc_proposer_preferences, SC_SSZ_PROPOSER_PREFERENCES_LEN)

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint64_t get64(const uint8_t *p)
{
    return (uint64_t)get32(p) | (uint64_t)get32(p + 4) << 32;
}

/* ---- AggregateAndProof --------------------------------------------------- */

/* The SC_AGGREGATE_* form of a fork directory, or -1. A new fork must be
 * added here by hand: its Attestation may have changed. */
static int aggregate_form(const char *fork)
{
    static const struct {
        const char *fork;
        int form;
    } FORMS[] = {
        {"phase0", SC_AGGREGATE_PHASE0},    {"altair", SC_AGGREGATE_PHASE0},
        {"bellatrix", SC_AGGREGATE_PHASE0}, {"capella", SC_AGGREGATE_PHASE0},
        {"deneb", SC_AGGREGATE_PHASE0},     {"electra", SC_AGGREGATE_ELECTRA},
        {"fulu", SC_AGGREGATE_ELECTRA},     {"gloas", SC_AGGREGATE_GLOAS},
        {"heze", SC_AGGREGATE_GLOAS},
    };
    for (size_t i = 0; i < sizeof FORMS / sizeof FORMS[0]; i++)
        if (strcmp(FORMS[i].fork, fork) == 0)
            return FORMS[i].form;
    return -1;
}

static int run_aggregate_and_proof(const char *fork, const uint8_t *ssz, size_t len,
                                   uint8_t root[32])
{
    static uint8_t scratch[SC_TYPED_SCRATCH_LEN];
    sc_aggregate_info info;
    uint8_t data[SC_SSZ_ATTESTATION_DATA_LEN];
    int form = aggregate_form(fork);

    if (form < 0)
        return -3;
    if (sc_decode_aggregate_and_proof(ssz, len, form, g_preset, scratch, &info) != SC_OK)
        return -1;
    /* The decoder keeps no bytes to encode again: compare the fields it
     * reports with the input. aggregator_index (8) | offset (4) |
     * selection_proof (96) | aggregate: offset (4) | data (128) | ... */
    sc_ssz_encode_attestation_data(&info.data, data);
    if (info.aggregator_index != get64(ssz) ||
        memcmp(info.selection_proof, ssz + 12, SC_SIGNATURE_LEN) != 0 ||
        memcmp(data, ssz + 12 + SC_SIGNATURE_LEN + 4, sizeof data) != 0)
        return -2;
    memcpy(root, info.object_root, 32);
    return 0;
}

/* ---- ContributionAndProof, SyncAggregatorSelectionData -------------------- */

/*
 * aggregator_index (8) | contribution: slot (8) | beacon_block_root (32) |
 * subcommittee_index (8) | aggregation_bits | signature (96) |
 * selection_proof (96). The decoder keeps no bytes to encode again: compare
 * the fields it reports with the input.
 */
static int run_contribution_and_proof(const char *fork, const uint8_t *ssz, size_t len,
                                      uint8_t root[32])
{
    sc_contribution_info info;

    (void)fork;
    if (sc_decode_contribution_and_proof(ssz, len, g_preset, &info) != SC_OK)
        return -1;
    if (len < 56 + 2 * SC_SIGNATURE_LEN || info.aggregator_index != get64(ssz) ||
        info.slot != get64(ssz + 8) || memcmp(info.beacon_block_root, ssz + 16, 32) != 0 ||
        info.subcommittee_index != get64(ssz + 48) ||
        memcmp(info.selection_proof, ssz + len - SC_SIGNATURE_LEN, SC_SIGNATURE_LEN) != 0)
        return -2;
    memcpy(root, info.object_root, 32);
    return 0;
}

/* slot (8) | subcommittee_index (8). */
static int run_sync_aggregator_selection_data(const char *fork, const uint8_t *ssz, size_t len,
                                              uint8_t root[32])
{
    (void)fork;
    if (len != 16)
        return -1;
    sc_htr_sync_aggregator_selection_data(get64(ssz), get64(ssz + 8), root);
    return 0;
}

/* ---- ExecutionPayloadEnvelope -------------------------------------------- */
/*
 * A small recursive merkleization for the variable-size fields the core
 * takes as roots, written apart from src/. Only sha256 is shared:
 * sc_compute_signing_root is sha256 of its two 32-byte inputs.
 */
static void hash2(const uint8_t a[32], const uint8_t b[32], uint8_t out[32])
{
    uint8_t x[32], y[32];
    memcpy(x, a, 32);
    memcpy(y, b, 32);
    sc_compute_signing_root(x, y, out);
}

/* Root of an all-zero tree of the given depth (0..63). */
static const uint8_t *zero_root(int depth)
{
    static uint8_t z[64][32];
    static int ready;
    if (!ready) {
        for (int i = 1; i < 64; i++)
            hash2(z[i - 1], z[i - 1], z[i]);
        ready = 1;
    }
    return z[depth];
}

/* Root of a tree of the given depth: the first n leaves are chunks, the
 * rest are zero. */
static void merkle(const uint8_t *chunks, size_t n, int depth, uint8_t out[32])
{
    uint8_t l[32], r[32];
    size_t half;
    if (n == 0) {
        memcpy(out, zero_root(depth), 32);
        return;
    }
    if (depth == 0) {
        memcpy(out, chunks, 32);
        return;
    }
    half = (size_t)1 << (depth - 1);
    merkle(chunks, n < half ? n : half, depth - 1, l);
    merkle(chunks + half * 32, n > half ? n - half : 0, depth - 1, r);
    hash2(l, r, out);
}

/* Smallest depth whose tree holds n leaves. */
static int depth_for(size_t n)
{
    int d = 0;
    while (((size_t)1 << d) < n)
        d++;
    return d;
}

/* EIP-7916 merkleize_progressive: subtrees of 1, 4, 16, ... leaves. */
static void progressive(const uint8_t *chunks, size_t n, int depth, uint8_t out[32])
{
    uint8_t l[32], r[32];
    size_t cap = (size_t)1 << depth, first = n < cap ? n : cap;
    if (n == 0) {
        memset(out, 0, 32);
        return;
    }
    merkle(chunks, first, depth, l);
    progressive(chunks + first * 32, n - first, depth + 2, r);
    hash2(l, r, out);
}

static void mix_in_length(const uint8_t root[32], uint64_t n, uint8_t out[32])
{
    uint8_t c[32] = {0};
    for (int i = 0; i < 8; i++)
        c[i] = (uint8_t)(n >> (8 * i));
    hash2(root, c, out);
}

static void *xcalloc(size_t n, size_t size)
{
    void *p = calloc(n ? n : 1, size);
    if (!p)
        abort();
    return p;
}

/* Root of a basic value or byte vector of len bytes (len at most 256). */
static void bytes_root(const uint8_t *p, size_t len, uint8_t out[32])
{
    uint8_t buf[256] = {0};
    size_t n = (len + 31) / 32;
    if (len > sizeof buf)
        abort();
    memcpy(buf, p, len);
    merkle(buf, n, depth_for(n), out);
}

/* Root of a fixed-size container of n fields (n at most 8) whose fields
 * are basic values or byte vectors of the given sizes. */
static void container_root(const uint8_t *p, const size_t *sizes, size_t n, uint8_t out[32])
{
    uint8_t fields[8][32];
    if (n > 8)
        abort();
    for (size_t i = 0; i < n; i++) {
        bytes_root(p, sizes[i], fields[i]);
        p += sizes[i];
    }
    merkle(&fields[0][0], n, depth_for(n), out);
}

/* ProgressiveList[Byte]. */
static void progressive_bytes_root(const uint8_t *p, size_t len, uint8_t out[32])
{
    size_t n = (len + 31) / 32;
    uint8_t *chunks = xcalloc(n, 32), root[32];
    if (len)
        memcpy(chunks, p, len);
    progressive(chunks, n, 0, root);
    free(chunks);
    mix_in_length(root, len, out);
}

/* ProgressiveList of a fixed-size container. -1 if len is no multiple of
 * the item size. */
static int progressive_list_root(const uint8_t *p, size_t len, const size_t *sizes,
                                 size_t nfields, uint8_t out[32])
{
    size_t item = 0, n;
    uint8_t *roots, root[32];
    for (size_t i = 0; i < nfields; i++)
        item += sizes[i];
    if (len % item)
        return -1;
    n = len / item;
    roots = xcalloc(n, 32);
    for (size_t i = 0; i < n; i++)
        container_root(p + i * item, sizes, nfields, roots + i * 32);
    progressive(roots, n, 0, root);
    free(roots);
    mix_in_length(root, n, out);
    return 0;
}

/* Transactions: ProgressiveList[ProgressiveList[Byte]], items behind a
 * table of 4-byte offsets. -1 on a bad offset. */
static int transactions_root(const uint8_t *p, size_t len, uint8_t out[32])
{
    size_t n = 0, first;
    uint8_t *roots, root[32];
    int rc = 0;
    if (len) {
        if (len < 4)
            return -1;
        first = get32(p);
        if (first < 4 || first % 4 || first > len)
            return -1;
        n = first / 4;
    }
    roots = xcalloc(n, 32);
    for (size_t i = 0; i < n && rc == 0; i++) {
        size_t a = get32(p + 4 * i), b = i + 1 < n ? get32(p + 4 * (i + 1)) : len;
        if (a > b || b > len)
            rc = -1;
        else
            progressive_bytes_root(p + a, b - a, roots + i * 32);
    }
    if (rc == 0) {
        progressive(roots, n, 0, root);
        mix_in_length(root, n, out);
    }
    free(roots);
    return rc;
}

/* A ProgressiveContainer whose n fields are all active (n at most 8). */
static void progressive_container_root(const uint8_t *fields, size_t n, uint8_t out[32])
{
    uint8_t root[32], active[32] = {0};
    active[0] = (uint8_t)((1u << n) - 1);
    progressive(fields, n, 0, root);
    hash2(root, active, out);
}

/* Field sizes of the fixed-size containers inside the envelope. */
static const size_t WITHDRAWAL[] = {8, 8, 20, 8}; /* index, validator_index, address, amount */
/* pubkey, withdrawal_credentials, amount, signature, index */
static const size_t DEPOSIT_REQUEST[] = {48, 32, 8, 96, 8};
static const size_t WITHDRAWAL_REQUEST[] = {20, 48, 8};     /* source_address, pubkey, amount */
static const size_t CONSOLIDATION_REQUEST[] = {20, 48, 48}; /* source_address, two pubkeys */
/* pubkey, withdrawal_credentials, amount, signature */
static const size_t BUILDER_DEPOSIT_REQUEST[] = {48, 32, 8, 96};
static const size_t BUILDER_EXIT_REQUEST[] = {20, 48}; /* source_address, pubkey */

/* ExecutionRequests (ProgressiveContainer, 5 lists): deposits, withdrawals,
 * consolidations, builder_deposits, builder_exits. */
static int execution_requests_root(const uint8_t *p, size_t len, uint8_t out[32])
{
    static const struct {
        const size_t *sizes;
        size_t n;
    } LISTS[5] = {
        {DEPOSIT_REQUEST, 5},         {WITHDRAWAL_REQUEST, 3},   {CONSOLIDATION_REQUEST, 3},
        {BUILDER_DEPOSIT_REQUEST, 4}, {BUILDER_EXIT_REQUEST, 2},
    };
    uint8_t fields[5][32];
    size_t off[6];

    if (len < 20)
        return -1;
    for (int i = 0; i < 5; i++)
        off[i] = get32(p + 4 * i);
    off[5] = len;
    if (off[0] != 20)
        return -1;
    for (int i = 0; i < 5; i++) {
        if (off[i] > off[i + 1] || off[i + 1] > len)
            return -1;
        if (progressive_list_root(p + off[i], off[i + 1] - off[i], LISTS[i].sizes, LISTS[i].n,
                                  fields[i]) != 0)
            return -1;
    }
    progressive_container_root(&fields[0][0], 5, out);
    return 0;
}

/* Fixed part of the Gloas ExecutionPayload: the offset of each field. */
enum {
    EP_PARENT_HASH = 0,
    EP_FEE_RECIPIENT = 32,
    EP_STATE_ROOT = 52,
    EP_RECEIPTS_ROOT = 84,
    EP_LOGS_BLOOM = 116, /* ByteVector[256] */
    EP_PREV_RANDAO = 372,
    EP_BLOCK_NUMBER = 404,
    EP_GAS_LIMIT = 412,
    EP_GAS_USED = 420,
    EP_TIMESTAMP = 428,
    EP_EXTRA_DATA_OFFSET = 436,
    EP_BASE_FEE_PER_GAS = 440,
    EP_BLOCK_HASH = 472,
    EP_TRANSACTIONS_OFFSET = 504,
    EP_WITHDRAWALS_OFFSET = 508,
    EP_BLOB_GAS_USED = 512,
    EP_EXCESS_BLOB_GAS = 520,
    EP_BLOCK_ACCESS_LIST_OFFSET = 528,
    EP_SLOT_NUMBER = 532,
    EP_FIXED_LEN = 540,
    ENVELOPE_FIXED_LEN = 80, /* two offsets, builder_index, two roots */
};

/* Spec SSZ of an ExecutionPayload to the summary the core takes. */
static int payload_summary(const uint8_t *p, size_t len, sc_execution_payload_summary *v)
{
    size_t extra, txs, wds, bal;
    uint8_t chunk[32] = {0};

    if (len < EP_FIXED_LEN)
        return -1;
    extra = get32(p + EP_EXTRA_DATA_OFFSET);
    txs = get32(p + EP_TRANSACTIONS_OFFSET);
    wds = get32(p + EP_WITHDRAWALS_OFFSET);
    bal = get32(p + EP_BLOCK_ACCESS_LIST_OFFSET);
    if (extra != EP_FIXED_LEN || txs < extra || wds < txs || bal < wds || len < bal)
        return -1;
    memcpy(v->parent_hash, p + EP_PARENT_HASH, 32);
    memcpy(v->fee_recipient, p + EP_FEE_RECIPIENT, SC_ADDRESS_LEN);
    memcpy(v->state_root, p + EP_STATE_ROOT, 32);
    memcpy(v->receipts_root, p + EP_RECEIPTS_ROOT, 32);
    bytes_root(p + EP_LOGS_BLOOM, 256, v->logs_bloom_root);
    memcpy(v->prev_randao, p + EP_PREV_RANDAO, 32);
    v->block_number = get64(p + EP_BLOCK_NUMBER);
    v->gas_limit = get64(p + EP_GAS_LIMIT);
    v->gas_used = get64(p + EP_GAS_USED);
    v->timestamp = get64(p + EP_TIMESTAMP);
    /* extra_data: ByteList[32], one chunk with the length mixed in */
    if (txs - extra > 32)
        return -1;
    memcpy(chunk, p + extra, txs - extra);
    mix_in_length(chunk, txs - extra, v->extra_data_root);
    memcpy(v->base_fee_per_gas, p + EP_BASE_FEE_PER_GAS, 32);
    memcpy(v->block_hash, p + EP_BLOCK_HASH, 32);
    if (transactions_root(p + txs, wds - txs, v->transactions_root) != 0 ||
        progressive_list_root(p + wds, bal - wds, WITHDRAWAL, 4, v->withdrawals_root) != 0)
        return -1;
    v->blob_gas_used = get64(p + EP_BLOB_GAS_USED);
    v->excess_blob_gas = get64(p + EP_EXCESS_BLOB_GAS);
    progressive_bytes_root(p + bal, len - bal, v->block_access_list_root);
    v->slot_number = get64(p + EP_SLOT_NUMBER);
    return 0;
}

/*
 * payload offset (4) | execution_requests offset (4) | builder_index (8) |
 * beacon_block_root (32) | parent_beacon_block_root (32) | payload |
 * execution_requests. The core computes the root over the summary. The
 * summary must also pass through the fixed layout of the core unchanged.
 */
static int run_execution_payload_envelope(const char *fork, const uint8_t *ssz, size_t len,
                                          uint8_t root[32])
{
    sc_payload_envelope v, back;
    uint8_t enc[SC_PAYLOAD_ENVELOPE_ENCODED_LEN], enc2[SC_PAYLOAD_ENVELOPE_ENCODED_LEN];
    size_t payload, requests;

    (void)fork;
    if (len < ENVELOPE_FIXED_LEN)
        return -1;
    payload = get32(ssz);
    requests = get32(ssz + 4);
    if (payload != ENVELOPE_FIXED_LEN || requests < payload || requests > len)
        return -1;
    memset(&v, 0, sizeof v);
    if (payload_summary(ssz + payload, requests - payload, &v.payload) != 0 ||
        execution_requests_root(ssz + requests, len - requests, v.execution_requests_root) != 0)
        return -1;
    v.builder_index = get64(ssz + 8);
    memcpy(v.beacon_block_root, ssz + 16, 32);
    memcpy(v.parent_beacon_block_root, ssz + 48, 32);

    sc_encode_payload_envelope(&v, enc);
    if (sc_decode_payload_envelope(enc, sizeof enc, &back) != SC_OK)
        return -1;
    sc_encode_payload_envelope(&back, enc2);
    if (memcmp(enc, enc2, sizeof enc) != 0)
        return -2;
    sc_htr_payload_envelope(&back, root);
    return 0;
}

static const struct {
    const char *name;
    run_fn run;
} CONTAINERS[] = {
    {"Checkpoint", run_checkpoint},
    {"AttestationData", run_attestation_data},
    {"BeaconBlockHeader", run_beacon_block_header},
    {"VoluntaryExit", run_voluntary_exit},
    {"ForkData", run_fork_data},
    {"SigningData", run_signing_data},
    {"PayloadAttestationData", run_payload_attestation_data}, /* from gloas on */
    {"ProposerPreferences", run_proposer_preferences},         /* from gloas on */
    {"AggregateAndProof", run_aggregate_and_proof},
    {"ContributionAndProof", run_contribution_and_proof},                /* from altair on */
    {"SyncAggregatorSelectionData", run_sync_aggregator_selection_data}, /* from altair on */
    {"ExecutionPayloadEnvelope", run_execution_payload_envelope}, /* from gloas on */
};
#define N_CONTAINERS (sizeof CONTAINERS / sizeof CONTAINERS[0])

static int run_case(const char *fork, const char *dir, run_fn run, char *why, size_t why_len)
{
    char path[4096];
    size_t clen = 0, slen = 0, ylen = 0;
    uint8_t *comp, *ssz = NULL, want[32], got[32];
    char *yaml;
    const char *v;
    int rc = -1;

    snprintf(path, sizeof path, "%s/serialized.ssz_snappy", dir);
    comp = read_file(path, &clen);
    snprintf(path, sizeof path, "%s/roots.yaml", dir);
    yaml = (char *)read_file(path, &ylen);
    if (!comp || !yaml) {
        snprintf(why, why_len, "missing files");
        goto out;
    }
    ssz = snappy_decompress(comp, clen, &slen);
    if (!ssz) {
        snprintf(why, why_len, "snappy decode failed");
        goto out;
    }
    v = yaml_value(yaml, "root");
    if (!v || parse_hex(v, want, 32) != 0) {
        snprintf(why, why_len, "bad roots.yaml");
        goto out;
    }
    int r = run(fork, ssz, slen, got);
    if (r == -1) {
        snprintf(why, why_len, "decode failed (len %zu)", slen);
    } else if (r == -2) {
        snprintf(why, why_len, "re-encode mismatch");
    } else if (r == -3) {
        snprintf(why, why_len, "no rule for fork %s", fork);
    } else if (memcmp(got, want, 32) != 0) {
        char h[65];
        to_hex(got, 32, h);
        snprintf(why, why_len, "root mismatch, got %s", h);
    } else {
        rc = 0;
    }
out:
    free(comp);
    free(ssz);
    free(yaml);
    return rc;
}

/* Index of name in CONTAINERS, or -1. */
static int find_container(const char *name)
{
    for (size_t c = 0; c < N_CONTAINERS; c++)
        if (strcmp(CONTAINERS[c].name, name) == 0)
            return (int)c;
    return -1;
}

/* Runs every case of one container of one fork. */
static void run_container(const char *fork, const char *cdir, run_fn run, int *pass, int *fail)
{
    struct dirent **suites;
    int nsuites = list_dir(cdir, &suites);

    for (int s = 0; s < nsuites; s++) {
        char sdir[4096];
        struct dirent **cases;
        int ncases;
        if (is_dot(suites[s]->d_name)) {
            free(suites[s]);
            continue;
        }
        snprintf(sdir, sizeof sdir, "%s/%s", cdir, suites[s]->d_name);
        ncases = list_dir(sdir, &cases);
        for (int k = 0; k < ncases; k++) {
            char kdir[4096], why[256];
            if (!is_dot(cases[k]->d_name)) {
                snprintf(kdir, sizeof kdir, "%s/%s", sdir, cases[k]->d_name);
                if (run_case(fork, kdir, run, why, sizeof why) == 0) {
                    (*pass)++;
                } else {
                    (*fail)++;
                    fprintf(stderr, "FAIL %s: %s\n", kdir, why);
                }
            }
            free(cases[k]);
        }
        if (ncases >= 0)
            free(cases);
        free(suites[s]);
    }
    if (nsuites >= 0)
        free(suites);
}

/* One line of the counts file: the cases of a fork and container. */
struct count {
    char fork[16], name[48];
    int want, got; /* got is -1 until the run meets the pair */
};
static struct count g_counts[256];
static size_t g_ncounts;

/* Reads the lines "<preset> <fork> <container> <cases>" of one preset.
 * '#' starts a comment line. -1 on a line it cannot read. */
static int load_counts(const char *path, const char *preset)
{
    size_t len = 0;
    char *text = (char *)read_file(path, &len), *line, *end;
    int rc = 0;

    if (!text)
        return -1;
    for (line = text; rc == 0 && *line; line = end) {
        char p[16];
        struct count c;
        end = strchr(line, '\n');
        end = end ? end + 1 : line + strlen(line);
        if (*line == '#' || *line == '\n')
            continue;
        c.got = -1;
        if (sscanf(line, "%15s %15s %47s %d", p, c.fork, c.name, &c.want) != 4 || c.want <= 0 ||
            g_ncounts == sizeof g_counts / sizeof g_counts[0])
            rc = -1;
        else if (strcmp(p, preset) == 0)
            g_counts[g_ncounts++] = c;
    }
    free(text);
    return rc;
}

/* Compares the cases of one fork and container with the counts file.
 * Returns 1 on a difference. */
static int check_count(const char *cdir, const char *fork, const char *name, int cases)
{
    for (size_t i = 0; i < g_ncounts; i++) {
        struct count *c = &g_counts[i];
        if (strcmp(c->fork, fork) != 0 || strcmp(c->name, name) != 0)
            continue;
        c->got = cases;
        if (cases == c->want)
            return 0;
        fprintf(stderr, "FAIL %s: %d cases, the counts file names %d\n", cdir, cases, c->want);
        return 1;
    }
    fprintf(stderr, "FAIL %s: %d cases, the counts file does not name this fork and container\n",
            cdir, cases);
    return 1;
}

int main(int argc, char **argv)
{
    struct dirent **forks;
    int nforks, total = 0, failed = 0, unknown = 0, unused = 0, miscounted = 0;
    int seen[N_CONTAINERS] = {0};

    if (argc == 4 && strcmp(argv[1], "minimal") == 0)
        g_preset = &SC_PRESET_MINIMAL;
    else if (argc == 4 && strcmp(argv[1], "mainnet") == 0)
        g_preset = &SC_PRESET_MAINNET;
    if (!g_preset) {
        fprintf(stderr, "usage: %s <minimal|mainnet> <tests/<preset> dir> <counts file>\n",
                argv[0]);
        return 2;
    }
    if (load_counts(argv[3], argv[1]) != 0) {
        fprintf(stderr, "%s: cannot read the counts\n", argv[3]);
        return 2;
    }
    nforks = list_dir(argv[2], &forks);
    if (nforks < 0) {
        perror(argv[2]);
        return 2;
    }
    for (int f = 0; f < nforks; f++) {
        const char *fork = forks[f]->d_name;
        char fdir[4096];
        struct dirent **names;
        int nnames;
        if (is_dot(fork)) {
            free(forks[f]);
            continue;
        }
        snprintf(fdir, sizeof fdir, "%s/%s/ssz_static", argv[2], fork);
        nnames = list_dir(fdir, &names);
        for (int n = 0; n < nnames; n++) {
            const char *name = names[n]->d_name;
            char cdir[4096];
            int c, cpass = 0, cfail = 0;
            if (is_dot(name)) {
                free(names[n]);
                continue;
            }
            snprintf(cdir, sizeof cdir, "%s/%s", fdir, name);
            if ((c = find_container(name)) < 0) {
                fprintf(stderr, "FAIL %s: no runner for this container\n", cdir);
                unknown++;
                free(names[n]);
                continue;
            }
            run_container(fork, cdir, CONTAINERS[c].run, &cpass, &cfail);
            printf("ssz_static %-10s %-24s pass=%d fail=%d\n", fork, name, cpass, cfail);
            miscounted += check_count(cdir, fork, name, cpass + cfail);
            seen[c] += cpass + cfail;
            total += cpass + cfail;
            failed += cfail;
            free(names[n]);
        }
        if (nnames >= 0)
            free(names);
        free(forks[f]);
    }
    free(forks);
    /* The minimal folder holds every container. The mainnet folder holds a
     * part of them: there the counts file alone says what must run. */
    for (size_t c = 0; c < N_CONTAINERS && g_preset == &SC_PRESET_MINIMAL; c++)
        if (!seen[c]) {
            fprintf(stderr, "FAIL %s: no vectors in any fork\n", CONTAINERS[c].name);
            unused++;
        }
    for (size_t i = 0; i < g_ncounts; i++)
        if (g_counts[i].got < 0) {
            fprintf(stderr, "FAIL %s %s: no cases, the counts file names %d\n", g_counts[i].fork,
                    g_counts[i].name, g_counts[i].want);
            miscounted++;
        }
    /* Downloaded vectors of another pin or container list look like this. */
    if (unknown || miscounted)
        fprintf(stderr, "%s does not hold the cases of the pinned release: for downloaded "
                        "vectors run scripts/fetch.sh\n",
                argv[2]);
    printf("SSZ_STATIC %s total=%d pass=%d fail=%d no_runner=%d no_vectors=%d miscounted=%d\n",
           argv[1], total, total - failed, failed, unknown, unused, miscounted);
    return (failed || unknown || unused || miscounted || total == 0) ? 1 : 0;
}
