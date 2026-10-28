// A7.8: independent Linux mock for the TWO genuine FIX6 comparator functions.
// No Windows SDK, WFP runtime, network APIs, or real user/application data.
// The function bodies are inserted verbatim only after FIX6 SHA256 validation.
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>
#include <cstdlib>

using UINT8 = std::uint8_t;
using UINT16 = std::uint16_t;
using UINT32 = std::uint32_t;
struct GUID { UINT32 field = 0; };
int IsEqualGUID(const GUID& a, const GUID& b) {
    return a.field == b.field ? 1 : 0;
}
enum FWP_DATA_TYPE {
    FWP_BYTE_BLOB_TYPE = 1,
    FWP_UINT32 = 2,
    FWP_UINT16 = 3,
    FWP_UINT8 = 4
};
enum FWP_MATCH_TYPE { FWP_MATCH_EQUAL = 1, FWP_MATCH_NOT_EQUAL = 2 };
struct FWP_BYTE_BLOB {
    UINT32 size = 0;
    UINT8* data = nullptr;
};
struct FWP_CONDITION_VALUE0 {
    FWP_DATA_TYPE type = FWP_UINT8;
    UINT8 uint8 = 0;
    UINT16 uint16 = 0;
    UINT32 uint32 = 0;
    FWP_BYTE_BLOB* byteBlob = nullptr;
};
struct FWPM_FILTER_CONDITION0 {
    GUID fieldKey{};
    FWP_MATCH_TYPE matchType = FWP_MATCH_EQUAL;
    FWP_CONDITION_VALUE0 conditionValue{};
};

// A78_INSERT_PINNED_FIX6_COMPARATORS_VERBATIM

namespace {
unsigned tests = 0;
void Check(bool expected, const char* label) {
    ++tests;
    if (!expected) {
        std::cerr << "A78_SYNTHETIC_TEST_FAILED " << label << "\n";
        std::exit(1);
    }
}
FWPM_FILTER_CONDITION0 Blob(UINT32 id, FWP_BYTE_BLOB* b) {
    FWPM_FILTER_CONDITION0 c{};
    c.fieldKey.field = id;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.type = FWP_BYTE_BLOB_TYPE;
    c.conditionValue.byteBlob = b;
    return c;
}
FWPM_FILTER_CONDITION0 V32(UINT32 id, UINT32 value,
                          FWP_MATCH_TYPE match = FWP_MATCH_NOT_EQUAL) {
    FWPM_FILTER_CONDITION0 c{};
    c.fieldKey.field = id;
    c.matchType = match;
    c.conditionValue.type = FWP_UINT32;
    c.conditionValue.uint32 = value;
    return c;
}
FWPM_FILTER_CONDITION0 V16(UINT32 id, UINT16 value) {
    FWPM_FILTER_CONDITION0 c{};
    c.fieldKey.field = id;
    c.matchType = FWP_MATCH_NOT_EQUAL;
    c.conditionValue.type = FWP_UINT16;
    c.conditionValue.uint16 = value;
    return c;
}
FWPM_FILTER_CONDITION0 V8(UINT32 id, UINT8 value) {
    FWPM_FILTER_CONDITION0 c{};
    c.fieldKey.field = id;
    c.matchType = FWP_MATCH_NOT_EQUAL;
    c.conditionValue.type = FWP_UINT8;
    c.conditionValue.uint8 = value;
    return c;
}
} // namespace

int main() {
    // Fictional byte arrays, never copied from a real AppID.
    UINT8 idA[] = {0x10, 0x21, 0x32, 0x43, 0x54, 0x65};
    UINT8 idB[] = {0x10, 0x21, 0x32, 0x43, 0x54, 0x66};
    FWP_BYTE_BLOB blobA{6, idA}, blobB{6, idB};
    FWP_BYTE_BLOB empty{0, idA}, noBytes{6, nullptr};
    FWP_BYTE_BLOB shortened{5, idA};
    const auto app = Blob(1, &blobA);
    auto badApp = Blob(1, &blobB);
    const auto address = V32(2, 0x7F000001u);
    const auto port = V16(3, 7898);
    const auto protocol = V8(4, 6);

    Check(StrictConditionEqual(app, app), "APP_BLOB_BYTES_SAME");
    Check(!StrictConditionEqual(badApp, app), "APP_BLOB_BYTES_CHANGE");
    badApp = Blob(1, &shortened);
    Check(!StrictConditionEqual(badApp, app), "APP_BLOB_SIZE_CHANGE");
    badApp = Blob(1, nullptr);
    Check(!StrictConditionEqual(badApp, app), "APP_BLOB_NULL_PTR");
    badApp = Blob(1, &empty);
    Check(!StrictConditionEqual(badApp, app), "APP_BLOB_ZERO_SIZE");
    badApp = Blob(1, &noBytes);
    Check(!StrictConditionEqual(badApp, app), "APP_BLOB_NULL_DATA");
    auto bad = app;
    bad.fieldKey.field = 999;
    Check(!StrictConditionEqual(bad, app), "FIELD_KEY_CHANGE");
    bad = app;
    bad.matchType = FWP_MATCH_NOT_EQUAL;
    Check(!StrictConditionEqual(bad, app), "MATCH_TYPE_CHANGE");
    bad = app;
    bad.conditionValue.type = FWP_UINT8;
    Check(!StrictConditionEqual(bad, app), "VALUE_TYPE_CHANGE");
    Check(StrictConditionEqual(address, address), "V32_SAME");
    Check(!StrictConditionEqual(V32(2, 0x7F000002u), address), "V32_CHANGED");
    Check(StrictConditionEqual(port, port), "V16_SAME");
    Check(!StrictConditionEqual(V16(3, 7899), port), "V16_CHANGED");
    Check(StrictConditionEqual(protocol, protocol), "V8_SAME");
    Check(!StrictConditionEqual(V8(4, 17), protocol), "V8_CHANGED");
    Check(!StrictConditionEqual(V32(2, 0x7F000001u, FWP_MATCH_EQUAL),
                                address), "V32_MATCH_CHANGED");

    FWPM_FILTER_CONDITION0 expected[4] = {app, address, port, protocol};
    FWPM_FILTER_CONDITION0 reordered[4] = {protocol, port, app, address};
    Check(StrictConditionsEqual(expected, 4, expected, 4), "ALL_SAME");
    Check(StrictConditionsEqual(reordered, 4, expected, 4), "REORDER_ACCEPTED");
    Check(!StrictConditionsEqual(expected, 3, expected, 4), "COUNT_DECREASED");
    Check(!StrictConditionsEqual(expected, 4, expected, 3), "COUNT_EXPECTED_DECREASED");
    Check(!StrictConditionsEqual(expected, 0, expected, 0), "COUNT_ZERO");
    Check(!StrictConditionsEqual(expected, 5, expected, 5), "COUNT_LIMIT_4");
    Check(!StrictConditionsEqual(nullptr, 4, expected, 4), "ACTUAL_NULL");
    Check(!StrictConditionsEqual(expected, 4, nullptr, 4), "EXPECTED_NULL");
    FWPM_FILTER_CONDITION0 repeatedActual[4] = {app, app, port, protocol};
    Check(!StrictConditionsEqual(repeatedActual, 4, expected, 4),
          "DUPLICATE_ACTUAL_NOT_EXPECTED_REFUSED");
    FWPM_FILTER_CONDITION0 changedApp[4] = {Blob(1, &blobB), address, port, protocol};
    Check(!StrictConditionsEqual(changedApp, 4, expected, 4),
          "APP_ID_MUTATION_REFUSED");
    FWPM_FILTER_CONDITION0 changedNumber[4] = {app, address, V16(3, 7899), protocol};
    Check(!StrictConditionsEqual(changedNumber, 4, expected, 4),
          "PORT_MUTATION_REFUSED");
    changedNumber[2] = port;
    changedNumber[3] = V8(4, 17);
    Check(!StrictConditionsEqual(changedNumber, 4, expected, 4),
          "PROTOCOL_MUTATION_REFUSED");
    FWPM_FILTER_CONDITION0 changedAddr[4] = {app, V32(2, 0x7F000002u), port, protocol};
    Check(!StrictConditionsEqual(changedAddr, 4, expected, 4),
          "ADDRESS_MUTATION_REFUSED");
    FWPM_FILTER_CONDITION0 duplicatedBoth[2] = {app, app};
    // IMPORTANT: this is the real FIX6 behavior. It does not prove duplicate
    // condition sets are generally rejected; FIX6's actual expected schemas
    // are currently individually distinct, but the helper lacks that guard.
    Check(StrictConditionsEqual(duplicatedBoth, 2, duplicatedBoth, 2),
          "DUPLICATES_BOTH_SIDES_ARE_ACCEPTED_BY_FIX6");

    // The real FIX6 has 3 two-condition filters and one one-condition filter.
    for (const FWPM_FILTER_CONDITION0& second : {address, port, protocol}) {
        FWPM_FILTER_CONDITION0 pair[2] = {app, second};
        FWPM_FILTER_CONDITION0 reverse[2] = {second, app};
        Check(StrictConditionsEqual(pair, 2, pair, 2), "REAL_SCHEMA_TWO_CONDITIONS");
        Check(StrictConditionsEqual(reverse, 2, pair, 2),
              "REAL_SCHEMA_ORDER_AGNOSTIC");
        FWPM_FILTER_CONDITION0 duplicate[2] = {app, app};
        Check(!StrictConditionsEqual(duplicate, 2, pair, 2),
              "REAL_SCHEMA_DUPLICATE_REJECTED");
    }
    FWPM_FILTER_CONDITION0 ipv6[1] = {app};
    Check(StrictConditionsEqual(ipv6, 1, ipv6, 1), "REAL_SCHEMA_IPV6_APP_ONLY");

    std::vector<UINT8> limit(65536, 0x4a), limitSame(65536, 0x4a);
    std::vector<UINT8> tooLong(65537, 0x4a);
    FWP_BYTE_BLOB limitBlob{65536, limit.data()};
    FWP_BYTE_BLOB limitBlobSame{65536, limitSame.data()};
    FWP_BYTE_BLOB tooLongBlob{65537, tooLong.data()};
    Check(StrictConditionEqual(Blob(1, &limitBlob),
                               Blob(1, &limitBlobSame)),
          "BLOB_64_KIB_BOUNDARY_ACCEPTED");
    Check(!StrictConditionEqual(Blob(1, &tooLongBlob),
                                Blob(1, &tooLongBlob)),
          "BLOB_OVER_64_KIB_DENIED");
    limit[65535] = 0;
    Check(!StrictConditionEqual(Blob(1, &limitBlob),
                                Blob(1, &limitBlobSame)),
          "BLOB_LAST_BYTE_CORRUPTION_DENIED");
    std::cout << "A78_REAL_FIX6_APPID_AND_TYPED_MUTATIONS_TESTED\n";
    std::cout << "A78_REAL_FIX6_ORDER_INDEPENDENT_AND_COUNT_BOUNDED\n";
    std::cout << "A78_LIMITATION_DUPLICATED_BOTH_SIDES_ACCEPTED\n";
    std::cout << "A78_REAL_FIX6_SYNTHETIC_CHECKS_PASSED=" << tests << "\n";
    std::cout << "A78_NO_WINDOWS_WFP_OR_NETWORK_IMPORTS\n";
    return 0;
}
