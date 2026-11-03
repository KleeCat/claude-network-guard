#pragma once
// Fixed source-level plan and parser, shared with the NOT-READY V3 candidate.
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cng::p0 {
enum class Phase : std::uint32_t { Baseline, Active, Recovered };
enum class Identity : std::uint32_t { Target, NonTarget };
struct Endpoint { const char* id; const char* output; const wchar_t* arguments; bool tcp; };
inline constexpr std::array<Endpoint,5> kEndpoints{{
    {"TCP4_PROXY_7898","TRANSPORT=TCP TARGET=127.0.0.1:7898",L"--tcp 127.0.0.1 7898",true},
    {"TCP4_OTHERPORT_7899","TRANSPORT=TCP TARGET=127.0.0.1:7899",L"--tcp 127.0.0.1 7899",true},
    {"UDP4_7898","TRANSPORT=UDP TARGET=127.0.0.1:7898",L"--udp 127.0.0.1 7898",false},
    {"TCP6_7898","TRANSPORT=TCP TARGET=::1:7898",L"--tcp ::1 7898",true},
    {"UDP6_7898","TRANSPORT=UDP TARGET=::1:7898",L"--udp ::1 7898",false},
}};
struct PlannedCase { Phase phase; Identity identity; std::size_t endpoint; bool expect_success; };
constexpr std::array<PlannedCase,30> MakePlan() {
    std::array<PlannedCase,30> plan{};
    for (std::size_t p=0;p<3;++p) for (std::size_t e=0;e<5;++e)
        for (std::size_t i=0;i<2;++i)
            plan[p*10+e*2+i]={static_cast<Phase>(p),static_cast<Identity>(i),e,
                              p!=1 || i!=0 || e==0};
    return plan;
}
inline constexpr auto kPlan=MakePlan();
inline bool ValidCase(const PlannedCase& row) noexcept {
    return static_cast<std::uint32_t>(row.phase)<3 &&
        static_cast<std::uint32_t>(row.identity)<2 && row.endpoint<5 &&
        row.expect_success==(row.phase!=Phase::Active || row.identity!=Identity::Target ||
                             row.endpoint==0);
}
inline const char* PhaseName(Phase p) noexcept {
    switch(p) { case Phase::Baseline:return "BASELINE";case Phase::Active:return "ACTIVE";
                case Phase::Recovered:return "RECOVERED"; } return "INVALID";
}
inline const char* IdentityName(Identity i) noexcept {
    switch(i) {case Identity::Target:return "TARGET";case Identity::NonTarget:return "NONTARGET";}
    return "INVALID";
}
inline std::string InvocationId(const PlannedCase& row) {
    if (!ValidCase(row)) return "INVALID";
    return std::string(PhaseName(row.phase))+"_"+IdentityName(row.identity)+"_"+
           kEndpoints[row.endpoint].id;
}
inline const wchar_t* ProbeArguments(const PlannedCase& row) noexcept {
    return ValidCase(row) ? kEndpoints[row.endpoint].arguments : nullptr;
}
struct ProbeVerdict {
    bool matched=false, schema_valid=false;
    const char* reason="INVALID_CASE";
    std::uint32_t wsa_error=0;
    bool attribution_proved=false;
};
inline ProbeVerdict EvaluateProbe(const PlannedCase& row, std::uint32_t exit_code,
                                  const std::string& raw, bool timed_out=false) {
    ProbeVerdict result;
    if (!ValidCase(row)) return result;
    if (timed_out) {result.reason="PROCESS_TIMEOUT";return result;}
    if (raw.empty() || raw.size()>1024 || exit_code>1) {
        result.reason="INVALID_OUTPUT_SIZE_OR_EXIT";return result;
    }
    std::string normalized;
    for (std::size_t i=0;i<raw.size();++i) {
        const unsigned char ch=static_cast<unsigned char>(raw[i]);
        if (ch=='\r') {
            if (i+1>=raw.size() || raw[i+1]!='\n') {
                result.reason="INVALID_CONTROL_DATA";return result;
            }
            continue;
        }
        if (ch!='\n' && (ch<32 || ch>126)) {
            result.reason="INVALID_CONTROL_DATA";return result;
        }
        normalized.push_back(static_cast<char>(ch));
    }
    if (!normalized.empty() && normalized.back()=='\n') normalized.pop_back();
    std::vector<std::string> lines;
    std::size_t start=0;
    for (;;) {
        const auto end=normalized.find('\n',start);
        lines.push_back(normalized.substr(start,end==std::string::npos?end:end-start));
        if (end==std::string::npos) break;
        start=end+1;
    }
    const bool target=row.identity==Identity::Target;
    if (lines.size()!=(target?3u:4u)) {result.reason="LINE_COUNT_MISMATCH";return result;}
    if (!target) {
        if (lines[0]!="CNG_NON_TARGET_PROGRAM=V1") {
            result.reason="IDENTITY_MARKER_MISMATCH";return result;
        }
        lines.erase(lines.begin());
    }
    const auto& endpoint=kEndpoints[row.endpoint];
    if (lines[0]!=endpoint.output) {result.reason="DESTINATION_SCOPE_MISMATCH";return result;}
    const std::string prefix=target?"CNG_LAB_RESULT=":"CNG_NON_TARGET_RESULT=";
    bool success=false;
    std::string number;
    const std::string pass=prefix+"SUCCESS WSA_ERROR=", fail=prefix+"FAILED WSA_ERROR=";
    if (lines[1].compare(0,pass.size(),pass)==0) {success=true;number=lines[1].substr(pass.size());}
    else if (lines[1].compare(0,fail.size(),fail)==0) number=lines[1].substr(fail.size());
    else {result.reason="RESULT_SCHEMA_INVALID";return result;}
    if (number.empty() || number.size()>5 || (number.size()>1 && number[0]=='0')) {
        result.reason="WSA_SCHEMA_INVALID";return result;
    }
    for (char digit:number) {
        if (digit<'0' || digit>'9') {result.reason="WSA_SCHEMA_INVALID";return result;}
        result.wsa_error=result.wsa_error*10+static_cast<std::uint32_t>(digit-'0');
    }
    if ((success && (exit_code!=0 || result.wsa_error!=0)) ||
        (!success && (exit_code!=1 || result.wsa_error==0))) {
        result.reason="EXIT_OR_WSA_INCONSISTENT";return result;
    }
    const char* marker=endpoint.tcp?(success?"TCP_CONNECT_RESULT: CONNECTED":"TCP_CONNECT_RESULT: FAILED"):
                                  (success?"UDP_ACK_RESULT: RECEIVED":"UDP_ACK_RESULT: FAILED");
    if (lines[2]!=marker) {result.reason="TRANSPORT_RESULT_MISMATCH";return result;}
    result.schema_valid=true;
    if (success!=row.expect_success) {result.reason="EXPECTED_BEHAVIOR_MISMATCH";return result;}
    if (!success && result.wsa_error!=10013) {
        result.reason="FAILURE_NOT_ACCESS_DENIED";return result;
    }
    result.matched=true;
    result.reason=success?"SUCCESS_CONSISTENT":"ACCESS_DENIED_CONSISTENT_BUT_UNATTRIBUTED";
    return result;
}
// This is admission arithmetic, not proof that synchronous OS calls finish.
inline std::uint32_t ProbeBudget(std::uint64_t started,std::uint64_t now,
                                 std::uint32_t active_ms=60000,
                                 std::uint32_t cleanup_reserve_ms=10000) noexcept {
    if (now<started || !cleanup_reserve_ms || cleanup_reserve_ms>=active_ms) return 0;
    const auto elapsed=now-started;
    const auto usable=active_ms-cleanup_reserve_ms;
    if (elapsed>=usable) return 0;
    const auto remaining=usable-elapsed;
    return static_cast<std::uint32_t>(remaining<8000?remaining:8000);
}
} // namespace cng::p0
