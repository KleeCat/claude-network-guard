#pragma once
// UDP-only, independent evidence. Never alters or replaces frozen V2 assessment.
#include "a750p0_probe_diagnostics_v2.hpp"
#include <utility>
#include <cstddef>
#include <memory>

namespace cng::p0::udp_tail_v1 {
inline constexpr std::size_t kMaximumSidecarBytes=12288;
inline constexpr std::size_t kMaximumTotalSidecarBytes=12*kMaximumSidecarBytes;
inline constexpr std::int32_t kValueSentinel=-2147483647;
struct Capture {
    bool exchange_attempted=false;
    std::uint64_t exchange_started_tick=0,exchange_finished_tick=0;
    std::uint64_t exchange_started_filetime=0,exchange_finished_filetime=0;
    bool attempted=false;
    std::uint32_t query_count=0;
    std::int32_t api_return=0;
    std::uint32_t api_wsa_error=0;
    std::int32_t value_initial=kValueSentinel,value_raw=kValueSentinel;
    std::int32_t optlen_input=4,optlen_output=4;
    bool value_available=false;
    std::uint64_t started_tick=0,finished_tick=0,started_filetime=0,finished_filetime=0;
    bool close_reached=false;
    std::uint64_t close_before_tick=0,close_before_filetime=0;
};
struct Sidecar {
    std::string execution_nonce;
    std::uint32_t process_id=0;
    std::uint64_t process_created_filetime=0;
    probe_v2::Packet packet;
    Capture tail;
};
struct Assessment {
    bool binding_valid=false,capture_complete=false,value_available=false,value_valid=false;
};
inline bool NonceValid(const std::string& nonce) noexcept {
    if(nonce.size()!=32)return false;
    for(const char ch:nonce)if(!((ch>='0' && ch<='9') || (ch>='a' && ch<='f')))return false;
    return true;
}
inline bool ValueAvailable(const Capture& c) noexcept {
    return c.attempted && c.api_return==0 && c.optlen_output==4;
}
inline Assessment Assess(const Sidecar& s) noexcept {
    Assessment a;const auto& c=s.tail;const auto original=probe_v2::Assess(s.packet);
    if(!NonceValid(s.execution_nonce) || !s.process_id || !s.process_created_filetime || !original.valid ||
       (s.packet.endpoint!=probe_v2::Endpoint::Udp4 && s.packet.endpoint!=probe_v2::Endpoint::Udp6))return a;
    a.binding_valid=true;a.value_available=ValueAvailable(c);
    const bool validSocket=probe_v2::At(s.packet,probe_v2::Stage::Socket).attempted &&
        probe_v2::At(s.packet,probe_v2::Stage::Socket).returned==0;
    const bool apiShape=(c.api_return==0 && c.api_wsa_error==0) ||
        (c.api_return==-1 && c.api_wsa_error>0 && c.api_wsa_error<=65535);
    const bool clocks=c.exchange_started_tick<=c.exchange_finished_tick &&
        c.exchange_finished_tick<=c.started_tick && c.started_tick<=c.finished_tick &&
        c.finished_tick<=c.close_before_tick &&
        c.close_before_tick-c.exchange_started_tick<=s.packet.elapsed_ms &&
        c.exchange_started_filetime>=s.process_created_filetime &&
        c.exchange_started_filetime<=c.exchange_finished_filetime &&
        c.exchange_finished_filetime<=c.started_filetime && c.started_filetime<=c.finished_filetime &&
        c.finished_filetime<=c.close_before_filetime;
    a.capture_complete=validSocket && c.exchange_attempted && c.close_reached && c.attempted &&
        c.query_count==1 && c.value_initial==kValueSentinel && c.optlen_input==4 &&
        c.value_available==a.value_available && apiShape && clocks &&
        // An unexpected length is retained, not accepted as complete capture.
        c.optlen_output==4;
    a.value_valid=a.capture_complete && a.value_available && c.value_raw>=0 && c.value_raw<=65535;
    return a;
}
namespace detail {
inline std::string Hex(const std::string& bytes) {
    constexpr char digits[]="0123456789ABCDEF";std::string out;out.reserve(bytes.size()*2);
    for(const unsigned char ch:bytes){out+=digits[ch>>4];out+=digits[ch&15u];}return out;
}
inline bool Unhex(const std::string& raw,std::string& bytes) {
    bytes.clear();if(raw.size()%2 || raw.size()>probe_v2::kMaximumOutputBytes*2)return false;
    auto digit=[](char ch)->int {if(ch>='0' && ch<='9')return ch-'0';if(ch>='A' && ch<='F')return ch-'A'+10;return -1;};
    for(std::size_t i=0;i<raw.size();i+=2){const int hi=digit(raw[i]),lo=digit(raw[i+1]);
        if(hi<0 || lo<0)return false;
        bytes+=static_cast<char>(hi*16+lo);
    }return true;
}
inline bool Signed(const std::string& raw,std::int32_t& value) noexcept {
    const bool negative=!raw.empty() && raw[0]=='-';std::uint64_t magnitude=0;
    if(!probe_v2::detail::Unsigned(raw.substr(negative?1u:0u),magnitude) || (negative && magnitude==0))return false;
    const std::uint64_t limit=negative?2147483648ULL:2147483647ULL;
    if(magnitude>limit)return false;
    value=negative?static_cast<std::int32_t>(-static_cast<std::int64_t>(magnitude)):
        static_cast<std::int32_t>(magnitude);return true;
}
inline constexpr std::array<const char*,32> kFields{{
    "schema","execution_nonce","process_id","process_created_filetime","identity","endpoint","socket_raw",
    "canonical_packet_lf_bytes","canonical_packet_lf_hex","exchange_attempted","exchange_started_tick",
    "exchange_finished_tick","exchange_started_filetime","exchange_finished_filetime","tail_attempted",
    "tail_query_count","tail_api_return","tail_api_wsa_error","tail_value_initial","tail_value_raw",
    "tail_optlen_input","tail_optlen_output","tail_value_available","tail_started_tick","tail_finished_tick",
    "tail_started_filetime","tail_finished_filetime","close_reached","close_before_tick","close_before_filetime",
    "strict_verdict_changed","production_authorized"
}};
} // namespace detail
inline bool Format(const Sidecar& s,std::string& output) {
    output.clear();if(!Assess(s).binding_valid)return false;
    std::string packet;if(!probe_v2::Format(s.packet,packet))return false;
    const auto& c=s.tail;
    const std::array<std::string,32> values{{"CNG_UDP_TAIL_V1",s.execution_nonce,std::to_string(s.process_id),
        std::to_string(s.process_created_filetime),s.packet.identity==probe_v2::Identity::Target?"TARGET":"NONTARGET",
        probe_v2::kEndpoints[static_cast<std::size_t>(s.packet.endpoint)].name,probe_v2::HexSocket(s.packet.socket_raw),
        std::to_string(packet.size()),detail::Hex(packet),std::to_string(c.exchange_attempted?1:0),
        std::to_string(c.exchange_started_tick),std::to_string(c.exchange_finished_tick),
        std::to_string(c.exchange_started_filetime),std::to_string(c.exchange_finished_filetime),
        std::to_string(c.attempted?1:0),std::to_string(c.query_count),std::to_string(c.api_return),
        std::to_string(c.api_wsa_error),std::to_string(c.value_initial),std::to_string(c.value_raw),
        std::to_string(c.optlen_input),std::to_string(c.optlen_output),std::to_string(c.value_available?1:0),
        std::to_string(c.started_tick),std::to_string(c.finished_tick),std::to_string(c.started_filetime),
        std::to_string(c.finished_filetime),std::to_string(c.close_reached?1:0),std::to_string(c.close_before_tick),
        std::to_string(c.close_before_filetime),"0","0"}};
    for(std::size_t i=0;i<values.size();++i)output+=std::string(detail::kFields[i])+"="+values[i]+"\n";
    if(output.size()>kMaximumSidecarBytes){output.clear();return false;}return true;
}
inline bool Parse(const std::string& raw,Sidecar& output) {
    output=Sidecar{};
    if(raw.empty() || raw.size()>kMaximumSidecarBytes || raw.back()!='\n')return false;
    for(const unsigned char ch:raw)if(ch!='\n' && (ch<32 || ch>126))return false;
    const auto lines=probe_v2::detail::Split(raw,'\n');
    if(lines.size()!=detail::kFields.size()+1 || !lines.back().empty())return false;
    std::array<std::string,32> v{};
    for(std::size_t i=0;i<v.size();++i)if(!probe_v2::detail::Field(lines[i],detail::kFields[i],v[i]))return false;
    Sidecar s;
    if(v[0]!="CNG_UDP_TAIL_V1" || !NonceValid(v[1]) || v[30]!="0" || v[31]!="0")return false;
    s.execution_nonce=v[1];
    auto u64=[&](std::size_t i,std::uint64_t& n){return probe_v2::detail::Unsigned(v[i],n);};
    auto u32=[&](std::size_t i,std::uint32_t& n){std::uint64_t x=0;if(!u64(i,x) || x>0xffffffffu)return false;
        n=static_cast<std::uint32_t>(x);return true;};
    auto boolean=[&](std::size_t i,bool& b){if(v[i]!="0" && v[i]!="1")return false;b=v[i]=="1";return true;};
    std::uint64_t bytes=0;std::string packet;
    if(!u32(2,s.process_id) || !u64(3,s.process_created_filetime) || !u64(7,bytes) ||
       !bytes || bytes>probe_v2::kMaximumOutputBytes || !detail::Unhex(v[8],packet) || packet.size()!=bytes ||
       packet.find('\r')!=std::string::npos || !probe_v2::Parse(packet,s.packet))return false;
    std::string canonical;
    if(!probe_v2::Format(s.packet,canonical) || canonical!=packet ||
       v[4]!=(s.packet.identity==probe_v2::Identity::Target?"TARGET":"NONTARGET") ||
       v[5]!=probe_v2::kEndpoints[static_cast<std::size_t>(s.packet.endpoint)].name ||
       v[6]!=probe_v2::HexSocket(s.packet.socket_raw))return false;
    auto& c=s.tail;
    if(!boolean(9,c.exchange_attempted) || !u64(10,c.exchange_started_tick) || !u64(11,c.exchange_finished_tick) ||
       !u64(12,c.exchange_started_filetime) || !u64(13,c.exchange_finished_filetime) || !boolean(14,c.attempted) ||
       !u32(15,c.query_count) || !detail::Signed(v[16],c.api_return) || !u32(17,c.api_wsa_error) ||
       !detail::Signed(v[18],c.value_initial) || !detail::Signed(v[19],c.value_raw) ||
       !detail::Signed(v[20],c.optlen_input) || !detail::Signed(v[21],c.optlen_output) ||
       !boolean(22,c.value_available) || !u64(23,c.started_tick) || !u64(24,c.finished_tick) ||
       !u64(25,c.started_filetime) || !u64(26,c.finished_filetime) || !boolean(27,c.close_reached) ||
       !u64(28,c.close_before_tick) || !u64(29,c.close_before_filetime) || !Assess(s).binding_valid)return false;
    output=std::move(s);return true;
}
inline std::string FileName(std::uint32_t pid,std::uint64_t creation) {
    return "udp-tail-"+std::to_string(pid)+"-"+std::to_string(creation)+".txt";
}
// Shared by the Windows writer and failure-injecting tests. A backend owns all
// handles and never deletes/replaces either pathname. Ordinary failures close
// handles; unexpected native pending retains them until the Probe child exits.
enum class PublishResult {Published,InvalidBytes,CreateFailed,WriteFailed,FlushFailed,PinFailed,
    CloseWriterFailed,PublishFailed,ClosePinFailed};
template<class Backend>
PublishResult PublishSidecar(Backend& backend,const std::string& bytes) {
    if(bytes.empty() || bytes.size()>kMaximumSidecarBytes)return PublishResult::InvalidBytes;
    if(!backend.CreateNew())return PublishResult::CreateFailed;
    if(!backend.WriteAll(bytes))return PublishResult::WriteFailed;
    if(!backend.Flush())return PublishResult::FlushFailed;
    if(!backend.PinForRename())return PublishResult::PinFailed;
    if(!backend.CloseWriter())return PublishResult::CloseWriterFailed;
    if(!backend.PublishNoReplace())return PublishResult::PublishFailed;
    if(!backend.ClosePin())return PublishResult::ClosePinFailed;
    return PublishResult::Published;
}

// The native API is deliberately isolated from the wire/assessment protocol.
// These fixed AMD64 layouts encode class10's simple-name, same-directory form.
namespace native_publication {
struct RenameInformationAmd64 {
    std::uint8_t ReplaceIfExists;
    std::uint8_t Reserved[7];
    std::uint64_t RootDirectory;
    std::uint32_t FileNameLength;
    char16_t FileName[1];
};
union StatusOrPointerAmd64 {
    std::int32_t Status;
    std::uint64_t Pointer;
    constexpr StatusOrPointerAmd64() noexcept:Pointer(0){}
};
struct IoStatusBlockAmd64 {
    StatusOrPointerAmd64 StatusOrPointer{};
    std::uint64_t Information=0;
};
static_assert(sizeof(void*)==8,"AMD64 publication review only");
static_assert(sizeof(RenameInformationAmd64)==24 && alignof(RenameInformationAmd64)==8,
    "native rename AMD64 size/alignment");
static_assert(offsetof(RenameInformationAmd64,ReplaceIfExists)==0 &&
    offsetof(RenameInformationAmd64,RootDirectory)==8 &&
    offsetof(RenameInformationAmd64,FileNameLength)==16 &&
    offsetof(RenameInformationAmd64,FileName)==20,"native rename AMD64 offsets");
static_assert(sizeof(IoStatusBlockAmd64)==16 && alignof(IoStatusBlockAmd64)==8 &&
    offsetof(IoStatusBlockAmd64,StatusOrPointer)==0 &&
    offsetof(IoStatusBlockAmd64,Information)==8,"native IOSB AMD64 layout");
inline constexpr std::int32_t kStatusSuccess=0;
inline constexpr std::int32_t kStatusPending=0x103;
inline constexpr std::uint32_t kFileRenameInformation=10;
inline constexpr std::size_t kMaximumLeafCharacters=44;

inline bool CanonicalLeaf(const std::string& name) noexcept {
    constexpr char prefix[]="udp-tail-";
    constexpr char suffix[]=".txt";
    if(name.size()<16 || name.size()>kMaximumLeafCharacters)return false;
    for(std::size_t i=0;i<sizeof(prefix)-1;++i)if(name[i]!=prefix[i])return false;
    const std::size_t suffixBegin=name.size()-(sizeof(suffix)-1);
    for(std::size_t i=0;i<sizeof(suffix)-1;++i)if(name[suffixBegin+i]!=suffix[i])return false;
    std::size_t cursor=sizeof(prefix)-1;
    auto decimal=[&](std::uint64_t maximum) noexcept {
        if(cursor>=suffixBegin || name[cursor]<'1' || name[cursor]>'9')return false;
        std::uint64_t value=0;
        while(cursor<suffixBegin && name[cursor]>='0' && name[cursor]<='9') {
            const auto digit=static_cast<std::uint64_t>(name[cursor]-'0');
            if(value>(maximum-digit)/10)return false;
            value=value*10+digit;++cursor;
        }return true;
    };
    if(!decimal(0xffffffffULL) || cursor>=suffixBegin || name[cursor++]!='-')return false;
    return decimal(0xffffffffffffffffULL) && cursor==suffixBegin;
}
struct RenameRequest {
    // Inline storage remains stable when its heap-owned lease is released on
    // STATUS_PENDING. Length deliberately includes sizeof(struct)+name bytes.
    alignas(8) std::array<std::uint8_t,sizeof(RenameInformationAmd64)+kMaximumLeafCharacters*2> bytes{};
    IoStatusBlockAmd64 io{};
    std::uint32_t length=0;
    bool Prepare(const std::string& leaf) noexcept {
        bytes.fill(0);io=IoStatusBlockAmd64{};length=0;
        if(!CanonicalLeaf(leaf))return false;
        const auto nameBytes=static_cast<std::uint32_t>(leaf.size()*2);
        for(std::size_t i=0;i<4;++i)bytes[16+i]=static_cast<std::uint8_t>(nameBytes>>(i*8));
        for(std::size_t i=0;i<leaf.size();++i)bytes[20+i*2]=static_cast<std::uint8_t>(leaf[i]);
        length=static_cast<std::uint32_t>(sizeof(RenameInformationAmd64))+nameBytes;
        return true;
    }
};
static_assert(alignof(RenameRequest)>=8,"native request alignment");
// The owner contains every buffer and dependent handle before the one syscall.
// Unexpected pending intentionally retains that owner until this dedicated
// short-lived Probe process exits: no wait, retry, IOSB read, freeing, or handle
// close. This process-lifetime strategy is unsuitable for a long-lived service.
// Terminal return restores handles to the ordinary publication cleanup path.
template<class Lease,class NativeCall,class Restore>
bool PublishOnce(std::unique_ptr<Lease> owner,NativeCall call,Restore restore) noexcept {
    static_assert(noexcept(call(*owner)),"native syscall adapter must not throw");
    static_assert(noexcept(restore(*owner)),"terminal ownership restore must not throw");
    if(!owner)return false;
    const std::int32_t status=call(*owner);
    if(status==kStatusPending) {
        (void)owner.release();
        return false;
    }
    restore(*owner);
    // Require the observed narrow terminal STATUS_SUCCESS, not NT_SUCCESS's
    // broader positive-status family and never a Win32 last-error value.
    return status==kStatusSuccess;
}
} // namespace native_publication
} // namespace cng::p0::udp_tail_v1
