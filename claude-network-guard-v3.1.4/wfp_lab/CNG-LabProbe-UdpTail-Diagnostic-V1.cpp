// New UDP-tail role; frozen V2 stdout/assessment and TCP execution stay intact.
// Build AMD64 with Ws2_32.lib and ntdll.lib; no execution occurs in portable/CI review.
#define wmain CngUnusedLegacyProbeEntry
#include "CNG-LabProbe-Diagnostic-V2.cpp"
#undef wmain
#include "../a750p0_udp_tail_v1.hpp"
#include <cstddef>
#include <utility>

#pragma comment(lib,"ntdll.lib")
extern "C" __declspec(dllimport) std::int32_t NTAPI NtSetInformationFile(
    HANDLE file,cng::p0::udp_tail_v1::native_publication::IoStatusBlockAmd64* io,
    void* information,ULONG length,ULONG informationClass) noexcept;
static_assert(sizeof(wchar_t)==2 && sizeof(HANDLE)==8,"native publication AMD64 Windows ABI");

namespace {
namespace tail_protocol=cng::p0::udp_tail_v1;
namespace native_publication=tail_protocol::native_publication;
static_assert(sizeof(int)==4,"SO_ERROR is a four-byte int in this reviewed role");

std::uint64_t FiletimeBits(const FILETIME& time) noexcept {
    return (static_cast<std::uint64_t>(time.dwHighDateTime)<<32)|time.dwLowDateTime;
}
std::uint64_t UtcFiletime() noexcept {
    FILETIME time{};GetSystemTimeAsFileTime(&time);return FiletimeBits(time);
}
void CaptureTailSocketError(SOCKET socket,tail_protocol::Capture& tail) noexcept {
    tail.attempted=true;++tail.query_count;
    int value=tail_protocol::kValueSentinel;int length=static_cast<int>(sizeof(value));
    tail.value_initial=value;tail.optlen_input=length;
    tail.started_tick=GetTickCount64();tail.started_filetime=UtcFiletime();
    const int returned=getsockopt(socket,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&value),&length);
    // Preserve this API's immediate error before any clock, file or other API.
    const int error=returned==SOCKET_ERROR?WSAGetLastError():0;
    tail.finished_filetime=UtcFiletime();tail.finished_tick=GetTickCount64();
    tail.api_return=returned;tail.api_wsa_error=static_cast<std::uint32_t>(error);
    tail.value_raw=value;tail.optlen_output=length;
    tail.value_available=tail_protocol::ValueAvailable(tail);
}

// Only the frozen Run lifecycle is copied. Exchange/RecordInt/tuple/RAII and
// final Packet assessment/format are the same definitions in the included TU.
void RunUdpWithTail(Packet& packet,tail_protocol::Capture& tail) {
    const ULONGLONG started=GetTickCount64();
    WinsockOwner winsock;SocketOwner socket;
    WSADATA data{};
    const ULONGLONG startupStarted=GetTickCount64();
    const int startup=WSAStartup(MAKEWORD(2,2),&data);
    // WSAStartup returns its error directly; do not report a stale last-error value.
    const ULONGLONG startupFinished=GetTickCount64();
    protocol::At(packet,Stage::Startup)={true,startup,static_cast<std::uint32_t>(startup),startupFinished-startupStarted};
    if(startup!=0){packet.elapsed_ms=GetTickCount64()-started;return;}
    winsock.active=true;
    const auto& endpoint=protocol::kEndpoints[static_cast<std::size_t>(packet.endpoint)];
    const int family=endpoint.family==4?AF_INET:AF_INET6;
    const ULONGLONG socketStarted=GetTickCount64();
    socket.value=WSASocketW(family,endpoint.udp?SOCK_DGRAM:SOCK_STREAM,endpoint.udp?IPPROTO_UDP:IPPROTO_TCP,
        nullptr,0,WSA_FLAG_OVERLAPPED|WSA_FLAG_NO_HANDLE_INHERIT);
    const int socketError=socket.value==INVALID_SOCKET?WSAGetLastError():0;
    const ULONGLONG socketFinished=GetTickCount64();
    packet.socket_raw=static_cast<std::uint64_t>(socket.value);
    protocol::At(packet,Stage::Socket)={true,socket.value==INVALID_SOCKET?-1:0,
        static_cast<std::uint32_t>(socketError),socketFinished-socketStarted};
    if(socket.value!=INVALID_SOCKET) {
        sockaddr_storage destination{};int destinationBytes=0;
        if(endpoint.family==4) {
            auto& v4=*reinterpret_cast<sockaddr_in*>(&destination);
            v4.sin_family=AF_INET;v4.sin_port=htons(static_cast<u_short>(endpoint.port));
            v4.sin_addr.s_addr=htonl(INADDR_LOOPBACK);destinationBytes=static_cast<int>(sizeof(v4));
        } else {
            auto& v6=*reinterpret_cast<sockaddr_in6*>(&destination);
            v6.sin6_family=AF_INET6;v6.sin6_port=htons(static_cast<u_short>(endpoint.port));
            v6.sin6_addr.u.Byte[15]=1;destinationBytes=static_cast<int>(sizeof(v6));
        }
        tail.exchange_attempted=true;tail.exchange_started_tick=GetTickCount64();
        tail.exchange_started_filetime=UtcFiletime();
        Exchange(packet,socket.value,destination,destinationBytes);
        tail.exchange_finished_filetime=UtcFiletime();tail.exchange_finished_tick=GetTickCount64();
        CaptureTailSocketError(socket.value,tail);
        CaptureLocalTuple(packet,socket.value);
        const SOCKET owned=socket.value;socket.value=INVALID_SOCKET;
        tail.close_reached=true;tail.close_before_tick=GetTickCount64();tail.close_before_filetime=UtcFiletime();
        (void)RecordInt(packet,Stage::SocketClose,[&]{return closesocket(owned);});
    }
    winsock.active=false;
    (void)RecordInt(packet,Stage::WinsockCleanup,[]{return WSACleanup();});
    packet.elapsed_ms=GetTickCount64()-started;
}

struct TailHandle {
    HANDLE value=INVALID_HANDLE_VALUE;
    TailHandle()=default;
    explicit TailHandle(HANDLE raw) noexcept:value(raw){}
    TailHandle(const TailHandle&)=delete;
    TailHandle& operator=(const TailHandle&)=delete;
    TailHandle(TailHandle&& other) noexcept:value(other.value){other.value=INVALID_HANDLE_VALUE;}
    TailHandle& operator=(TailHandle&& other) noexcept {
        if(this!=&other){if(value!=INVALID_HANDLE_VALUE)(void)CloseHandle(value);
            value=other.value;other.value=INVALID_HANDLE_VALUE;}return *this;
    }
    ~TailHandle(){if(value!=INVALID_HANDLE_VALUE)(void)CloseHandle(value);}
    bool Close() noexcept {
        const HANDLE owned=value;value=INVALID_HANDLE_VALUE;
        return owned!=INVALID_HANDLE_VALUE && CloseHandle(owned)!=FALSE;
    }
};
struct DirectoryPin {TailHandle handle;BY_HANDLE_FILE_INFORMATION identity{};};
bool OrdinaryDirectory(const BY_HANDLE_FILE_INFORMATION& info) noexcept {
    return (info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0 &&
        (info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)==0;
}
bool SameDirectory(const BY_HANDLE_FILE_INFORMATION& a,const BY_HANDLE_FILE_INFORMATION& b) noexcept {
    return OrdinaryDirectory(a) && OrdinaryDirectory(b) && a.dwVolumeSerialNumber==b.dwVolumeSerialNumber &&
        a.nFileIndexHigh==b.nFileIndexHigh && a.nFileIndexLow==b.nFileIndexLow;
}
bool ReservedDosComponent(const std::wstring& component) {
    std::wstring stem=component.substr(0,component.find(L'.'));
    for(auto& ch:stem)if(ch>=L'a' && ch<=L'z')ch=static_cast<wchar_t>(ch-L'a'+L'A');
    if(stem==L"CON" || stem==L"PRN" || stem==L"AUX" || stem==L"NUL")return true;
    return stem.size()==4 && (stem.compare(0,3,L"COM")==0 || stem.compare(0,3,L"LPT")==0) &&
        stem[3]>=L'1' && stem[3]<=L'9';
}
bool PinStage(const std::wstring& stage,std::vector<DirectoryPin>& pins) {
    if(stage.size()<4 || stage.size()>240 || !((stage[0]>=L'A' && stage[0]<=L'Z') ||
        (stage[0]>=L'a' && stage[0]<=L'z')) || stage[1]!=L':' || stage[2]!=L'\\')return false;
    const std::wstring root=stage.substr(0,3);
    if(GetDriveTypeW(root.c_str())!=DRIVE_FIXED)return false;
    std::vector<std::wstring> ancestors{root};std::size_t begin=3;
    while(begin<stage.size()) {
        const auto end=stage.find(L'\\',begin);
        const auto component=stage.substr(begin,end==std::wstring::npos?end:end-begin);
        if(component.empty() || component==L"." || component==L".." || component.back()==L'.' ||
            ReservedDosComponent(component))return false;
        for(const wchar_t ch:component)if(!((ch>=L'A' && ch<=L'Z') || (ch>=L'a' && ch<=L'z') ||
            (ch>=L'0' && ch<=L'9') || ch==L'_' || ch==L'-' || ch==L'.'))return false;
        ancestors.push_back(stage.substr(0,end));
        if(end==std::wstring::npos)break;
        begin=end+1;if(begin==stage.size())return false;
    }
    for(const auto& path:ancestors) {
        DirectoryPin pin;pin.handle=TailHandle(CreateFileW(path.c_str(),FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY,
            FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
        if(pin.handle.value==INVALID_HANDLE_VALUE || !GetFileInformationByHandle(pin.handle.value,&pin.identity) ||
            !OrdinaryDirectory(pin.identity))return false;
        if(!pins.empty() && pin.identity.dwVolumeSerialNumber!=pins[0].identity.dwVolumeSerialNumber)return false;
        pins.push_back(std::move(pin));
    }return !pins.empty();
}
bool PinsUnchanged(const std::vector<DirectoryPin>& pins) noexcept {
    for(const auto& pin:pins){BY_HANDLE_FILE_INFORMATION current{};
        if(!GetFileInformationByHandle(pin.handle.value,&current) || !SameDirectory(pin.identity,current))return false;
    }return !pins.empty();
}
struct NativeRenameLease {
    native_publication::RenameRequest request;
    std::vector<DirectoryPin> directories;
    TailHandle pin;
};
static_assert(noexcept(std::declval<std::vector<DirectoryPin>&>()=
    std::declval<std::vector<DirectoryPin>&&>()),"directory ownership transfer must not throw");
struct TailFileBackend {
    std::vector<DirectoryPin>& directories;
    std::wstring temporary;
    std::string leaf;
    TailHandle writer,pin;
    TailFileBackend(std::vector<DirectoryPin>& dirs,const std::wstring& stage,const std::string& name):
        directories(dirs),temporary(stage+L"\\"+std::wstring(name.begin(),name.end())+L".tmp"),leaf(name){}
    bool CreateNew() {
        if(!native_publication::CanonicalLeaf(leaf) || !PinsUnchanged(directories))return false;
        writer=TailHandle(CreateFileW(temporary.c_str(),GENERIC_WRITE|DELETE|FILE_READ_ATTRIBUTES,0,nullptr,
            CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
        if(writer.value==INVALID_HANDLE_VALUE)return false;
        BY_HANDLE_FILE_INFORMATION info{};
        return GetFileInformationByHandle(writer.value,&info) &&
            (info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))==0 &&
            info.nNumberOfLinks==1 && info.nFileSizeHigh==0 && info.nFileSizeLow==0 &&
            info.dwVolumeSerialNumber==directories.back().identity.dwVolumeSerialNumber;
    }
    bool WriteAll(const std::string& bytes) noexcept {
        std::size_t offset=0;
        while(offset<bytes.size()) {DWORD written=0;
            const DWORD request=static_cast<DWORD>(bytes.size()-offset);
            if(!WriteFile(writer.value,bytes.data()+offset,request,&written,nullptr) || !written || written>request)return false;
            offset+=written;
        }return true;
    }
    bool Flush() noexcept {return FlushFileBuffers(writer.value)!=FALSE;}
    bool PinForRename() noexcept {
        HANDLE reduced=INVALID_HANDLE_VALUE;
        if(!DuplicateHandle(GetCurrentProcess(),writer.value,GetCurrentProcess(),&reduced,
            DELETE|FILE_READ_ATTRIBUTES,FALSE,0))return false;
        pin=TailHandle(reduced);return true;
    }
    bool CloseWriter() noexcept {return writer.Close();}
    bool PublishNoReplace() {
        if(!PinsUnchanged(directories))return false;
        BY_HANDLE_FILE_INFORMATION info{};
        if(!GetFileInformationByHandle(pin.value,&info) ||
            (info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))!=0 ||
            info.nNumberOfLinks!=1 || info.dwVolumeSerialNumber!=directories.back().identity.dwVolumeSerialNumber)return false;
        auto owner=std::make_unique<NativeRenameLease>();
        if(!owner->request.Prepare(leaf))return false;
        owner->directories=std::move(directories);owner->pin=std::move(pin);
        return native_publication::PublishOnce(std::move(owner),
            [](NativeRenameLease& owned) noexcept {
                return NtSetInformationFile(owned.pin.value,&owned.request.io,
                    owned.request.bytes.data(),owned.request.length,native_publication::kFileRenameInformation);
            },[this](NativeRenameLease& owned) noexcept {
                directories=std::move(owned.directories);pin=std::move(owned.pin);
            });
    }
    bool ClosePin() noexcept {return pin.Close();}
};
void WriteTailSilently(const Packet& packet,const tail_protocol::Capture& capture) noexcept {
    try {
        wchar_t stageRaw[241]{},nonceRaw[33]{};
        const DWORD stageBytes=GetEnvironmentVariableW(L"CNG_UDP_TAIL_STAGE",stageRaw,241);
        const DWORD nonceBytes=GetEnvironmentVariableW(L"CNG_UDP_TAIL_NONCE",nonceRaw,33);
        if(!stageBytes || stageBytes>=241 || nonceBytes!=32)return;
        std::string nonce;nonce.reserve(32);
        for(std::size_t i=0;i<32;++i){if(nonceRaw[i]>127)return;nonce+=static_cast<char>(nonceRaw[i]);}
        if(!tail_protocol::NonceValid(nonce))return;
        FILETIME created{},exited{},kernel{},user{};
        if(!GetProcessTimes(GetCurrentProcess(),&created,&exited,&kernel,&user))return;
        tail_protocol::Sidecar sidecar;sidecar.execution_nonce=nonce;sidecar.process_id=GetCurrentProcessId();
        sidecar.process_created_filetime=FiletimeBits(created);sidecar.packet=packet;sidecar.tail=capture;
        std::string bytes;if(!tail_protocol::Format(sidecar,bytes))return;
        const std::wstring stage(stageRaw,stageBytes);std::vector<DirectoryPin> pins;
        if(!PinStage(stage,pins))return;
        TailFileBackend backend(pins,stage,tail_protocol::FileName(sidecar.process_id,sidecar.process_created_filetime));
        (void)tail_protocol::PublishSidecar(backend,bytes);
    } catch(...) {
        // The old parent combines stdout/stderr; evidence channel failures are
        // represented only by missing/temporary files, never pipe diagnostics.
    }
}
} // namespace

int wmain(int argc,wchar_t** argv) {
    Packet packet;
#if defined(CNG_DIAGNOSTIC_NONTARGET)
    packet.identity=protocol::Identity::NonTarget;
#endif
    if(!SelectEndpoint(argc,argv,packet)) {
        std::cerr << "CNG_PROBE_DIAGNOSTICS_V2_FIXED_FIVE_LOOPBACK_TUPLES_REQUIRED\n";
        return 2;
    }
    try {
        const bool udp=protocol::kEndpoints[static_cast<std::size_t>(packet.endpoint)].udp;
        tail_protocol::Capture capture;
        if(udp)RunUdpWithTail(packet,capture);else Run(packet);
        std::string output;
        if(!protocol::Format(packet,output)) {
            if(protocol::FormatRejectedEvidence(packet,output))std::cout << output << std::flush;
            std::cerr << "CNG_PROBE_DIAGNOSTICS_V2_INTERNAL_SCHEMA_ERROR\n";return 3;
        }
        const int exit=protocol::Assess(packet).ExitCode();
        if(udp)WriteTailSilently(packet,capture);
        std::cout << output;
        return exit;
    } catch(...) {
        std::cerr << "CNG_PROBE_DIAGNOSTICS_V2_INTERNAL_EXCEPTION\n";return 3;
    }
}
