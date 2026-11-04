// Independent read-only diagnostic. CI compiles/inspects/deletes; never runs it.
// The versioned text is NOT accepted by the existing V3 experiment reviewer.
#include "../a750p0_endpoint_snapshot_v1_windows.hpp"
#include <cerrno>
#include <cwchar>
#include <iostream>

int wmain(int argc,wchar_t** argv) {
    if(argc<2 || argc>3 || std::wcscmp(argv[1],L"--snapshot")!=0) {
        std::wcerr << L"USAGE: CNG-EndpointSnapshot-Diagnostic-V1.exe --snapshot [expected-pid]\n";
        return 64; // No table API is called before exact argument validation.
    }
    std::uint32_t expected_pid=0;
    if(argc==3) {
        if(!*argv[2])return 64;
        for(const wchar_t* at=argv[2];*at;++at)if(*at<L'0' || *at>L'9')return 64;
        wchar_t* end=nullptr;errno=0;
        const auto value=std::wcstoull(argv[2],&end,10);
        if(errno || !end || *end || value>0xffffffffull)return 64;
        expected_pid=static_cast<std::uint32_t>(value);
    }
    try {
        const auto snapshot=cng::p0::endpoint_diag::windows::Capture(expected_pid);
        const auto text=cng::p0::endpoint_diag::Serialize(snapshot);
        std::cout << text;
        // A complete observation can contain residual rows. Exit 0 certifies
        // only complete table capture; released/owned fields remain separate.
        return std::cout.good() && cng::p0::endpoint_diag::Complete(snapshot)?0:2;
    } catch(...) {
        std::cerr << "CNG_ENDPOINT_SNAPSHOT_V1 valid=0 reason=DIAGNOSTIC_EXCEPTION\n";return 2;
    }
}
