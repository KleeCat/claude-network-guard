// Adapter for Linux-based unit test ONLY. Actual Windows executable uses wmain.
#include <string>
#include <vector>
extern int wmain(int argc, wchar_t** argv);
int main(int argc, char** argv) {
    std::vector<std::wstring> items;
    std::vector<wchar_t*> ptrs;
    for (int i=0;i<argc;++i) {
        std::wstring w;
        for (const char* p=argv[i];*p;++p) w.push_back(static_cast<unsigned char>(*p));
        items.push_back(w);
    }
    for (auto& v:items) ptrs.push_back(v.data());
    return wmain(argc, ptrs.data());
}
