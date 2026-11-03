// Windows SDK /c validation only. Never link or execute this source in CI.
#include "a750p0_owned_listener_windows.hpp"

cng::p0::listener::ListenerStopReport CompileOnlyOwnedListener() {
    cng::p0::listener::ListenerSession session(L"CNG-A750P0-Candidate-V3.exe");
    session.Start();
    session.Verify();
    cng::p0::listener::VerifyOwnedListener(session.Identity(),L"CNG-A750P0-Candidate-V3.exe");
    return session.Stop();
}
bool CompileOnlyListenerDispatch(int argc,wchar_t** argv,int& exit_code) {
    return cng::p0::listener::ListenerSession::Dispatch(argc,argv,L"CNG-A750P0-Candidate-V3.exe",exit_code);
}
