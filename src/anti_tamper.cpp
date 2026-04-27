#include "hwid_sentinel/binding.hpp"

#include <windows.h>

namespace hwid {

bool detect_debugger_present() {
    if (IsDebuggerPresent()) return true;
    BOOL remote = FALSE;
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote);
    return remote != FALSE;
}

}  // namespace hwid
