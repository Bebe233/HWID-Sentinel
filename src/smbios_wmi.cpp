#include "hwid_sentinel/hwid.hpp"

#include <windows.h>

#include <comdef.h>
#include <wbemidl.h>

#include <sstream>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

namespace hwid {

static bool exec_wmi_scalar(const wchar_t* wql, const wchar_t* field, std::wstring& out) {
    out.clear();
    IWbemLocator* locator = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator,
                                  reinterpret_cast<void**>(&locator));
    if (FAILED(hr) || !locator) return false;

    IWbemServices* services = nullptr;
    hr = locator->ConnectServer(_bstr_t(L"ROOT\\CIMV2"), nullptr, nullptr, nullptr, 0, nullptr, nullptr,
                                &services);
    locator->Release();
    if (FAILED(hr) || !services) return false;

    hr = CoSetProxyBlanket(services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL,
                           RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);

    IEnumWbemClassObject* enumerator = nullptr;
    hr = services->ExecQuery(bstr_t("WQL"), bstr_t(wql), WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                           nullptr, &enumerator);
    services->Release();
    if (FAILED(hr) || !enumerator) return false;

    IWbemClassObject* obj = nullptr;
    ULONG returned = 0;
    hr = enumerator->Next(WBEM_INFINITE, 1, &obj, &returned);
    enumerator->Release();
    if (FAILED(hr) || returned == 0 || !obj) return false;

    VARIANT val;
    VariantInit(&val);
    hr = obj->Get(field, 0, &val, nullptr, nullptr);
    obj->Release();
    if (FAILED(hr) || val.vt != VT_BSTR || !val.bstrVal) {
        VariantClear(&val);
        return false;
    }
    out.assign(val.bstrVal, SysStringLen(val.bstrVal));
    VariantClear(&val);
    return !out.empty();
}

bool collect_board_token(std::wstring& out) {
    bool need_uninit = false;
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) {
        return false;
    }
    if (hr == S_OK) need_uninit = true;

    std::wstring product_uuid;
    std::wstring board_serial;
    exec_wmi_scalar(L"SELECT UUID FROM Win32_ComputerSystemProduct", L"UUID", product_uuid);
    exec_wmi_scalar(L"SELECT SerialNumber FROM Win32_BaseBoard", L"SerialNumber", board_serial);

    if (need_uninit) CoUninitialize();

    std::wostringstream acc;
    if (!product_uuid.empty()) acc << L"UUID:" << product_uuid;
    if (!board_serial.empty()) {
        if (!acc.str().empty()) acc << L'|';
        acc << L"BB:" << board_serial;
    }
    out = acc.str();
    return !out.empty();
}

}  // namespace hwid
