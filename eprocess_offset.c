#include <windows.h>
#include <initguid.h>
#include <dbgeng.h>
#include <stdio.h>
#include <string.h>

/* Query type metadata for the kernel loaded in this debugging session. */
static HRESULT active_process_links_offset(IDebugSymbols *symbols, ULONG *offset)
{
    ULONG64 base;
    ULONG type_id;
    HRESULT hr = symbols->lpVtbl->GetModuleByModuleName(symbols, "nt", 0, NULL, &base);
    if (FAILED(hr)) return hr;
    hr = symbols->lpVtbl->GetTypeId(symbols, base, "_EPROCESS", &type_id);
    if (FAILED(hr)) return hr;
    return symbols->lpVtbl->GetFieldOffset(symbols, base, type_id, "ActiveProcessLinks", offset);
}

int main(int argc, char **argv)
{
    IDebugClient *client = NULL;
    IDebugControl *control = NULL;
    IDebugSymbols *symbols = NULL;
    const char *stage = "DebugCreate";
    ULONG offset;
    HRESULT hr;

    if (argc > 3) {
        fprintf(stderr, "Usage: %s [--live | kernel.dmp] [symbol-path]\n", argv[0]);
        return 2;
    }
    hr = DebugCreate(&IID_IDebugClient, (void **)&client);
    if (FAILED(hr)) goto done;
    stage = "QueryInterface(IDebugControl)";
    hr = client->lpVtbl->QueryInterface(client, &IID_IDebugControl, (void **)&control);
    if (FAILED(hr)) goto done;
    stage = "QueryInterface(IDebugSymbols)";
    hr = client->lpVtbl->QueryInterface(client, &IID_IDebugSymbols, (void **)&symbols);
    if (FAILED(hr)) goto done;
    stage = "SetSymbolPath";
    hr = symbols->lpVtbl->SetSymbolPath(symbols, argc == 3 ? argv[2] : "srv*https://msdl.microsoft.com/download/symbols");
    if (FAILED(hr)) goto done;
    if (argc == 1 || strcmp(argv[1], "--live") == 0) {
        stage = "AttachKernel (local)";
        hr = client->lpVtbl->AttachKernel(client, DEBUG_ATTACH_LOCAL_KERNEL, NULL);
    } else {
        stage = "OpenDumpFile";
        hr = client->lpVtbl->OpenDumpFile(client, argv[1]);
    }
    if (FAILED(hr)) goto done;
    stage = "WaitForEvent";
    hr = control->lpVtbl->WaitForEvent(control, 0, INFINITE);
    if (hr != S_OK) goto done;
    stage = "Resolve nt!_EPROCESS.ActiveProcessLinks";
    hr = active_process_links_offset(symbols, &offset);
    if (hr == S_OK) printf("nt!_EPROCESS.ActiveProcessLinks = 0x%lX bytes\n", offset);

done:
    if (hr != S_OK) fprintf(stderr, "%s failed (HRESULT 0x%08lX)\n", stage, (unsigned long)hr);
    if (symbols) symbols->lpVtbl->Release(symbols);
    if (control) control->lpVtbl->Release(control);
    if (client) client->lpVtbl->Release(client);
    return hr == S_OK ? 0 : 1;
}
