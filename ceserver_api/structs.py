"""Message layouts of the ceserver protocol.

Every structure upstream is declared under ``#pragma pack(1)``. Checked against
cheat-engine/cheat-engine at commit ec45d5f47f92a239ba0bf51ec5d04a7509c3fd37
(``Cheat Engine/ceserver/ceserver.h``, ``ceserver.c`` and ``api.h``).
"""
from construct import Struct, Int32sl, Int8ul, Int32ul, Int64sl, Int64ul, Float32l

# CeVersion
CeVersion = Struct(
    "version" / Int32sl,
    "stringsize" / Int8ul,
    # versionstring se lee por separado usando stringsize
)

# CeCreateToolhelp32Snapshot
CeCreateToolhelp32Snapshot = Struct(
    "dwFlags" / Int32ul,
    "th32ProcessID" / Int32ul,
)

# CeProcessEntry
CeProcessEntry = Struct(
    "result" / Int32sl,
    "pid" / Int32sl,
    "processnamesize" / Int32sl,
    # processname se lee por separado usando processnamesize
)

# CeModuleEntry
CeModuleEntry = Struct(
    "result" / Int32sl,
    "modulebase" / Int64ul,  # int64_t upstream; an address, so read as unsigned
    "modulepart" / Int32sl,
    "modulesize" / Int32ul,
    "modulefileoffset" / Int32ul,
    "modulenamesize" / Int32sl,
)

# CeVirtualQueryExInput
CeVirtualQueryExInput = Struct(
    "handle" / Int32sl,
    "baseaddress" / Int64ul,
)

# CeVirtualQueryExOutput
CeVirtualQueryExOutput = Struct(
    "result" / Int8ul,
    "protection" / Int32ul,
    "type" / Int32ul,
    "baseaddress" / Int64ul,
    "size" / Int64ul,
)

# CeVirtualQueryExFullInput
CeVirtualQueryExFullInput = Struct(
    "handle" / Int32sl,
    "flags" / Int8ul,
)

# Entries sent by CMD_VIRTUALQUERYEXFULL.
# ceserver.h declares a CeVirtualQueryExFullOutput with the fields in another
# order, but ceserver.c never uses it: it sends the RegionInfo of api.h as is.
CeVirtualQueryExFullOutput = Struct(
    "baseaddress" / Int64ul,
    "size" / Int64ul,
    "protection" / Int32ul,
    "type" / Int32ul,
)

# CeReadProcessMemoryInput
CeReadProcessMemoryInput = Struct(
    "handle" / Int32ul,
    "address" / Int64ul,
    "size" / Int32ul,
    "compress" / Int8ul,
)

# CeReadProcessMemoryOutput
CeReadProcessMemoryOutput = Struct(
    "read" / Int32sl,
)

# CeWriteProcessMemoryInput
CeWriteProcessMemoryInput = Struct(
    "handle" / Int32sl,
    "address" / Int64ul,  # int64_t upstream; same bytes, but accepts addresses >= 2**63
    "size" / Int32sl,
)

# CeWriteProcessMemoryOutput
CeWriteProcessMemoryOutput = Struct(
    "written" / Int32sl,
)

# CeSetBreapointInput (corrigiendo el typo en el nombre)
CeSetBreakpointInput = Struct(
    "hProcess" / Int32ul,
    "tid" / Int32sl,
    "debugreg" / Int32sl,
    "Address" / Int64ul,
    "bptype" / Int32sl,
    "bpsize" / Int32sl,
)

# CeSetBreapointOutput
CeSetBreakpointOutput = Struct(
    "result" / Int32sl,
)

# CeRemoveBreapointInput
CeRemoveBreakpointInput = Struct(
    "hProcess" / Int32ul,
    "tid" / Int32ul,
    "debugreg" / Int32ul,
    "wasWatchpoint" / Int32ul,
)

# CeRemoveBreapointOutput
CeRemoveBreakpointOutput = Struct(
    "result" / Int32sl,
)

# CMD_WAITFORDEBUGEVENT (anonymous struct in ceserver.c)
CeWaitForDebugEventInput = Struct(
    "hProcess" / Int32ul,
    "timeout" / Int32sl,  # milliseconds
)

# DebugEvent (api.h). The last 8 bytes are a union: an address for SIGTRAP, or
# three uint8 breakpoint counts for the "create process" event.
CeDebugEvent = Struct(
    "debugevent" / Int32sl,
    "threadid" / Int64sl,
    "address" / Int64ul,
)

# CMD_CONTINUEFROMDEBUGEVENT (anonymous struct in ceserver.c)
CeContinueFromDebugEventInput = Struct(
    "hProcess" / Int32ul,
    "tid" / Int32sl,
    "ignore" / Int32sl,  # 0 = deliver the signal, 1 = drop it, 2 = single step
)

# CMD_GETTHREADCONTEXT (anonymous struct in ceserver.c)
CeGetThreadContextInput = Struct(
    "hProcess" / Int32ul,
    "tid" / Int32ul,
)

# CeSuspendThreadInput
CeSuspendThreadInput = Struct(
    "hProcess" / Int32ul,
    "tid" / Int32sl,
)

# CeSuspendThreadOutput
CeSuspendThreadOutput = Struct(
    "result" / Int32sl,
)

# CeResumeThreadInput
CeResumeThreadInput = Struct(
    "hProcess" / Int32ul,
    "tid" / Int32sl,
)

# CeResumeThreadOutput
CeResumeThreadOutput = Struct(
    "result" / Int32sl,
)

# CeAllocInput
CeAllocInput = Struct(
    "hProcess" / Int32ul,
    "preferedBase" / Int64ul,
    "size" / Int32ul,
    "windowsprotection" / Int32ul,
)

# CeAllocOutput
CeAllocOutput = Struct(
    "address" / Int64ul,  # 0=fail
)

# CeFreeInput
CeFreeInput = Struct(
    "hProcess" / Int32ul,
    "address" / Int64ul,
    "size" / Int32ul,
)

# CeFreeOutput
CeFreeOutput = Struct(
    "result" / Int32ul,
)

# CeCreateThreadInput
CeCreateThreadInput = Struct(
    "hProcess" / Int32ul,
    "startaddress" / Int64ul,
    "parameter" / Int64ul,
)

# CeCreateThreadOutput
CeCreateThreadOutput = Struct(
    "threadhandle" / Int32ul,
)

# CeLoadModuleInput
CeLoadModuleInput = Struct(
    "hProcess" / Int32ul,
    "modulepathlength" / Int32ul,
    # modulepath se lee por separado usando modulepathlength
)

# CeLoadModuleInputEx
CeLoadModuleInputEx = Struct(
    "hProcess" / Int32ul,
    "dlopenaddress" / Int64ul,
    "modulepathlength" / Int32ul,
    # modulepath se lee por separado usando modulepathlength
)

# CeLoadModuleOutput
CeLoadModuleOutput = Struct(
    "result" / Int32ul,
)

# CeSpeedhackSetSpeedInput
CeSpeedhackSetSpeedInput = Struct(
    "hProcess" / Int32ul,
    "speed" / Float32l,
)

# CeSpeedhackSetSpeedOutput
CeSpeedhackSetSpeedOutput = Struct(
    "result" / Int32ul,
)

# CeChangeMemoryProtection
CeChangeMemoryProtection = Struct(
    "hProcess" / Int32ul,
    "address" / Int64ul,
    "size" / Int32ul,
    "windowsprotection" / Int32ul,
)

# CMD_CHANGEMEMORYPROTECTION reply
CeChangeMemoryProtectionOutput = Struct(
    "result" / Int32ul,
    "oldprotection" / Int32ul,
)

# CeReadPipe
CeReadPipe = Struct(
    "hPipe" / Int32ul,
    "size" / Int32ul,
    "timeout" / Int32ul,
)

# CeWritePipe
CeWritePipe = Struct(
    "hPipe" / Int32ul,
    "size" / Int32ul,
    "timeout" / Int32ul,
    # data[size] se lee por separado usando size
)

# CeAobScanInput
CeAobScanInput = Struct(
    "hProcess" / Int32ul,
    "start" / Int64ul,
    "end" / Int64ul,
    "inc" / Int32sl,
    "protection" / Int32sl,
    "scansize" / Int32sl,
)
