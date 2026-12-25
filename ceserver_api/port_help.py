from enum import IntFlag


class TH32CS(IntFlag):
    SNAPPROCESS = 0x2
    SNAPTHREAD = 0x4
    SNAPMODULE = 0x8
    SNAPFIRSTMODULE = 0x40000000


class PageProtection(IntFlag):
    """Windows-style protections used on the wire.

    ceserver derives them from the ``rwx`` letters of ``/proc/<pid>/maps`` and
    only looks at ``w`` and ``x``: a ``---p`` mapping is reported as READONLY.
    """
    NOACCESS = 0x1
    READONLY = 0x2
    READWRITE = 0x4
    WRITECOPY = 0x8
    EXECUTE = 0x10
    EXECUTE_READ = 0x20
    EXECUTE_READWRITE = 0x40


class MemoryType(IntFlag):
    NONE = 0
    PRIVATE = 0x20000
    MAPPED = 0x40000


class RegionFlags(IntFlag):
    """Filters accepted by CMD_VIRTUALQUERYEXFULL (``VQE_*`` upstream)."""
    NONE = 0
    PAGED_ONLY = 1
    DIRTY_ONLY = 2
    NO_SHARED = 4
