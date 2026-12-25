"""Exceptions raised by :mod:`ceserver_api`.

Everything derives from :class:`CEServerError`, itself an ``Exception``, so
code written for 0.1.x that caught ``Exception`` keeps working.
"""
from __future__ import annotations


class CEServerError(Exception):
    """Base class of every error raised by this package."""


class CEConnectionError(CEServerError, ConnectionError):
    """The TCP connection failed, was closed by the peer, or was lost mid-reply."""


class NotConnectedError(CEConnectionError):
    """A command was issued before ``connect()`` or after the connection was lost."""


class CETimeoutError(CEServerError, TimeoutError):
    """The server did not answer in time.

    The connection is closed when this is raised: a late reply would otherwise
    be taken for the answer to the next command.
    """


class ProtocolError(CEServerError):
    """The server sent something that does not fit the protocol."""


class ProcessNotFoundError(CEServerError, LookupError):
    """No running process matches the requested name."""


class OpenProcessError(CEServerError):
    """The server could not open the process, or no process is open."""


class OperationFailedError(CEServerError):
    """The server understood the command but reported that it failed."""
