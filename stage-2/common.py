"""Shared primitives for the Exposure HTTP and domain layers."""

from functools import lru_cache


class ApiError(Exception):
    def __init__(self, status, code, message=None):
        self.status = status
        self.code = code
        self.message = message or code.replace("_", " ").capitalize() + "."
        super().__init__(self.message)

    def response(self):
        return self.status, {"error": {"code": self.code, "message": self.message}}


@lru_cache(maxsize=16384)
def version_key(version):
    """Compare structurally validated versions by numeric components."""
    return tuple(map(int, version.split(".")))
