"""Safe secret-file reading for live passive mode (never logs values)."""
import os
import stat

from .models import ConfigError

MAX_SECRET_BYTES = 4096


def read_secret(secret_ref_type, secret_ref_path):
    """Return Bearer secret or None for explicit no-auth; fail closed on unsafe files."""
    if secret_ref_type == "none":
        return None
    if secret_ref_type != "file":
        raise ConfigError("CONFIG_SECRET_REF_INVALID", "unsupported secret reference type")
    if not secret_ref_path:
        raise ConfigError("CONFIG_SECRET_REF_INVALID", "secret file path is empty")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(secret_ref_path, flags)
    except OSError as exc:
        if getattr(exc, "errno", None) == getattr(os, "ELOOP", 40):
            raise ConfigError("SECRET_SYMLINK", "secret file must not be a symlink") from None
        raise ConfigError("SECRET_READ_ERROR", "cannot open secret file") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ConfigError("SECRET_NOT_REGULAR", "secret must be a regular file")
        if st.st_mode & 0o007:
            raise ConfigError("SECRET_PERMISSIONS", "secret file must not be world-accessible")
        chunks = []
        total = 0
        while total <= MAX_SECRET_BYTES:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        data = b"".join(chunks)
        if len(data) > MAX_SECRET_BYTES:
            raise ConfigError("SECRET_TOO_LARGE", "secret file is too large")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise ConfigError("SECRET_INVALID", "secret file is not valid UTF-8") from None
        text = text.rstrip("\r\n")
        if not text:
            raise ConfigError("SECRET_EMPTY", "secret file is empty")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
            raise ConfigError("SECRET_INVALID", "secret contains control characters")
        return text
    finally:
        os.close(fd)
