import re

class ZentraleError(Exception): pass
class AuthError(ZentraleError): pass
class LeaseLostError(ZentraleError): pass
class ConflictError(ZentraleError): pass
class RetryableError(ZentraleError): pass
class PermanentError(ZentraleError): pass
class BlockedError(ZentraleError): pass

def classify_http(status):
    if status in (401, 403): return AuthError
    if status == 409: return ConflictError
    if status == 410: return LeaseLostError
    if status in (408, 425, 429) or status >= 500: return RetryableError
    return PermanentError

def redact(text):
    text = re.sub(r'(?i)\bBearer(?:%20|\s+)[^\s"\',;]+', 'Bearer [redacted]', str(text))
    text = re.sub(r'(?i)(://[^/\s:@]+:)[^@\s/]+@', r'\1[redacted]@', text)
    return re.sub(r'''(?ix)(["']?(?:[\w-]*(?:token|secret|password|api[_-]?key|authorization)[\w-]*)["']?\s*[:=]\s*)(?:"[^"\n]*"|'[^'\n]*'|[^\s,;}]+)''', r'\1[redacted]', text)
