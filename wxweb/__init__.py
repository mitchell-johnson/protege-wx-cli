"""wxweb — CLI client for the ICT Protege WX web-programming interface.

Speaks the same AES-encrypted request protocol the controller's own web UI
uses (reverse-engineered from the panel-served include/encrypt.js,
include/secure.js and include/functions.js). See README.md for the protocol
write-up.
"""
from .client import WXClient, AuthError, SessionError, WXError

__all__ = ["WXClient", "AuthError", "SessionError", "WXError"]
