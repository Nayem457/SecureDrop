# we need create user session because when someone is logs in it needs to remember who is authenticated 
# we would also need to create an encryption ket that would be used in milstone 3 to encrypt and decrypt contacts

import ssl
from dataclasses import dataclass, field

@dataclass
class UserSession:
    email: str
    contact_key: bytes = field(repr=False)  # this key will be used for encrypting and decrypting contacts
    authenticated: bool = True  # indicates if the user is currently authenticated

    server_context: ssl.SSLContext | None = field( # this context will be used for secure server connections
        default=None, repr=False
    )

    client_context: ssl.SSLContext | None = field( # this context will be used for secure client connections
        default=None, repr=False
    )

def create_session(email, contact_key):
    return UserSession(
        email=email,
        contact_key=contact_key
    )

def close_session(session):
    session.authenticated = False
    session.contact_key = b""  # removes the contact key for security reasons
    session.server_context = None  # removes the server context for security reasons
    session.client_context = None  # removes the client context for security reasons
