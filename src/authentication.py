# locate a registred users CA and encrypted private key using thier email address

import ssl
import hashlib
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import NameOID



CA_CERT = Path("ca/ca_cert.pem")

def get_identity_paths(email):
    email = email.strip().lower()  #normalize email

    identity_id = hashlib.sha256( # hash the email to create a unique identity ID
        email.encode("utf-8")
    ).hexdigest()

    identity_dir = Path("identities") / identity_id # create a directory path for the identity
    
    cert_path = identity_dir / "certificate.pem"#path to the user's certificate
    key_path = identity_dir / "private_key.pem" #path to the user's private key

    if not cert_path.exists() or not key_path.exists():
        raise FileNotFoundError("User identity files not found.")
    
    return cert_path, key_path


# class to create a secure SSL context for the server using the user's certificate and private key
def create_server_context(email, password):
    cert_path, key_path = get_identity_paths(email) 

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER) # create a SSL context for the server
    context.minimum_version = ssl.TLSVersion.TLSv1_3 # set the minimum TLS version 

    context.load_cert_chain(
        certfile=str(cert_path),
        keyfile=str(key_path),
        password=password
    )

    context.load_verify_locations(cafile=str(CA_CERT)) # load the CA certificate to verify client certificates
    context.verify_mode = ssl.CERT_REQUIRED # require client certificates for authentication

    return context

def create_client_context(email, password):
    cert_path, key_path = get_identity_paths(email)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT) # create a SSL context for the client
    context.minimum_version = ssl.TLSVersion.TLSv1_3 # set the minimum TLS version

    context.load_cert_chain(
        certfile=str(cert_path),
        keyfile=str(key_path),
        password=password
    )

    context.load_verify_locations(cafile=str(CA_CERT)) # load the CA certificate to verify server certificates
    context.check_hostname = False # disable hostname checking for selfsigned certificates
    context.verify_mode = ssl.CERT_REQUIRED # require server certificates for authentication

    return context

#get the email address from the peer's certificate after a secure connection is established
def get_peer_email(secure_connection): #
    cert_data = secure_connection.getpeercert(
        binary_form=True
    )

    if not cert_data:
        raise ValueError("Peer certificate not found.")

    certificate = x509.load_der_x509_certificate(cert_data) # load the peer's certificate in DER format

    emails = certificate.subject.get_attributes_for_oid(
        NameOID.EMAIL_ADDRESS
    )

    if len(emails) != 1:
        raise ValueError("Invalid email identity in certificate.")

    return emails[0].value.strip().lower()