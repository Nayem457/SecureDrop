SecureDrop
Binyam Menkr, Nathan Damtew, Delvin Quansah

SecureDrop is a Python-based command-line application for
securely sharing files between trusted contacts over a
local network.

This project was developed for COMP 2300 — Introduction
to Computer Security at UMass Lowell.

## Features

- User registration and login
- Password strength validation
- Secure password hashing using scrypt
- RSA key generation and digital certificates
- Authenticated user session management
- Encrypted contact storage using AES-256-GCM
- Automatic local network detection
- Online contact discovery using UDP
- Mutual contact verification
- Mutual authentication using TLS 1.3
- Secure file transfers using TCP
- Receiver approval or rejection of file requests
- SHA-256 file integrity verification
- Replay protection using sequence numbers and challenges
- Large file transfers using chunks
- Protection against overwriting existing files
- Automatic cleanup of incomplete file transfers

## Requirements

- Python 3.10 or later
- PyCryptodome
- cryptography
- psutil
- pytest (for testing)
- Local network connectivity

Linux is the target platform. The application has also
been successfully tested between two macOS computers.

Requirements

* Python 3.9+
* PyCryptodome
* cryptography
* psutil

Installation

Clone the repository:

```bash
git clone https://github.com/Nayem457/SecureDrop.git
cd SecureDrop
```

Create a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
python3 -m pip install -r requirements.txt
```

## Certificate Authority Setup

SecureDrop uses digital certificates to authenticate users.

For development, initialize the certificate authority on
the trusted certificate-issuing machine:

```bash
python3 -m src.ca
```

The certificate authority generates:

- `ca/ca_cert.pem` — Public CA certificate
- `ca/ca_key.pem` — Private CA signing key

All participating clients must trust the same CA certificate
and possess their own signed user certificate and encrypted
private key.

The CA private key must remain on the trusted issuing machine.
Never upload it to GitHub or distribute it to other clients.

The current development registration process generates
user certificates locally using the CA signing key.
For separate clients, provision their signed identities
through the trusted issuing machine.

## Running SecureDrop

On macOS or Linux, make the launcher executable:

```bash
chmod +x secure_drop
```

Start the application:

```bash
./secure_drop
```

Alternatively, add the project directory to your PATH:

```bash
export PATH="$PWD:$PATH"
secure_drop
```

The application can also be launched directly using Python:

```bash
python3 secure_drop.py
```

If no user is registered, SecureDrop prompts the user
to create an account.

Otherwise, the user must log in using their registered
email address and password.

Incorrect login attempts allow the user to try again.

## Password Requirements

Passwords must contain:

- At least 12 characters
- At least one uppercase letter
- At least one lowercase letter
- At least one number
- At least one special character

Weak passwords are rejected before the user account
and authentication credentials are created.

## Available Commands

| Command | Description |
|---------|-------------|
| `help` | Display available commands |
| `add` | Add or update a contact |
| `list` | Display mutually authorized online contacts |
| `send <email> <file_path>` | Send a file to a contact |
| `requests` | Display pending file transfer requests |
| `accept <request_id>` | Approve a file transfer |
| `decline <request_id>` | Reject a file transfer |
| `whoami` | Display the current authenticated user |
| `logout` | Log out |
| `exit` | Log out and exit |
| `quit` | Exit SecureDrop |

## Online Contact Discovery

A contact is displayed only when:

1. The contact exists in the current user's contact list.
2. The contact has also added the current user.
3. Both users are online and reachable on the same
   local network.

SecureDrop automatically detects available local networks.

If multiple eligible networks are available, the user
is prompted to select a trusted network.

UDP discovery messages do not contain user email
addresses or contact lists.

## Sending Files

Both users must be logged in, connected to the same
local network, and have added each other as contacts.

Check available contacts:

```text
secure_drop> list
```

Send a file:

```text
secure_drop> send alice@example.com /path/to/file.txt
```

The receiver receives a notification containing the
sender, filename, file size and request ID.

The receiver can approve the request:

```text
secure_drop> accept <request_id>
```

Or reject the request:

```text
secure_drop> decline <request_id>
```

Replace `<request_id>` with the actual request ID
displayed by SecureDrop.

Approved files are saved in:

```text
~/SecureDropDownloads/
```

File transfer characteristics:

- Maximum file size: 1 GiB
- Chunk size: 64 KiB
- Approval timeout: 60 seconds
- Original filenames are preserved
- Existing files are not overwritten
- Incomplete temporary files are removed
- File integrity is verified before reporting success

## Network Configuration

| Protocol | Port | Purpose |
|----------|------|---------|
| TCP | 5050 | Authenticated communication and file transfers |
| UDP | 5051 | Local network discovery |

Both clients must be reachable over the local network.
Firewalls or wireless client isolation may prevent
communication between devices.

## Security Design

### Password Security

Passwords are protected using scrypt with randomly
generated salts. Plaintext passwords are not stored
in the user account database.

Password hashes are compared using a constant-time
comparison function.

### Digital Certificates

Each user has an RSA private key and a CA-signed
digital certificate.

Private keys are encrypted using the user's password.

Certificates establish authenticated user identities
during secure network communication.

### Session Management

After successful login, SecureDrop maintains an
authenticated session containing the information
required for encrypted contact storage and TLS
communication.

Session references are cleared and network listeners
are stopped when the user logs out.

### Contact Confidentiality and Integrity

Contact lists are encrypted using AES-256-GCM.

The encryption key is derived from the user's password
using scrypt.

AES-GCM authentication detects unauthorized
modifications to encrypted contact data.

### Mutual Authentication

SecureDrop uses mutual TLS 1.3 authentication.

Both communicating clients present certificates
signed by the trusted certificate authority.

Certificate identities are checked against the
users' contact lists before authorized communication
or file transfers are permitted.

TLS establishes protected session keys for encrypted
communication.

### Secure File Transfer

Files are transmitted through authenticated and
encrypted TLS connections.

Files are processed in chunks instead of loading
the entire file into memory.

The sender and receiver calculate SHA-256 hashes
to verify file integrity.

The receiver saves the completed file only after
successful integrity verification.

### Replay Protection

Each outgoing file transfer starts with a randomly
generated initial sequence number.

The receiver verifies the sequence number of each
received chunk.

Repeated or unexpected sequence numbers are rejected.

A fresh receiver-generated challenge provides
additional protection against replaying previous
transfer messages.

## Project Structure

```text
SecureDrop/
├── secure_drop
├── secure_drop.py
├── requirements.txt
├── README.md
├── src/
│   ├── registration.py
│   ├── login.py
│   ├── crypto_utils.py
│   ├── session.py
│   ├── ca.py
│   ├── certificates.py
│   ├── contacts.py
│   ├── storage.py
│   ├── authentication.py
│   ├── discovery.py
│   ├── network.py
│   ├── network_config.py
│   ├── online_contacts.py
│   └── file_transfer.py
└── tests/
    ├── test_file_transfer.py
    ├── test_password_strength.py
    └── Additional authentication and contact tests
```

## Testing

Run the automated security tests:

```bash
python3 -m pytest tests/test_file_transfer.py tests/test_password_strength.py -v
```

### Automated Test Results

| Test Category | Passed | Failed |
|---------------|--------|--------|
| File transfer security | 5 | 0 |
| Weak password rejection | 9 | 0 |
| Strong password acceptance | 3 | 0 |
| Total | 17 | 0 |

### Manual Testing

The following scenarios were successfully tested:

- User registration and login
- Incorrect password rejection
- Weak password rejection during registration
- Adding and updating contacts
- Encrypted contact storage
- Contact data tampering detection
- Mutual authentication
- Mutual contact verification
- Online and offline contact discovery
- File transfer between two physical macOS computers
- Receiver approval and rejection
- Successful transfer of a 10 MiB file
- Matching sender and receiver SHA-256 hashes
- Duplicate filename protection
- Temporary file cleanup
- Session and network listener cleanup


## Project Status

| Milestone | Status |
|-----------|--------|
| 1 — User Registration | Completed |
| 2 — User Login | Completed |
| 3 — Adding Contacts | Completed |
| 4 — Listing Contacts | Completed |
| 5 — Secure File Transfer | Completed |

All five milestones have been implemented.

## Course Information

Milestone	Status
1 — User Registration	Completed
2 — User Login	Completed
3 — Adding Contacts	Completed
4 — Listing Contacts	In Progress
5 — Secure File Transfer	Not Started
