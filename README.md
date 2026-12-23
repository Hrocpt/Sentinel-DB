# SentinelDB

Database for defensive operations: IOC repository, log scanner, and evidence log. Written in Rust, with zero external dependencies.

Table of Contents

Features

Quick Start

Running the Server

Security

Authentication

Defensive Tools

Server Commands

Clients

Deployment

Upgrading from 1.3

Limitations

Features

Store and query IOCs: IPs, CIDR ranges, domain names, MD5/SHA-1/SHA-256 hashes.

Scan logs and files, generate firewall rules, and monitor administrative logins.

Hash-chained evidence log.

Encryption at rest and in transit, with role-based access control (RBAC).

Authenticate using passwords, SCRAM-SHA-256, LDAP, or OIDC.

Compatible with redis-cli.

Quick Start

All CLI commands require the SENTINEL_KEY environment variable to be at least 16 characters long.

[!WARNING] Losing the key means losing your data. Back up the key in a secure location.

export SENTINEL_KEY='a-long-and-random-key'

cargo run --release -- import iocs.csv       # import IOCs
cargo run --release -- check a.evil.example  # query
cargo run --release -- scan < access.log     # scan logs
cargo run --release -- verify                # verify evidence log

CSV Format

indicator,severity,source[,seconds]

Severity must be low, medium, high, or critical. Header rows and commas inside cells are not supported.

Running the Server

# Create an admin user
SENTINEL_NEW_PASSWORD='long-admin-password' cargo run --release -- user add adminuser admin

# Start the server
cargo run --release -- serve

In another terminal:

redis-cli -p 6380 --tls --cacert data/tls/cert.pem
> AUTH adminuser long-admin-password

[!NOTE] Only one process can open the database at a time. Shut down the server before running import or scan.

Security

Mechanism

Description

Encryption at rest

ChaCha20-Poly1305, key derived via Argon2id

Encryption in transit

TLS only; self-signed certificate generated on first run (data/tls)

Continuous authentication

Every command re-verifies user, role, and password; sessions expire after 15 minutes

Network isolation

Only accepts IPs listed in SENTINEL_ALLOW (defaults to localhost)

Auditing

Logins and all commands (except PING) are recorded in a hash-chained log; view with log

Role-Based Access Control

Role

Permissions

reader

Query IOCs

writer

Add IOCs, write logs

admin

Delete IOCs, manage users

Admins cannot modify or delete their own accounts via the server.

Per-User Policies

Use user policy or the USER.POLICY server command:

cargo run --release -- user policy <username> "deny=IOC.DEL;source=soc;mask=1;rate=60;conn=2"

Key

Meaning

deny

Disallowed commands

source

Restrict visibility and edits to IOCs from a specific source

mask

Mask source names

rate

Commands per minute

conn

Concurrent sessions

mTLS

Set SENTINEL_CLIENT_CA=ca.pem. Clients must present --cert and --key signed by that CA.

Client-Side Encryption

Run seal on the client machine, then use the enc:... string as the IOC source or log content (under ~200 bytes). Encrypted content cannot be searched.

Server Hardening

Maximum of 64 connections.

Disconnects after 60 seconds of idle time.

1 KB limit prior to authentication.

Disconnects after 3 failed password attempts.

Authentication

In addition to standard passwords, SentinelDB supports the following methods.

SCRAM-SHA-256

SENTINEL_NEW_PASSWORD=... sentineldb user add-scram lan writer
echo PING | python3 tools/scram_client.py lan

redis-cli does not support SCRAM natively. Channel binding (SCRAM-SHA-256-PLUS) is not yet supported.

LDAP

export SENTINEL_LDAP_URL='ldaps://...'
export SENTINEL_LDAP_DN='uid={},ou=people,dc=example,dc=com'

Create users with user add-ldap. Locking an account in LDAP takes effect on the next login (active sessions last up to 15 minutes).

SSO / IAM (OIDC)

Set SENTINEL_OIDC="issuer|audience|jwks_url", separating multiple entries with ;.

Provider

issuer

jwks_url

Google

https://accounts.google.com

https://www.googleapis.com/oauth2/v3/certs

Azure

https://login.microsoftonline.com/TENANT/v2.0

https://login.microsoftonline.com/TENANT/discovery/v2.0/keys

AWS IAM

Account-specific issuer URL

<issuer>/.well-known/jwks.json

Create the user and authenticate:

user add-oidc <username> <role> <issuer> <sub>
AUTH <username> <token>

issuer and sub must exactly match iss and sub in the token. Sessions expire along with the token, up to a maximum of 15 minutes.

<details> <summary>How to obtain tokens by provider</summary>

Google: gcloud auth print-identity-token (audience is aud in the token), or your OAuth client.

Azure: ID token of your registered application; audience is the Client ID.

AWS: Run aws iam enable-outbound-web-identity-federation to enable and retrieve the issuer, then run the command below; sub is the ARN.

aws sts get-web-identity-token --audience sentineldb --signing-algorithm ES384

</details>

Defensive Tools

Behavioral Detection

scan alerts when detecting:

Directory traversal

Command, SQL, or script injection

JNDI

Overly long strings

Brute-force attempts (10 failed logins from a single IP in one scan)

On the server, use LINE.INSPECT "log line".

[!IMPORTANT] These detections are heuristic and cannot stop every zero-day: false positives or evasion may occur.

File Scanning

cargo run --release -- scanfile Downloads
cargo run --release -- scanfile setup.exe --vt   # requires curl and VT_API_KEY

Matches SHA-256 IOCs only and does not replace an antivirus. Only file hashes are sent to VirusTotal.

Firewall

cargo run --release -- firewall nft > block.nft
cargo run --release -- firewall windows > block.ps1

Review generated files before applying them. Packets are dropped silently. Expired IOCs are removed from firewall rules only when you regenerate and reapply them.

Admin Login Monitoring

Designed for Linux SSH logs, monitoring root, admin, and administrator accounts.

cargo run --release -- admin 203.0.113.50
sudo ./target/release/sentineldb watch /var/log/auth.log

Attackers pivoting through an administrator's machine or VPN will not be detected. Windows Event Log is not yet supported.

Server Commands

Group

Commands

Session

AUTH, AUTH.SCRAM, AUTH.SCRAM.FINAL, PING

IOC

IOC.ADD, IOC.DEL, IOC.CHECK, IOC.MATCH

Log

LINE.INSPECT, LOG.ADD, LOG.VERIFY

User

USER.ADD, USER.DEL, USER.POLICY

Clients

All clients share the syntax <client> <host> <port> <cert.pem> <username>. Set the password via SENTINEL_LOGIN_PASSWORD. Each line on stdin represents one command, with arguments separated by spaces.

python3 clients/client.py 127.0.0.1 6380 data/tls/cert.pem adminuser
node clients/client.js ...
go run clients/client.go ...
java clients/Client.java ...
php clients/client.php ...

Deployment

Docker

docker build -t sentineldb -f deploy/Dockerfile .

Linux (systemd)

Copy the binary to /usr/local/bin.

Copy deploy/sentineldb.service to /etc/systemd/system.

Set SENTINEL_KEY in /etc/sentineldb.env (chmod 600).

Create users.

Run systemctl enable --now sentineldb.

Remote Connections

Bind the server to a specific IP, and configure SENTINEL_ALLOW and SENTINEL_TLS_NAMES (the server's domain name or IP).

Logging Level

SENTINEL_AUDIT=writes skips logging successful read commands: runs faster, but produces a less complete audit trail.

Upgrading from 1.3

cargo run --release -- --data data migrate new-data

Then run the server with --data new-data. The SENTINEL_PASSWORD variable is no longer used.

Limitations

The evidence log detects modified or missing records, but anyone with disk write access can recompute the entire chain. Store the "latest hash" externally for verification.

On-disk encryption does not protect against an attacker who can read the key, or against reordering or replaying old data blocks.

The tls/key.pem file is unencrypted; restrict read permissions accordingly.
