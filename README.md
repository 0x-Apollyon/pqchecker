```
 ██▓███    █████      ▄████▄   ██░ ██ ▓█████  ▄████▄   ██ ▄█▀▓█████  ██▀███  
▓██░  ██▒▒██▓  ██▒   ▒██▀ ▀█  ▓██░ ██▒▓█   ▀ ▒██▀ ▀█   ██▄█▒ ▓█   ▀ ▓██ ▒ ██▒
▓██░ ██▓▒▒██▒  ██░   ▒▓█    ▄ ▒██▀▀██░▒███   ▒▓█    ▄ ▓███▄░ ▒███   ▓██ ░▄█ ▒
▒██▄█▓▒ ▒░██  █▀ ░   ▒▓▓▄ ▄██▒░▓█ ░██ ▒▓█  ▄ ▒▓▓▄ ▄██▒▓██ █▄ ▒▓█  ▄ ▒██▀▀█▄  
▒██▒ ░  ░░▒███▒█▄    ▒ ▓███▀ ░░▓█▒░██▓░▒████▒▒ ▓███▀ ░▒██▒ █▄░▒████▒░██▓ ▒██▒
▒▓▒░ ░  ░░░ ▒▒░ ▒    ░ ░▒ ▒  ░ ▒ ░░▒░▒░░ ▒░ ░░ ░▒ ▒  ░▒ ▒▒ ▓▒░░ ▒░ ░░ ▒▓ ░▒▓░
░▒ ░      ░ ▒░  ░      ░  ▒    ▒ ░▒░ ░ ░ ░  ░  ░  ▒   ░ ░▒ ▒░ ░ ░  ░  ░▒ ░ ▒░
░░          ░   ░    ░         ░  ░░ ░   ░   ░        ░ ░░ ░    ░     ░░   ░ 
             ░       ░ ░       ░  ░  ░   ░  ░░ ░      ░  ░      ░  ░   ░     
                     ░                       ░                                           
```

# PQChecker: Check if a website uses Post-Quantum Encryption

Recently there has been lot of FUD on Xitter about AI labs cracking RSA/ECC. While I personally believe its cap, Im just a nobody on the interwebs and you shouldnt take my word for it. Even if you believe its true, freaking out doesnt help anyone. As a sysadmin, your servers wont magically start using PQC if the only thing you do is panic on social media. <br>

This tool is primary made for devs and sysadmins to check if their websites/servers use PQC. If they dont, prepare for cosmic anhillation at the hands of the-silicon-that-hates (just change to something safer). <br>

Dont know what to change to, there are some good options (hybrid ones that is)
- X25519MLKEM768: MLKEM768 first, X25519 second
- SecP256r1MLKEM768: SecP256r1 (NIST-pilled) first, MLKEM768 second
- SecP384r1MLKEM1024: SecP256r1MLKEM768 but beefier and slower <br>

I would recommend consulting a proper cryptographer and going through your threat model before telling Claude to change all your ciphers.<br>

## Commands
 
| COMMAND | DESCRIPTION |
|---|---|
| `-h` / `--help` | Request help |
| `targets` | Hostnames, host:port pairs, URLs, or `-` for stdin (reads stdin when piped) |
| `-p` / `--port` | Default TCP port (default: 443) |
| `-t` / `--timeout` | Timeout per probe connection in seconds (default: 5) |
| `-e` / `--enumerate` | Probe every individual ML-KEM / Kyber group to show the full support matrix |
| `--engine` | Probe engine: `raw` (zero-dependency TLS 1.3, default) or `openssl` (requires OpenSSL 3.5+) |
| `-4` / `--ipv4` | Force IPv4 |
| `-6` / `--ipv6` | Force IPv6 |
| `--json` | Output JSON (object for 1 target, array for more) |
| `--jsonl` / `--ndjson` | Stream newline-delimited JSON |
| `--tsv` | Stream tab-separated single-line output |
| `-q` / `--quiet` | Suppress output (use exit code only) |
| `--no-fail` | Exit 0 even if targets fail PQ/TLS checks |
 
## Installation
 
No dependencies, only the Python standard library.
 
```
git clone https://github.com/0x-Apollyon/pqchecker.git
cd pqchecker
```
 
For `--engine openssl` you also need OpenSSL 3.5 or newer in your PATH.
 
## Usage
 
View help
 
```
python3 pqchecker.py -h
```
 
Default usage
 
```
python3 pqchecker.py cloudflare.com
```
 
Multiple targets and custom ports
 
```
python3 pqchecker.py cloudflare.com google.com example.com:8443
```
 
Full PQ group matrix
 
```
python3 pqchecker.py -e cloudflare.com
```
 
Scan a list of hosts from a file
 
```
grep -v '^#' hosts.txt | python3 pqchecker.py --tsv | column -t -s $'\t'
```
 
List hosts without PQ support
 
```
cat hosts.txt | python3 pqchecker.py --jsonl --no-fail | jq -r 'select(.grade != "good") | .target'
```
 
Using the OpenSSL engine
 
```
python3 pqchecker.py --engine openssl cloudflare.com
```
 
On Windows use `python` instead of `python3`.
 
## Grades
 
| GRADE | DESCRIPTION |
|---|---|
| `good` | Negotiates an MLKEM hybrid group |
| `classical` | TLS 1.3, but classical key exchange only |
| `legacy` | No TLS 1.3 |
| `fail` | Could not complete the check (DNS, connection, handshake or protocol error) |
 
## TSV columns
 
`target`, `grade`, `status`, `tls_version`, `curve`, `cipher_suite`
 
## Exit codes
 
| CODE | DESCRIPTION |
|---|---|
| `0` | All targets support PQ ML-KEM (or `--no-fail` is set) |
| `1` | Every target answered, but at least one lacks PQ support or TLS 1.3 |
| `2` | Usage error, empty input, invalid target, DNS/network failure, or local engine error |
| `3` | A target was reachable but its handshake failed (TLS alert or protocol violation) |
 
## AI Usage
A large part of this script was written by Claude and Gemini, especially the raw no dependency TLS handshake part. I did skim through the RFCs myself to get a bird's eye view of correctness, but issues might be there. If you find any, please let me know.


