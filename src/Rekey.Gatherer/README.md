# Rekey gatherer

This program finds the passwords and keys on a computer that must be changed after a break-in. If you found it on a computer and wonder what it
is, this page is for you. Its file is normally named rekey-scan.

## The goal

When a computer may have been broken into, every password and key stored on it has to be treated as known to the attacker. Cleaning the computer
isn't enough: the stolen logins keep working until they are changed.

It is like rekeying the locks after someone copied the keys: the old ones stop working. That is where the name Rekey comes from.
Credential remediation, as this is called, means finding all of those credentials, replacing each one, and keeping track until none is left:

1. Find: the gatherer lists the credentials in the configuration files of a computer.
2. Collect: the results go, encrypted, to the intake. That is a private server that whoever is handling the break-in set up to receive the
   results from every computer checked.
3. Link: the results show which computers share a login, so changing it doesn't break one that was forgotten.
4. Replace: each credential gets a new value, and the places that use it are updated.
5. Check: running the gatherer again shows which values really changed.

The aim is to make stolen credentials worthless. It isn't to collect credentials for use.

## What this program does

- Opens the files in the folders it scans, reads those that are text, whatever their names, and picks out passwords, keys and connection strings.
- Looks in the usual places, such as websites and their servers, and in folders that whoever built it added,
  or that an analyzer in it names. --list-analyzers shows those.
- Looks inside archives (zip, gzip, tar, and documents and packages that are zip inside) without unpacking them to the disk, and stops with any that is too deep,
  too large or holds too many files.
- Turns each secret it finds into a hash right away. The secret itself is never written down or sent, only the hash, its length and where it was.
- Lists the files and folders it wasn't allowed to read, so nobody takes "nothing found" for "nothing there".
- Counts what it left out, such as programs and pictures. --skipped writes a list of every one to a file on this computer.
- Records facts about the computer that help the cleanup, such as its name, its open ports, and who ran this program.
- Looks up the server names it found in DNS, unless told not to (--no-dns).
- Never contacts a cloud vault such as Azure Key Vault. It can only note the names of secrets there that a config file has.
- Writes one encrypted file, the bundle. Only the holder of the private key can read it; this computer can't.
- Sends the bundle to the intake if its config names one.

## What it doesn't do

- It doesn't try out the credentials it finds.
- It doesn't change the files it reads, and it doesn't change any password.
- It doesn't send bundles to internet addresses. The intake has to be on a private network. If its config or --timestamp asks for a public time
  server, that server gets hashes, never the findings. --no-timestamp stops that for one run.
- It doesn't keep running. It scans once and ends.

## How the bundle is made

Everything found is encrypted before it is written to disk, so this computer never holds a readable copy of the results.

1. Check: before reading any file, it checks the public key, the signature of a built-in config, and that the intake is on a private network.
   If something is wrong, it stops.
2. Check-in: if its config names an intake, it sends only this computer's name and a fingerprint of its hardware, encrypted. If the intake doesn't
   allow this computer yet, it waits 3 minutes (--wait) for someone there to do so, and otherwise stops. Nothing has been read by then.
   If the intake can't be reached, it goes on, and the bundle stays here.
3. Timestamp: if a time server is used, it confirms when the scan started.
4. Scan: it reads the configuration files, looks up server names, and records facts about the computer, including a fingerprint of its hardware
   and the public fingerprints of the SSH keys that may log in to its accounts.
5. Hash: every secret is replaced by a slow, salted hash (PBKDF2). It can show that a secret was changed or is used elsewhere, but it can't be used to
   log in. The salt differs per deployment, so lists of hashes made in advance (rainbow tables) don't help anyone.
6. Encrypt: the results are compressed and encrypted with a new random key (AES-256). That key is encrypted with the public key
   (RSA) that was made by whoever is handling the break-in. Only the matching private key opens the bundle, and the gatherer never has it.
7. Sign: the upload token in the config signs the bundle, which shows which config it came from.
8. Timestamp: if a time server is used, it confirms when the bundle was finished.
9. Save: the bundle goes into the "bundles" folder under the current folder, or where --out says, with its SHA-256 in a file beside it.

The computer's name, the time, and the ids of the bundle, key and token stay readable in the file. Everything found is encrypted.

## How it is sent

1. Connect: it uses HTTPS and accepts only the intake's own certificate, which the config names. If anything on the way opens the connection,
   such as a proxy or antivirus, nothing is sent.
2. Upload: it sends the encrypted bundle with the upload token and the SHA-256. If the connection fails, it tries up to 3 times.
3. Arrival: the intake checks the token, SHA-256, key, signature and date before it takes the bundle.
4. Load: the intake decrypts the bundle and checks that it really is about this computer, and that this computer may send to it. It loads the findings into an encrypted database,
   or holds the bundle until a person accepts it.
5. Result: the gatherer waits 30 seconds, or longer while other bundles are ahead of it, and says whether the bundle was loaded, or held and why.

Once the intake has loaded the bundle, its copy on this computer is deleted, unless --no-delete-after-upload is used. If it wasn't sent, or the
intake holds it or hasn't said what became of it, the encrypted copy stays. "rekey-scan --resend" sends the copies in the "bundles" folder again,
without scanning.

Without an intake, or with --no-upload, nothing is sent. Someone then carries the bundle and its .sha256 file by hand to the computer that
holds the private key, and it gets its checks when it is loaded there.

## Using it responsibly

Run it only on computers you are responsible for, or with permission from whoever is. A bundle holds no passwords, but it says
which ones are where, and a weak password can be guessed from its hash. Keep it as safe as the private key that opens it, and delete it when the
work is done.

If you didn't expect to find this program here, don't run it. Tell whoever is responsible for security where you work, and show them the
file and where it was. A program can be renamed or altered, so this text alone doesn't prove that a copy is genuine.

Options: rekey-scan --help
