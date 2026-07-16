# CipherCanvas Image Steganography

CipherCanvas is a form-based Python desktop application that hides UTF-8 text,
individual binary files, or complete folder trees inside image pixels using a
custom Least Significant Bit (LSB) algorithm. It adds a typed versioned payload
format, safe ZIP-folder handling, integrity verification, optional authenticated
encryption, an SQLite audit trail, CSV export, and a responsive Tkinter GUI.

This project was developed for ST5062CEM Programming and Algorithm 2.

## Coursework evidence

| Rubric area | Evidence in this project |
| --- | --- |
| Report and video | Pillow and cryptography third-party libraries; image, file, folder, text, CSV, ZIP, and SQLite persistence; in-app algorithm explanation |
| Functionality and algorithms | Custom `BitBuffer`; typed binary envelope; manual shifts and masks; safe archive extraction; exact lengths; CRC32; AES-256-GCM; O(b) encode/decode complexity |
| Layout and design | Text/File/Folder mode selector; clear Encode, Decode, History, and How it works views; live capacity; extraction controls; non-blocking work |
| Version control and testing | 76 automated tests; 100% statement and branch coverage across `core`; tests for binary files, folder trees, unsafe archives, corruption, encryption, persistence, and legacy data |

## Main features

- Encodes and decodes Unicode text, arbitrary binary files, and folder trees.
- Preserves the original file or folder name in a protected binary envelope.
- Compresses folders as ZIP data while preserving nested and empty directories.
- Extracts into a unique destination without overwriting existing content.
- Rejects archive path traversal, absolute paths, duplicate entries, symbolic
  links, unsafe names, excess members, and excessive expanded sizes.
- Accepts PNG, BMP, JPEG, WebP, and TIFF carrier images.
- Preserves PNG alpha transparency.
- Calculates exact text and file capacity and clearly labels folder estimates
  before the final compressed size is known.
- Uses a custom bit structure rather than `bin()` or binary-format shortcuts.
- Stores a recognisable version, content type, exact lengths, salt, and nonce.
- Validates unencrypted messages with CRC32.
- Optionally encrypts and authenticates messages with AES-256-GCM.
- Derives encryption keys from passwords with PBKDF2-HMAC-SHA256 and a random
  16-byte salt; passwords are never saved.
- Writes encoded files atomically to avoid leaving a partial output image.
- Keeps the interface responsive by performing encode/decode work on a worker
  thread and returning UI updates to the Tk event loop.
- Migrates the original history database automatically without deleting rows.
- Filters, summarises, clears, and exports the SQLite operation history.
- Decodes both the earlier v1 signed-text format and original null-terminated
  images through backward compatibility and an opt-in legacy mode.

## Payload and algorithm

Each packet has a fixed 38-byte header followed by a protected typed envelope:

```text
STG2 magic | version | content/encryption flags | protected length | salt | nonce
content type | name length | data length | original name | text/file/ZIP bytes
```

`BitBuffer` converts packet bytes into bits with right shifts and `& 1`. The
encoder visits RGB channels in row-major order and performs:

```text
new_channel = (channel & 11111110) | secret_bit
```

The colour difference is therefore at most one per changed channel. For `b`
embedded bits, encoding and decoding take O(b) time. Decoding first reads the
fixed header, validates its signature and length, and then reads only the exact
payload instead of scanning the entire image.

Unencrypted payloads end with a CRC32 integrity value that also covers the
header. Encrypted payloads use AES-GCM's authentication tag, with the full
header authenticated as additional data. A wrong password and a modified
ciphertext both fail authentication.

## Install and run

Python 3.10 or newer is recommended.

```bash
python3 -m venv venv
source venv/bin/activate
python -m pip install -r requirements.txt
python main.py
```

On Windows, activate the environment with `venv\Scripts\activate`.

## Run the full test suite

```bash
pytest --cov=core --cov-branch --cov-report=term-missing
```

Expected result:

```text
76 passed
TOTAL  100% statement coverage  100% branch coverage
```

The suite covers:

- known bit patterns, bytes, Unicode, padding, and invalid data;
- plain and encrypted text, binary-file, and folder round trips;
- nested folders, empty directories, non-overwriting extraction, and ZIP
  compression;
- archive traversal, symbolic-link, duplicate-entry, expansion, and count
  defences;
- weak, absent, and incorrect passwords;
- altered checksums, authentication failures, and invalid headers;
- RGB, RGBA, PNG, BMP, exact-capacity, and oversized content;
- unreadable files, unsupported output formats, and atomic-write cleanup;
- current and legacy decoding;
- database creation, migration, validation, filters, statistics, CSV export,
  and deletion.

## Project structure

```text
core/
  bit_manipulation.py   Custom BitBuffer data structure
  content.py            Binary files, ZIP folders, and safe extraction
  errors.py             Domain-specific error hierarchy
  payload.py            Typed envelope, versioning, CRC32, and AES-GCM
  lsb_stego.py          Capacity, embedding, extraction, and legacy support
  persistence.py        SQLite migration, queries, statistics, and CSV export
gui/
  theme.py              Reusable visual design tokens and ttk styles
  app.py                Form-based interface and background task coordination
tests/                  Automated unit and integration tests
main.py                 Application entry point
```

## Suggested 10-minute demonstration

1. Introduce the problem, requirements, and four application views (1 minute).
2. Show `BitBuffer`, the packet header, and the LSB expression (2 minutes).
3. Select a carrier and encode Unicode text while explaining capacity (1 minute).
4. Hide and restore a binary file, showing its preserved name and bytes
   (1 minute).
5. Hide and restore a nested folder, including its empty directory (1 minute).
6. Repeat a payload with AES-GCM and show wrong-password failure (1 minute).
7. Show the history statistics, filters, SQLite persistence, and CSV export
   (1 minute).
8. Run the tests, show archive-safety cases, then summarise Git and complexity
   (1 minute).

## Honest Git workflow for these changes

The coursework rubric rewards branching and merging. Create the feature branch
before committing this working tree, review the code in your own words, and use
meaningful commits that reflect your actual development and testing:

```bash
git switch -c feature/secure-payload-ui
git add core gui tests requirements.txt pyproject.toml README.md
git commit -m "feat: add versioned secure steganography payload"
git switch main
git merge --no-ff feature/secure-payload-ui
```

Only claim GitHub evidence that is visible in your own repository.

## Security and scope

LSB steganography conceals a payload but does not by itself resist statistical
steganalysis. Encryption protects the content, not the fact that image bits may
have been modified. Capacity is limited to roughly three hidden bits per image
pixel minus metadata, so large files need very large carrier images. Re-saving
an encoded image with lossy JPEG compression destroys its payload; output is
therefore restricted to PNG and BMP. Forgotten passwords cannot be recovered.
