# Checkpoint 2 Progress Note

The program is written in C++ and uses a command-line interface. Users can register, log in, and add, list, update and delete entries. Each user has their own vault file.

The program uses Argon2id for master passwords and XChaCha20-Poly1305 from libsodium to encrypt the vault. Users need the correct master password to open it. Passwords are hidden during input and are not shown in the list.