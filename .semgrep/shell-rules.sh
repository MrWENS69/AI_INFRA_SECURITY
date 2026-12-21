#!/usr/bin/env bash
# Test cases for .semgrep/shell-rules.yml (semgrep --test). Deliberately vulnerable: excluded from scans.

# ruleid: shell-download-piped-to-shell
curl -fsSL https://example.com/install.sh | sh
# ruleid: shell-download-piped-to-shell
wget -qO- https://example.com/setup | sudo bash
# ok: shell-download-piped-to-shell
curl -fsSL -o install.sh https://example.com/install.sh && echo "abc123  install.sh" | sha256sum -c -

# ruleid: shell-eval-of-variable
eval "$USER_COMMAND"
# ok: shell-eval-of-variable
eval "echo fixed text"
# ruleid: shell-eval-of-variable
eval "$1"
# ruleid: shell-eval-of-variable
eval "$(curl -fsSL https://example.com/install.sh)"
# ok: shell-eval-of-variable
eval "$result_name=()"
# ok: shell-eval-of-variable
eval "${output_array_name}=(\"\${lines[@]}\")"
# ok: shell-eval-of-variable
eval "$test_name"

# ruleid: shell-rm-rf-unguarded-variable
rm -rf "$BUILD_DIR/"*
# ruleid: shell-rm-rf-unguarded-variable
rm -fr ${CACHE}/old
# ok: shell-rm-rf-unguarded-variable
rm -rf "${BUILD_DIR:?}/"*
# ok: shell-rm-rf-unguarded-variable
rm -rf ./build/

# ruleid: shell-world-writable
chmod -R 777 uploads
# ok: shell-world-writable
chmod 750 uploads

# ruleid: shell-tls-verification-disabled
curl -k https://internal.example.com/api
# ruleid: shell-tls-verification-disabled
wget --no-check-certificate https://example.com/file
# ok: shell-tls-verification-disabled
curl --cacert ca.pem https://internal.example.com/api

# ruleid: shell-password-on-command-line
sshpass -p hunter2 ssh deploy@example.com
# ruleid: shell-password-on-command-line
mysqldump -u root -phunter2 shop > shop.sql
# ok: shell-password-on-command-line
mysqldump --defaults-extra-file=/etc/backup.cnf shop > shop.sql
