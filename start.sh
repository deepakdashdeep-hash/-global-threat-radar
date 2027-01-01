#!/bin/sh
set -eu

# Runtime files (especially the copied secrets.toml) must not be world-readable.
umask 077

# Render mounts secret files at /etc/secrets. Copy the TOML file into
# Streamlit's runtime secrets location; never commit the real file to Git.
if [ -f /etc/secrets/secrets.toml ]; then
    mkdir -p /app/.streamlit
    cp /etc/secrets/secrets.toml /app/.streamlit/secrets.toml
    chmod 600 /app/.streamlit/secrets.toml
else
    echo "GTR configuration missing: add a Render Secret File named secrets.toml." >&2
fi

PORT_VALUE="${PORT:-10000}"
exec streamlit run app.py --server.address=0.0.0.0 --server.port="$PORT_VALUE"
