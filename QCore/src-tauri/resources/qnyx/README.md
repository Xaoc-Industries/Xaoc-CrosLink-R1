Put the plain QNyx Linux release binaries here before `npm run tauri build`:

    qnyx-linux-x86_64
    qnyx-linux-aarch64

QCore appends each device's enrollment payload to a copy of one of these when the operator
chooses "Generate installer". Binaries that already carry a payload are refused.
Operators can also drop a binary into <QCore data dir>/installers/ (same names) without rebuilding QCore.
