Put the private QCtrl CA certificate here as `qctrl-ca.pem` before `npm run tauri build`
(created once with `qctrl ca init`; never the CA key).

QCore talks to QCtrl only over TLS 1.3 with pure ML-KEM-1024 and accepts only server
certificates issued by this CA. It also copies the CA into every installer it builds, so agents pin
the same authority. An operator can override it with `<QCore data dir>/qctrl-ca.pem`.
