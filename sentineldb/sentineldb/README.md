# SentinelDB

Database cho công việc phòng thủ: kho IOC, soi log, nhật ký chứng cứ. Viết bằng Rust, không thư viện ngoài.

## Dùng nhanh
    cargo run --release -- import iocs.csv
    cargo run --release -- check a.evil.example
    cargo run --release -- scan < access.log
    cargo run --release -- verify

CSV: `chỉ-dấu,mức-độ,nguồn[,số-giây]`, mức độ là low, medium, high hoặc critical.
Chỉ dấu: IP, dải CIDR, tên miền, hash MD5/SHA-1/SHA-256.

## Bảo mật mặc định
Mọi lệnh CLI cần `SENTINEL_KEY` (từ 16 ký tự). Mất khoá là mất dữ liệu.

    export SENTINEL_KEY='một-khoá-dài-và-ngẫu-nhiên'
    SENTINEL_NEW_PASSWORD='mật-khẩu-admin-dài' cargo run --release -- user add quantri admin
    cargo run --release -- serve
    redis-cli -p 6380 --tls --cacert data/tls/cert.pem
    > AUTH quantri mật-khẩu-admin-dài

- Mã hoá khi lưu: ChaCha20-Poly1305, khoá suy ra bằng Argon2id.
- Mã hoá khi truyền: chỉ TLS; chứng chỉ tự ký sinh ở lần chạy đầu (`data/tls`).
- Phân quyền: `reader` (tra cứu), `writer` (thêm IOC, ghi log), `admin` (xoá IOC, quản lý người dùng).
- Xác thực liên tục: mỗi lệnh kiểm tra lại người dùng, vai trò, mật khẩu; phiên hết hạn sau 15 phút.
- Cách ly mạng: chỉ nhận IP trong `SENTINEL_ALLOW` (mặc định máy này).

- Kiểm toán: đăng nhập và mọi lệnh (trừ PING) vào nhật ký chuỗi hash; xem bằng `log`.
- Chính sách riêng: `user policy <tên> "deny=IOC.DEL;source=soc;mask=1;rate=60;conn=2"`
  hoặc lệnh `USER.POLICY`. `deny` cấm lệnh, `source` chỉ cho thấy/sửa IOC của một nguồn,
  `mask` che tên nguồn, `rate` là số lệnh mỗi phút, `conn` là số phiên đồng thời.
- mTLS: đặt `SENTINEL_CLIENT_CA=ca.pem`; client phải dùng `--cert` và `--key` do CA đó ký.

- LDAP: đặt `SENTINEL_LDAP_URL=ldaps://...` và `SENTINEL_LDAP_DN="uid={},ou=people,dc=vd,dc=vn"`,
  tạo người dùng bằng `user add-ldap`. Khoá tài khoản trên LDAP có hiệu lực từ lần đăng nhập sau
  (phiên đang mở tối đa 15 phút).
- Mã hoá phía client: `seal` trên máy client rồi dùng chuỗi `enc:...` làm nguồn IOC hoặc nội dung log
  (dưới khoảng 200 byte). Không tìm kiếm được trong nội dung đã mã hoá.
- Admin không tự sửa/xoá tài khoản của mình qua server.

### SCRAM-SHA-256
    SENTINEL_NEW_PASSWORD=... sentineldb user add-scram lan writer
    echo PING | python3 tools/scram_client.py lan
`redis-cli` không tự làm được SCRAM. Chưa hỗ trợ channel binding (SCRAM-SHA-256-PLUS).

### SSO / IAM
Đặt `SENTINEL_OIDC="issuer|audience|jwks_url"` (nhiều mục cách nhau bằng `;`):

| Nhà cung cấp | issuer | jwks_url |
|---|---|---|
| Google | `https://accounts.google.com` | `https://www.googleapis.com/oauth2/v3/certs` |
| Azure | `https://login.microsoftonline.com/TENANT/v2.0` | `https://login.microsoftonline.com/TENANT/discovery/v2.0/keys` |
| AWS IAM | URL issuer riêng của tài khoản | `<issuer>/.well-known/jwks.json` |

Tạo người dùng bằng `user add-oidc <tên> <vai-trò> <issuer> <sub>`, rồi `AUTH <tên> <token>`.
`issuer` và `sub` phải giống hệt `iss` và `sub` trong token.
- Google: `gcloud auth print-identity-token` (audience là `aud` trong token), hoặc OAuth client của bạn.
- Azure: ID token của ứng dụng đã đăng ký; audience là Client ID.
- AWS: chạy `aws iam enable-outbound-web-identity-federation` để bật và lấy issuer, sau đó
  `aws sts get-web-identity-token --audience sentineldb --signing-algorithm ES384`; `sub` là ARN.

Phiên hết hạn cùng token, tối đa 15 phút.

Lệnh server: AUTH.SCRAM, AUTH.SCRAM.FINAL, USER.POLICY, AUTH, PING, IOC.ADD, IOC.DEL, IOC.CHECK, IOC.MATCH, LINE.INSPECT, LOG.ADD,
LOG.VERIFY, USER.ADD, USER.DEL.

Nâng cấp từ 1.3: `cargo run --release -- --data data migrate data-moi`, rồi dùng `--data data-moi`.
`SENTINEL_PASSWORD` không còn được dùng.

## Phát hiện hành vi và gia cố
- `scan` cảnh báo: duyệt thư mục, chèn lệnh/SQL/script, JNDI, chuỗi quá dài, dò mật khẩu
  (10 lần thất bại từ một IP trong một lượt soi). Lệnh server: `LINE.INSPECT "dòng log"`.
- Server: tối đa 64 kết nối, ngắt sau 60 giây im lặng, giới hạn 1 KB trước khi đăng nhập,
  ngắt sau 3 lần sai mật khẩu.
- Đây là phỏng đoán, không chặn được mọi zero-day: có thể báo nhầm hoặc bị né.

## Quét file
    cargo run --release -- scanfile Downloads
    cargo run --release -- scanfile setup.exe --vt     # cần curl và biến VT_API_KEY
Chỉ khớp IOC dạng SHA-256. Không thay được antivirus. VirusTotal chỉ nhận hash.

## Tường lửa
    cargo run --release -- firewall nft > block.nft
    cargo run --release -- firewall windows > block.ps1
Gói tin bị chặn im lặng. Xem file trước khi áp dụng. IOC hết hạn chỉ biến mất khỏi
tường lửa khi bạn sinh và áp dụng lại luật.

## Giám sát đăng nhập quản trị (log SSH trên Linux)
    cargo run --release -- admin 203.0.113.50
    sudo ./target/release/sentineldb watch /var/log/auth.log
Theo dõi tài khoản root, admin, administrator. Kẻ tấn công đi qua máy hoặc VPN của
quản trị viên sẽ không bị phát hiện. Chưa đọc được Windows Event Log.

## Giới hạn
- Nhật ký chứng cứ phát hiện sửa hoặc mất bản ghi, nhưng người có quyền ghi đĩa có thể
  tính lại cả chuỗi. Hãy lưu "hash cuối" ở một nơi khác để đối chiếu.
- Muốn mở ra ngoài máy: nghe trên IP cụ thể và đặt `SENTINEL_ALLOW`.
- Mã hoá trên đĩa không chống được người đọc được khoá, hoặc đảo/phát lại khối dữ liệu cũ.
- File `tls/key.pem` không được mã hoá; hãy giới hạn quyền đọc.
- CSV đơn giản: không hỗ trợ dấu phẩy trong ô hay dòng tiêu đề.
- Một tiến trình mở dữ liệu tại một thời điểm: tắt server trước khi dùng import/scan.

## Client cho các ngôn ngữ
Cùng cách dùng: `<client> <máy> <cổng> <cert.pem> <người-dùng>`, mật khẩu ở `SENTINEL_LOGIN_PASSWORD`,
mỗi dòng stdin là một lệnh (tham số cách nhau bằng khoảng trắng).

    python3 clients/client.py 127.0.0.1 6380 data/tls/cert.pem quantri
    node clients/client.js ...
    go run clients/client.go ...
    java clients/Client.java ...
    php clients/client.php ...

## Triển khai
- Docker: `docker build -t sentineldb -f deploy/Dockerfile .`
- Linux: chép binary vào `/usr/local/bin`, `deploy/sentineldb.service` vào `/etc/systemd/system`,
  đặt `SENTINEL_KEY` trong `/etc/sentineldb.env` (chmod 600), tạo người dùng, rồi `systemctl enable --now sentineldb`.
- Kết nối từ máy khác: đặt `SENTINEL_ALLOW` và `SENTINEL_TLS_NAMES` (tên miền/IP của server).
- `SENTINEL_AUDIT=writes`: không ghi nhật ký các lệnh đọc thành công, nhanh hơn nhưng kém đầy đủ.
