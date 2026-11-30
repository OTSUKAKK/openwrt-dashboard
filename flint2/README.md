# Flint 2 Security Dashboard（第一版 / 測試版）

基於 ja16779/openwrt-dashboard 的 MIT 授權介面樣式。原版 master 及安裝器不變。本目錄為 GL.iNet OpenWrt 21.02 / Python 3.9 適配版，僅讀取資料；不會設定防火牆、DNS、Fail2ban 或 Cloudflare。尚未在實體 Flint 2 驗證。

## 功能
- CPU、RAM、thermal zone 溫度、WAN RX/TX 累計
- WAN-NEW 日誌來源 IP、目的 Port 排行及最近 100 筆
- 既有 Nginx security.log 登入失敗 IP 排行、服務篩選及最近 100 筆
- 3 個現有 Jail 的 Fail2ban 當前 Ban IP 及 Action（dummy 不是真正封鎖）
- 10 秒更新、10 秒後端快取、管理密碼、無 CDN 或外部查詢
- 無 Docker、pip、額外資料庫；Python 標準庫（OpenWrt 可能分拆為不同套件）

## 安裝（WinSCP）
1. 下載 flint2-custom 分支 ZIP，將 flint2/monitor.py 及 flint2/index.html 上傳到 /opt/flint2-dashboard/。
2. 將 flint2/security-monitor.init 上傳為 /etc/init.d/security-monitor。
3. SSH 執行下列指令。請先確認 3081 未被其他服務使用。

```sh
python3 -c 'import argparse, base64, collections, datetime, getpass, hashlib, hmac, ipaddress, json, os, re, secrets, subprocess, time, http.server, pathlib; print("OK")'
python3 -c 'import hashlib; print(hashlib.pbkdf2_hmac("sha256",b"test",b"salt",120000).hex())'
ls -l /opt/flint2-dashboard/ /etc/init.d/security-monitor
netstat -lnt | grep ':3081 '
```

若 import 失敗，先檢查現有 opkg feed 對應 Python 模組；不要混用其他 OpenWrt feed。若 3081 已被佔用，先停止操作。

```sh
chmod 700 /opt/flint2-dashboard
chmod 755 /etc/init.d/security-monitor
python3 -B /opt/flint2-dashboard/monitor.py --set-password
/etc/init.d/security-monitor start
```

先測試成功後再執行 `/etc/init.d/security-monitor enable`。

### 開啟介面
預設只監聽 Router 的 127.0.0.1:3081，避免直接用 HTTP 在 LAN 傳送 Basic Auth 密碼。PuTTY → Connection → SSH → Tunnels：Source port 3081、Destination 127.0.0.1:3081、Local → Add；建立 SSH 連線後，瀏覽 http://127.0.0.1:3081/。帳號 admin，密碼是安裝時所設定。不要將本機轉發開放予其他主機。

如需直接 LAN HTTPS，另行配置有 TLS 及存取限制的反向代理。不要透過 Cloudflare 公開。

### WAN 監控（可選）
預設不新增防火牆規則。先用下列指令確認 fw3 的 WAN input chain 存在；如不存在，不要盲目新增規則。

```sh
iptables -S zone_wan_input
```

臨時記錄（IPv4、Router WAN input、NEW 封包；只 LOG，不變更 verdict）：

```sh
iptables -C zone_wan_input -m conntrack --ctstate NEW -m limit --limit 30/minute --limit-burst 20 -j LOG --log-prefix "WAN-NEW: " 2>/dev/null || iptables -I zone_wan_input 1 -m conntrack --ctstate NEW -m limit --limit 30/minute --limit-burst 20 -j LOG --log-prefix "WAN-NEW: "
logread | grep 'WAN-NEW: ' | tail -n 10
```

由外部網路對自己的 WAN 發出測試連線。若無日誌，檢查是否 CGNAT、上游封鎖、接口或 chain 不符。不要將 WAN 上的服務開放作測試。規則在 firewall reload 後可能消失。只記錄 NEW 封包，並不代表實際攻擊、成功連線或拒絕；重傳可能重複計算，rate limit 可能遺漏。IPv6 與 port forwarding 目前未設定收集規則。持久化規則待實測後另行設計。

移除上述臨時規則：

```sh
iptables -D zone_wan_input -m conntrack --ctstate NEW -m limit --limit 30/minute --limit-burst 20 -j LOG --log-prefix "WAN-NEW: "
```

### 測試與回復
```sh
logread | grep -i security-monitor | tail -n 20
netstat -lnt | grep ':3081 '
fail2ban-client status
```
未測試實際效能；使用者可比較啟動前後 free 及 top。WAN 數據僅為 logread 緩衝區，登入數據僅為現行 security.log 最近最多 1 MiB；非完整歷史、非每日統計。Vaultwarden 400 可能含非密碼錯誤。未整合輪替歷史、手動 Ban/Unban、Cloudflare API、AdGuard Home、Docker。所有帳密與日誌只放路由器，不要提交 GitHub。

停止並取消自動啟動：
```sh
/etc/init.d/security-monitor stop
/etc/init.d/security-monitor disable
```
若曾新增 WAN LOG 規則，按上面指令移除。停止本服務不會停止 Nginx 或 Fail2ban。
