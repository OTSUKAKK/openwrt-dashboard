# Flint 2 Security Dashboard V2（WAN 歷史監控 / 測試版）

適用目標：GL.iNet GL-MT6000、OpenWrt 21.02/fw3、Python 3.9。
沿用 ja16779/openwrt-dashboard 的 MIT 介面樣式；master 不變。
此版本只讀取 Fail2ban、Nginx 及系統資訊，新增獨立 WAN 歷史資料庫與手動啟用的防火牆 LOG 規則。不會放行、封鎖或修改原有 firewall verdict，不會修改 DNS、Nginx、Fail2ban 或 Cloudflare 設定。

## V2 功能

- WAN 新入站/INVALID 封包：IPv4/IPv6，所有目的 Port，DNAT 之前記錄。
- 歷史查詢：今日、24 小時、7 日、30 日；按 IP、Port、協議及事件證據篩選，點擊 Port 或 IP 交叉查詢、分頁。
- DNS 53 快捷篩選（TCP/UDP 入站封包，不等於 AdGuard Home 查詢次數）。
- 可解析現有 fw3 REJECT(src wan) / DROP(src wan) 日誌；支援指定 WAN-ALLOW / WAN-DENY 標記。
- 未有判定證據的事件維持「未確認」。拒絕/放行為獨立證據事件，不與 NEW 強行合併；可能重複計數。fw3 拒絕日誌可能為 DNAT 後地址/Port。
- 30 秒批量寫入（1000 筆提前寫入），保留 30 日、最多約 40 萬筆、SQLite 主檔目標上限 180 MiB，預留 journal 開銷；非所有檔案合計硬上限。高流量時提早刪舊資料。歷史由收集器啟動後開始，不回填先前紀錄。
- CPU/RAM/溫度、現行 Nginx Security Log、Fail2ban Ban/Jail 仍然保留。
- Python 標準庫，無新 Docker；管理密碼、10 秒 UI 更新。

## 1. 上傳及測試

停止舊 dashboard（如已安裝），不要停止 Fail2ban：

~~~sh
[ ! -x /etc/init.d/security-monitor ] || /etc/init.d/security-monitor stop
mkdir -p /opt/flint2-dashboard
~~~

下載 flint2-custom ZIP，WinSCP 上傳 flint2 目錄內以下檔案：
- monitor.py、history.py、index.html、wan-rules.sh、test_history.py → /opt/flint2-dashboard/
- security-monitor.init → /etc/init.d/security-monitor

保留原有 auth.json；不覆蓋或刪除 wan-history.sqlite3。
不要上傳至公開網站目錄。

~~~sh
chmod 700 /opt/flint2-dashboard
chmod 755 /etc/init.d/security-monitor
chmod 700 /opt/flint2-dashboard/wan-rules.sh
cd /opt/flint2-dashboard
python3 -c 'import sqlite3, ssl, selectors, threading, http.server, getpass, hashlib; print("OK")'
python3 -B test_history.py
sh -n wan-rules.sh
sh -n /etc/init.d/security-monitor
~~~

如果未通過，先停止部署。OpenWrt Python 標準庫可能分拆；使用現有相容套件源，勿混用其他 OpenWrt 版本。

## 2. Web UI

如未設定密碼：
~~~sh
python3 -B /opt/flint2-dashboard/monitor.py --set-password
~~~

預設只監聽 127.0.0.1:3081。可使用 SSH Local Forward 3081，或直接 LAN HTTPS。
如不使用 SSH Tunnel，建立 root-only /etc/security-monitor.conf，指定 Router LAN IP 及可用的 TLS 證書/私鑰（實際檔案路徑需自行替換；證書應符合瀏覽器訪問名稱）。

~~~sh
umask 077
cat > /etc/security-monitor.conf <<'EOF'
BIND=192.168.1.1
PORT=3081
TLS_CERT=/path/to/fullchain.pem
TLS_KEY=/path/to/privkey.pem
EOF
~~~

修改真實證書路徑後啟動。可使用對應證書的內網 DNS 名稱及 :3081；不要將服務透過 Cloudflare 公開。須確認防火牆只允許可信 LAN 管理裝置。若只供短暫隔離 LAN 測試，可清空 TLS_CERT/TLS_KEY 並設定 ALLOW_INSECURE_HTTP=1，使用 http://192.168.1.1:3081；Basic Auth 密碼不會加密，因此不建議長期使用。

~~~sh
/etc/init.d/security-monitor start
netstat -lnt | grep ':3081 '
logread | grep -i security-monitor | tail -n 20
~~~

UI 正常後才執行 /etc/init.d/security-monitor enable。

## 3. WAN 監控（手動啟用）

先確認真正 WAN L3 介面（例如 eth1 或 pppoe-wan，以實際輸出為準）：

~~~sh
ubus call network.interface.wan status
ubus call network.interface.wan6 status
iptables -t mangle -S PREROUTING
ip6tables -t mangle -S PREROUTING
~~~

如之前安裝了 V1 的 zone_wan_input LOG 規則，先移除那條確切規則（避免重複記錄）。
~~~sh
iptables -D zone_wan_input -m conntrack --ctstate NEW -m limit --limit 30/minute --limit-burst 20 -j LOG --log-prefix "WAN-NEW: "
~~~

以下以 eth1 為例，必須替換成實際 WAN L3 device；IPv6 可能不同。多 WAN 可在同一命令給多個介面。請勿使用 LAN 介面。
~~~sh
cd /opt/flint2-dashboard
sh wan-rules.sh enable 4 eth1
sh wan-rules.sh enable 6 eth1
sh wan-rules.sh status 4
sh wan-rules.sh status 6
logread | grep -E 'WAN-NEW:|WAN-INVALID:' | tail -n 20
~~~

規則插入 mangle PREROUTING，監察 NEW/ORIGINAL 與 INVALID，不變更原有 firewall verdict。正常已建立出站回應不符合 NEW/ORIGINAL；INVALID 可能包括異常回應，故獨立標記。每個地址族、每類事件共享 120/minute、burst 60；PREROUTING 跳轉計數與 LOG 計數的差值可輔助估計因限速未記錄的封包。不是逐封包完整審計，硬體卸載、核心 printk 限流、logread 中斷、上游防火牆、重傳等皆影響完整性。規則可能於 firewall reload 後消失；待確認實機相容性後再做永久 hotplug/firewall include。

從自己的外部網路測試既有服務及一個未開放 Port；不要為測試新開任何服務。等待最多約 30 秒寫入，Web UI 查看目的 Port 與 IP。若要測試拒絕證據，先檢查 fw3 zone_wan_src_REJECT/DROP 是否已配置正確 LOG。不要把 NEW 等同於 ACCEPT 或登入成功。

## 4. 檢查及回復
~~~sh
cd /opt/flint2-dashboard
ls -lh wan-history.sqlite3*
sh wan-rules.sh status 4
sh wan-rules.sh status 6
fail2ban-client status
free
~~~

移除規則（替換為 enable 時所用的介面）：
~~~sh
sh wan-rules.sh disable 4 eth1
sh wan-rules.sh disable 6 eth1
/etc/init.d/security-monitor stop
/etc/init.d/security-monitor disable
~~~

不需要修改原有 Fail2ban/Nginx/Cron。停止服務時保留資料庫。移除 SQLite 檔案會刪除歷史，先停止及備份才可操作。

## 離線驗證

已從 GitHub 取得並以 Git blob SHA 核對 history.py、test_history.py、wan-rules.sh；在開發環境執行 test_history.py（2 個測試，通過），以及 sh -n wan-rules.sh（通過）。這不代表 Router 核心規則或 Web UI 已通過實機測試。

## 尚未完成／驗證

未在實體 Flint 2 執行測試，未確認 Python/iptables/ip6tables 模組、效能及日誌格式。未自動部署 ACCEPT/DROP verdict hooks、Conntrack 歷史或 AdGuard Home Query Log API；DNS 53 是封包紀錄，不是 DNS 使用者身份或查詢統計。保留原有 Fail2ban UI 直至新版實測通過。所有真實 IP、日誌、資料庫、認證檔、TLS 私鑰只存路由器，不提交 GitHub。
