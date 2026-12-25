# RealiTLScanner fork 改造規格（2026-12-25 哥哥拍板）

## 背景
哥哥用 sing-box（Proximappa 管理），兩條現役 REALITY target 均為公共 CDN 且缺 h2：
- 香港 AX3600：updates.cdn-apple.com（Apple/CloudFront/acdn，ALPN 只有 http/1.1）
- 東京 arm2：software.download.prss.microsoft.com（Fastly，ALPN 只有 http/1.1）
已實測合格候選：hkust.edu.hk、lib.hku.hk、www.hko.gov.hk、www.titech.ac.jp、www.nii.ac.jp、ray.kwoo.de（TLS 1.3＋h2）。
已知誤判案例（改造必須能抓出）：
- www.cityu.edu.hk 在 Imperva CDN（CNAME lvxy9hm.ng.impervadns.net、證書域名 imperva.com），RealityChecker 誤判 CDN 無、五星。
- www.hku.hk 在 Fastly（x-served-by cache-hkg、x-cache HIT），RealiTLScanner 只判 feasible=true。
- updates.cdn-apple.com / software.download.prss.microsoft.com 缺 h2，須判不合格，理由要寫 ALPN 而非 HTTP 403。

## 目標
Fork XTLS/RealiTLScanner（MPL-2.0，Go，約 460 行），保留 TLS 握手核心與既有 CLI 用法
（-addr 單 IP/CIDR/域名、-in 清單、-url、-port、-thread、-timeout、-out、-v 全部照舊，
CIDR 掃描不加額外限制旗標），新增 REALITY target 適配判斷，輸出結構化結果與理由，
日後可被 Proximappa 部署安全檢查呼叫。

## 新增檢查（每個目標）
1. TLS：版本、ALPN、curve（含 X25519MLKEM768）、證書域名/SAN 是否匹配 SNI、簽發者、
   證書鏈總長度、到期日與剩餘天數。硬性不合格：非 TLS 1.3、ALPN 無 h2、證書不匹配/過期。
2. CDN 識別（多訊號，輸出命中的證據）：
   - CNAME 鏈關鍵字：cloudfront、fastly、akamai、cloudflare、impervadns、aaplimg、
     trafficmanager（僅作弱訊號，需與其他訊號合併判斷）、azureedge、cdn77、keycdn、
     stackpath、limelight、edgecast、gcdn、b-cdn、bunnycdn、sucuri、incapsula 等可擴充清單。
   - HTTP 回應頭：server: cloudflare、cf-ray、x-served-by、x-cache、via 含 cloudfront/varnish、
     x-amz-cf-pop、akamai 相關頭等。
   - 證書域名與目標域名明顯不屬同一組織（如 imperva.com）。
   - IP ASN 屬已知 CDN 業者（需 ASN 資料來源，見下）。
   分級：cdn=none/suspected/confirmed，附 evidence 清單。confirmed 不等於硬性不合格，
   但評分大幅扣減並在理由中明示回落濫用風險。
3. HTTP 行為：狀態碼、是否跳轉及跳轉目標（同域路徑跳轉輕扣、跨域跳轉重扣）、
   server 頭。403/404 本身不判不合格（下載 CDN 常見），只作資訊。
4. 網絡歸屬：解析 IP（v4/v6）、CNAME 鏈、ASN 與組織、國家（沿用 Country.mmdb 機制，
   ASN 用可選的 ASN mmdb 或 Team Cymru DNS 查詢，二選一並在 README 說明取捨；
   無資料時欄位留空不報錯）。
5. 延遲：TLS 握手時間，-repeat N（預設 1，建議 3）取中位數。
6. 熱門域名：內建一小份常見 REALITY 教程域名清單（microsoft/apple/google/cloudflare/
   amazon/speedtest 等的常用子域名），命中只警告不判死，清單可由檔案覆寫。

## 輸出
- 保留原 CSV 欄位並在尾部追加新欄位，避免破壞既有工作流程。
- 新增 -json 輸出：每目標一物件，含 feasible、score（0-100）、reasons[]（人類可讀理由）、
  上述各檢查的結構化欄位。score 規則寫在 README 且有單元測試覆蓋。
- 終端輸出維持簡潔：一行一目標，feasible、score、主要理由。

## 驗收標準
- go build、go vet、go test ./... 全過；新增檢查有單元測試（用合成資料，不依賴外網）。
- 實測清單（哥哥 Windows 本地跑，thread<=10）結果須符合：
  - hkust.edu.hk、www.titech.ac.jp：feasible、cdn=none、高分。
  - www.cityu.edu.hk：cdn=confirmed（Imperva 證據）。
  - www.hku.hk：cdn=confirmed 或 suspected（Fastly 證據）。
  - updates.cdn-apple.com、software.download.prss.microsoft.com：feasible=false，理由含 ALPN。
  - www.cuhk.edu.hk：feasible=false（http/1.1）。
- README 補充：新檢查說明、score 規則、本地運行建議（官方原有提醒保留）、與上游差異。
- 保留 MPL-2.0 LICENSE 與上游歸屬；不引入來歷不明 binary；新依賴盡量少並說明理由。

## 邊界
- 本地分支實作並 commit；不 push、不開 PR、不合併，等哥哥批准。
- 不改哥哥任何 sing-box/Proximappa 配置；不掃描哥哥的 /24 做驗收（驗收只用域名清單）。
- 模型與派工：t3code，完整 milestone 一次交代，agent 自行推進並逐階段 commit。
