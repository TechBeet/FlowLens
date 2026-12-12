# 05 TLS 与证书体系

## 1. TLS 引擎

- 静态链接 OpenSSL（CRYPTOGAMS 汇编标记、`OPENSSL_init_ssl`、TLS 1.3/QUIC 代码、源码路径 `...\nfsdk\protocolfilters\sources\openssl\...`）。
- SSL 过滤器：`SSLFilter` 类（RTTI）；SSL 数据提供器：`c:\projects\httpdebugger\sdk2\protocolfilters\sources\ssldataprovider.cpp`（0x75CB48 等），由 `sub_4C6D50` 初始化：
  - 分配全局对象（4 字节 × 1）并 `CreateMutexA`（每进程一把锁）；
  - `sub_4C6DB0` 释放（`CloseHandle` ×1 + 释放）。
- ALPN：`NegotiatedAlpn` 字段（事务 tx+0xF4）与 OpenSSL ALPN 处理函数族。

## 2. 密钥策略（已验证）

| 位置 | 行为 |
|---|---|
| `sub_4C2450` | 引擎初始化：`flags & 0x10` → EC P-256（`loc_5A9CA0(0,0,"EC",...)`），否则 RSA-2048（`loc_5A9CA0(0,0,&off_75CC14,2048)`） |
| `sub_4C5F30` | 叶证书生成：`a8/a9` 控制是否使用预置密钥（`sub_5A84B0(&v34,&unk_848460,1192)`，1192 字节密钥块）；否则同上策略生成 |
| `sub_4C6390` | 带父证书的叶证书签发：同上策略；父证书来自 `a3` |

**规格断言**：MITM 叶密钥默认 RSA-2048，配置位 0x10 切换 EC P-256；存在一条"使用内置/预生成密钥块（1192 字节）"的路径（用于固定指纹或性能，具体触发条件待确认）。

## 3. 叶证书签发（已验证）

`sub_4C5F30` / `sub_4C6390` 使用 OpenSSL X509 API（映射）：

- `X509_new`（`sub_5B05F0`）；
- 版本置 2（`X509_set_version`，v2 = X.509v3）；
- 公钥设置（`X509_set_pubkey`，`sub_5B0DB0`）；
- 主题 CN = 主机名（`X509_NAME_add_entry_by_NID(x509_get_subject_name, "CN", MBSTRING_UTF8=4097, host, -1, -1, 0)`，`sub_5B1EC0`）；
- 序列号（`sub_5B0D80`，`X509_set_serialNumber`）；
- 颁发者：从父 CA 证书复制（`sub_5B0E10`，`X509_set_issuer_name`）；
- 签名：`sub_5B0E10`/后续调用（`X509_sign` 语义）。

**规格断言**：叶证书按请求主机名动态生成（subject CN = SNI/host），由私有 CA 签发，支持 RSA 与 EC 两种密钥类型。

## 4. CA 生命周期（已验证）

### 4.1 CA 文件与命名

- `"HTTP DEBUGGER CA for DEBUG ONLY"`（CA subject 前缀）；
- 版本化证书文件：`"HTTP DEBUGGER CA for DEBUG ONLY 3.cer"`（0x8337E4）、`"HTTP DEBUGGER CA for DEBUG ONLY 4.cer"`（0x833088）。
- 证书目录片段：`\Cert\SSL\`（0x83307C），推断位于 `<base>\HTTPDebuggerPro\Cert\SSL\`。
- 根目录基址由 `loc_4761B0` 解析；`sub_478440` 组装文件路径并加载 CA。

### 4.2 安装/清理流程（`sub_48C0A0`，0x48C0A0）

1. `loc_48BB90("during HTTP Debugger certificate cleanup", 1, &v1, &v2)` —— 删除既有 CA 证书，返回删除数量；
   成功且数量 >0 记录 `"Deleted %lu HTTP Debugger root certificate(s) before reimport."`；
2. `sub_4BDDB0("HTTP DEBUGGER CA for DEBUG ONLY")` —— 导入 CA；
3. `loc_48BB90("while verifying HTTP Debugger certificate import", 0, ...)` —— 校验；
   若校验成功但未找到证书：`"Root certificate import did not leave an HTTP Debugger certificate in LocalMachine\Root."`。

### 4.3 证书库操作

- 使用 CryptoAPI：`CertOpenStore`/`CertOpenSystemStoreW`、`CertAddEncodedCertificateToStore`、
  `CertSetCertificateContextProperty`、`CertFindCertificateInStore`、`CertEnumCertificatesInStore`、
  `CertGetCertificateChain`、`CertVerifyCertificateChainPolicy`、`CertDeleteCertificateFromStore`、`PFXExportCertStoreEx`。
- 目标存储：**`LocalMachine\Root`**（错误串 0x834AE4/0x834B74/0x834C58）。
- 相关错误串：
  - `"Failed to open LocalMachine\Root %s. error=%lu"`
  - `"Failed to enumerate LocalMachine\Root %s. error=%lu"`
  - `"Failed to delete an HTTP Debugger root certificate. error=%lu"`

### 4.4 命令驱动

- `sub_498020` case 3 → 重新导入 CA；case 4 → 删除并安装 CA（见 `03-capture-nfapi.md` §3）。

## 5. 浏览器信任集成（已验证字符串）

- `user_pref("security.enterprise_roots.enabled", true);`（0x4DC4B0 区域）——Firefox 企业根自动信任开关的写入逻辑（用于让浏览器信任本机 CA；实现细节属 UI/集成层，服务内已见该字符串）。

## 6. NSS 信任库导入（本轮解决）

- 服务会启动 **`nss\certutil`**（安装目录自带 NSS 工具）把 CA 导入 NSS 证书库（Firefox 等）：
  - 命令模板（`sub_4DBF20`）：`nss\certutil -A -t "TCu" -i "<cert文件>" -n "<昵称>" -d "<NSS库目录>"`；
  - SQL 格式分支（`a3 >= 9`）：`... -d sql:"<NSS库目录>" -f pwfile`；
  - 以隐藏窗口同步执行（`sub_4DBE90`：`CREATE_NO_WINDOW`，等待退出）。
- 证据：`_raw/proc_full.asm`、`_raw/proc_cmd2.asm`、`_raw/strings_probe.txt`（含 `nss\certutil -A -t "TCu" -i "` 与 ` -f pwfile`、` -d sql:"` 字面量）。
- **规格断言**：Svc 的证书信任路径有两条——①Windows `LocalMachine\Root`（CryptoAPI，`sub_48C0A0`）；②NSS 数据库（certutil，浏览器信任）。这与安装目录携带 `nss\` 的原因一致。
