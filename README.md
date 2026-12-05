# AES 保险箱 · AES-256-GCM 文件加密工具

一个**完全离线**的文件/文本加密工具，包含安卓 App 与命令行脚本，两端格式互通。

- 安卓端：原生 Java App，25 KB，无第三方依赖，不申请任何权限
- 桌面/终端端：单文件 Python 脚本，零依赖也能跑（内置纯 Python 的 AES-GCM 实现）
- 加解密算法：AES-256-GCM（AEAD），流式分块，内存恒定，支持 GB 级文件

---

## 特性

| 特性 | 说明 |
|---|---|
| 认证加密 | AES-256-GCM，每块独立 tag，篡改任意 1 bit 立即解密失败 |
| 防截断 | 文件头记录原始长度，结尾校验，截断会被拒绝 |
| 流式处理 | 4 MB 分块，内存占用与文件大小无关，1 GB 文件也不需要额外内存 |
| 密钥派生 | PBKDF2-HMAC-SHA256，**100 万次**迭代，每文件 16 字节随机盐 |
| 随机 nonce | 每文件随机 8 字节前缀 + 块计数器，不重复使用 |
| 完全离线 | 代码中没有任何网络调用，App 无任何权限申请 |
| 防截屏 | App 启用 `FLAG_SECURE`，禁止截屏、录屏、最近任务预览 |
| 防输入法 | 输入框禁用输入法联想与系统自动填充 |
| 手动剪贴板 | 不自动复制，只有点「复制」按钮才写入；提供「清空剪贴板」 |
| 格式互通 | 安卓 App 与 Python 脚本可互相解密对方的产物 |

---

## 目录结构

```
DSH-Go/
├── AES保险箱-v1.3.apk     # 安卓 App（可直接安装）
├── aes_gcm.py             # Python 命令行工具（与 App 互通）
├── genpass.py             # 随机强密码生成器
├── 手机数据分级清单.md      # 数据分级与处置清单
├── README.md              # 本文件
└── aesapp/                # 安卓 App 源码（见「从源码构建」）
```

---

## 快速开始

### 安卓

1. 安装 `AES保险箱-v1.3.apk`（Android 8.0+，需允许"未知来源"）
2. 打开后选择：**1 加密** / **2 解密** / **3 解密文件**

### 命令行

```bash
python3 aes_gcm.py
```

```
AES-256-GCM 加解密工具（与手机 App 互通）
  1 = 加密
  0 = 解密
（后端：cryptography 官方库）
（保存目录：/your/script/dir ← 脚本所在目录）
请选择模式（0 解密 / 1 加密）：
```

- 加密时输入**文本**或**已存在的文件路径**，会自动识别
- 加密后的文件默认保存在**脚本所在目录**，可用环境变量 `AES_OUT_DIR` 覆盖
- `python3 aes_gcm.py -w` 打印路径诊断信息

---

## 使用示例

**手机加密 → 电脑解密**

1. App 里「加密」→ 输入明文和口令 → 点「复制密文」
2. 电脑上运行 `python3 aes_gcm.py` → 输 `0` → 粘贴密文 → 输入口令 → 显示明文

**电脑加密 → 手机解密**

1. 电脑上 `python3 aes_gcm.py` → 输 `1` → 输入文件路径 → 得到 `xxx.aes2`
2. 把 `.aes2` 传到手机，App 里「3 解密文件」→ 选择该文件 → 输入口令

**加密大文件**

```bash
python3 aes_gcm.py
# 输入 1，然后输入 /path/to/video.mp4，口令，回车
# 进度条会实时显示，1 GB 约 20 秒（官方库后端）
```

---

## 文件格式规范（AESGCM2）

便于第三方实现或审计。除特别说明，整数均为**大端**。

### 头部（49 字节）

| 偏移 | 长度 | 内容 |
|---|---|---|
| 0 | 7 | 魔法值 `"AESGCM2"` |
| 7 | 1 | 版本，固定 `0x02` |
| 8 | 1 | 标志位，`0x01` = PBKDF2-HMAC-SHA256 |
| 9 | 4 | 迭代次数（uint32） |
| 13 | 16 | 随机盐（salt） |
| 29 | 8 | baseNonce（随机前缀） |
| 37 | 4 | 分块大小（默认 4194304 = 4 MB） |
| 41 | 8 | 原始明文长度（int64，`-1` 表示未知） |

### 数据部分

```
重复以下结构，直到文件结束：
  密文块 = AES-256-GCM(明文块)  // 输出长度 = 明文块长度 + 16
```

- 第 `i` 块（从 0 开始）的 nonce 为 `baseNonce(8 字节) || i(4 字节, uint32)`
- **整段 49 字节头部**作为 AEAD 的 AAD 参与认证
- tag 长度 16 字节，附在每个密文块末尾

### 算法流程

```
key = PBKDF2-HMAC-SHA256(password, salt, iter, 32)
for i, chunk in enumerate(plaintext_chunks):
    nonce = baseNonce || i
    ciphertext_i = AES256GCM_Encrypt(key, nonce, chunk, AAD=header)
```

### 解密校验

1. 检查魔法值与版本
2. 逐块验证 GCM tag（任一块失败 → 立即报错，不做部分输出）
3. 全部解密后，校验累计明文长度 == 头部 `origSize`

---

## 安全设计说明

### 密钥派生

口令 **不会**直接作为密钥使用：

```
password --PBKDF2-HMAC-SHA256(390k→1M 次, salt 16B)--> 32 字节密钥
```

- 迭代次数随文件保存，**升级参数不会导致旧文件无法解密**
- 随机盐保证同一口令在不同文件上派生出不同的密钥，无法预计算、无法复用破解成果

### 为什么是 GCM 而不是 CBC

CBC 模式没有完整性校验，密文被篡改后可能解出乱码而不报错，还存在 padding oracle 风险。
GCM 同时提供机密性和完整性，改一位就失败——这是选择它的主要原因。

### 分块却不降低安全性

- 每块使用**不同的 nonce**（前缀 + 计数器），不存在 nonce 复用
- 头部作为 AAD，修改迭代次数、盐、长度等任何字段都会导致认证失败
- 结尾长度校验防止"只删掉最后一整块"的截断攻击

### 向后兼容

同时支持解密旧格式 `AESGCM1`（单块格式，固定 39 万次迭代）。新加密一律使用 `AESGCM2`。

---

## 性能实测

测试环境：ARM64 平台，Python 3.12 + cryptography 51.0.0

| 文件大小 | 加密 | 解密 | 说明 |
|---|---|---|---|
| 1 MB | < 0.01 s | < 0.01 s | — |
| 10 MB | 0.01 s | 0.01 s | — |
| 1 GB | 22.3 s | 22.9 s | SHA-256 校验一致 |

- 官方库后端约 **1.2 GB/s**（纯计算），实际受存储速度限制
- 无 `cryptography` 时回退到**纯 Python 实现**，约 **55 KB/s**，适合小文件
- 口令派生：100 万次迭代约 **0.17 秒**（手机端）

---

## 威胁模型

### 能防

- 设备丢失、被他人拿走、被翻看
- 文件上传到网盘/即时通讯/邮件后泄露
- 云备份被拖库
- 共享电脑上的临时文件残留
- 传输过程中被复制、发错人
- 密文被篡改（认证失败，不会解出错误明文）

### 不能防

- **弱口令**：口令是唯一的安全边界，`123456` 谁也救不了
- **设备本身被控**：系统级木马、屏幕录制、内存转储
- **物理强制**：被胁迫交出口令
- **元数据泄露**：文件大小 ≈ 明文大小，文件名不受保护
- **算法之外的环节**：密钥与密文放在一起、口令写在便利贴上

> 一句话：它保护「文件落到别人手里」这个场景，不保护「你本人被盯上」这个场景。

---

## 从源码构建安卓 App

不依赖 Gradle / Android Studio，只需 JDK 17 与 Android SDK 组件（`aapt2`、`d8`、`apksigner`、`android.jar`）。

```bash
JAR=$ANDROID_HOME/platforms/android-33/android.jar
BT=$ANDROID_HOME/build-tools/34.0.0

# 1. 编译资源
aapt2 compile --dir res -o build/res.zip

# 2. 链接并生成 R.java
aapt2 link -o build/unaligned.apk -I $JAR \
    --manifest AndroidManifest.xml --java build/gen \
    --min-sdk-version 26 --target-sdk-version 33 build/res.zip

# 3. 编译 Java
javac -source 8 -target 8 \
    -bootclasspath "$JAR:$BT/core-lambda-stubs.jar" \
    -classpath "$JAR:$BT/core-lambda-stubs.jar" \
    -d build/classes $(find src build/gen -name "*.java")

# 4. 生成 dex
java -cp $BT/lib/d8.jar com.android.tools.r8.D8 \
    --min-api 26 --lib $JAR --output build/dex \
    $(find build/classes -name "*.class")

# 5. 合并 dex（可用 zip 追加，保留原有对齐）
# 6. 对齐（zipalign）、签名（apksigner）
```

`zipalign` 若不可用，可用 `zipalign.py` 替代（纯 Python 实现，规则相同）。

---

## 常见问题

**口令忘了怎么办？**
无法恢复。没有后门、没有找回机制，这是设计如此。请用可靠方式备份口令。

**能在 macOS / Windows 上用吗？**
能。`aes_gcm.py` 是纯 Python，装了 Python 3 即可运行，路径逻辑会自动适配。

**为什么别的软件打不开？**
这是自定义容器（49 字节头 + 分块），不是标准封装。格式已在上文完整公开，任何支持 AES-256-GCM 的库都能按规范实现解密。若需要通用兼容，可转换导出为标准 zip / openssl 格式。

**手机加密的文件能在电脑解吗？**
能，格式完全一致。反之亦然。

**最大支持多大文件？**
算法单块上限约 63 GiB；实际限制来自存储——FAT32 单文件 4 GB，内部存储无此限制。流式处理不会因文件大而耗尽内存。

**安全吗？**
密码学层面使用业界标准原语与参数（AES-256-GCM + 100 万次 PBKDF2），无自定义密码学构造。安全性最终取决于你的口令强度与设备环境。

---

## 许可证

MIT License。可自由使用、修改、分发。

## 免责声明

本工具按"现状"提供，不对数据丢失或误用负责。加密前请确认口令已妥善保存——**口令丢失意味着数据永久不可恢复**。
