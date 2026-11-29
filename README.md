# PPLResearch

绕过 lsass 的 PPL 保护，只读物理内存并解析其中凭据的安全研究项目（Rust / x64）。

## 项目用意

新版本的 Windows 默认把 lsass 作为受保护进程（PPL）运行，管理员进程即使有 `SeDebugPrivilege` 也无法打开它读取内存。

本项目研究并验证另一条路径：通过一个存在“任意物理内存读取”问题的签名驱动（Magnet RAM Capture 的 `MagnetRAMCapture.sys`，即 BYOVD）直接读物理内存。整个过程不打开 lsass 的句柄、不调用 `ReadProcessMemory`、不写入任何内存，因此不受 PPL 约束。

研究内容包括：

- 不依赖硬编码偏移定位进程：经句柄表得到 `EPROCESS`，再遍历 `ActiveProcessLinks` 找到目标进程
- 用目标进程的 `DirectoryTableBase` 做四级页表转换，读取它的虚拟内存
- 解析 lsass 中的 LSA 密钥、msv1_0（NT / LM / SHA1）与 WDigest（明文口令）凭据

目的是理解这类绕过手法的原理，对应防守方向是 BYOVD 检测与漏洞驱动封禁。

## 使用方法

### 环境

- Windows x64，**管理员权限**（查询 Superfetch 和加载驱动都需要）
- Rust 1.85 或更高版本（edition 2024），默认的 MSVC 工具链

### 编译

```
cargo build --release
cargo test
```

产物是 `target\release\Research.exe`。

### 准备驱动

本项目使用的驱动是 Magnet RAM Capture 的 `MagnetRAMCapture.sys`（下文按本地文件名写作 `Magnet.sys`），版本 1.0.0.0，带 Magnet Forensics 的有效签名。它是 Magnet Forensics 的免费工具，需要在[官网](https://www.magnetforensics.com/resources/magnet-ram-capture/)填写表单后下载。

下载后可以核对：本项目测试所用文件的 SHA-256 为 `5fff657939e757922941162376adb86b7a37dc329a1f9969c70f23e7d54b7b4c`。

该驱动的版权归 Magnet Forensics 所有，其[最终用户许可协议](https://www.magnetforensics.com/legal/)第 3 条禁止向第三方分发，因此仓库不附带驱动文件，请自行下载。

### 运行

```
Research.exe load C:\path\to\Magnet.sys
Research.exe lsass all -v
```

`load` 把驱动注册为服务 `MagnetRAMCapture` 并启动；`lsass` 完成全部解析并输出。`-v` 会额外打印模块路径、关键地址和结构偏移。

### 子命令

| 命令 | 说明 |
| --- | --- |
| `load <SYS_PATH> [SVC]` | 注册并启动内核驱动 |
| `lsass [STAGE] [-v]` | 解析 lsass 凭据；`STAGE` 可选 `all`（默认）、`modules`、`keys`、`sessions`、`msv`、`wdigest` |
| `walk <PID>` / `walk-name <NAME>` | 遍历 `ActiveProcessLinks` 定位进程的 `EPROCESS` |
| `va2pa <PID> <VA>` | 读取目标进程的页表，把虚拟地址转成物理地址 |
| `pa <PA> [SIZE]` | 通过驱动读取指定物理地址处的内存 |
| `scan <PID> [SIZE]` / `pid <PID>` / `va` | 调试用：扫描 `EPROCESS` 字段偏移、查询进程对象地址、Superfetch 地址转换 |

## 注意事项

1. **仅限自己的测试机或已授权的环境。** 工具会直接输出 NT 哈希和明文口令，输出不要外传。
2. **加载漏洞驱动会降低机器的安全性。** 主流 EDR 和杀毒软件会把 `MagnetRAMCapture` 驱动标记为风险，微软的易受攻击驱动阻止列表也可能拦截加载。请只在测试虚拟机中使用。
3. **程序不会卸载驱动。** 用完后手动清理：

   ```
   sc stop MagnetRAMCapture
   sc delete MagnetRAMCapture
   ```

4. **读取的是正在运行的系统。** 目标页被换出物理内存时读到的是全 0，解析结果可能不完整。
5. **不要提交敏感文件。** 抓取的内存和程序输出都不要放进仓库；驱动文件受许可协议限制（见“准备驱动”），也不要提交。

## 已知限制

- 实机验证过的系统只有 Windows 11 25H2（build 26200），其它版本未测试
- 结构偏移与特征码表覆盖 Vista 到 25H2+。对表外的新构建，会话结构布局会尝试自动探测，但不保证可用
- WDigest 明文口令只在系统启用了明文缓存（`UseLogonCredential=1`）且之后有登录时才存在，默认关闭
- 受 Credential Guard 或 LSA 隔离保护（ISO）的凭据无法解密
- 不解析 Kerberos、TsPkg、DPAPI 等其它认证包的凭据

## 参考

结构体偏移、特征码与整体流程来自以下开源项目：

- [mimikatz](https://github.com/gentilkiwi/mimikatz)
- [pypykatz](https://github.com/skelsec/pypykatz)
- [BypassPPL](https://github.com/kaliworld/BypassPPL)
