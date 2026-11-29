# Windows 内核 `_EPROCESS.ActiveProcessLinks` 偏移表

偏移单位为字节，从 `_EPROCESS` 结构体起始处算起，以十六进制表示。查表时先匹配操作系统的内核架构，再匹配 Windows 版本和样本构建号。64 位 Windows 上运行的 32 位应用同样使用 x64 内核表（适用于 x64 系统）。

每行对应 Vergilius 收录的一份结构定义。构建号沿用该站的样本标注，偏移只对应所列样本。

## x64 内核

| Windows 版本 | 发行版 | 样本构建号 | ActiveProcessLinks 偏移（字节） | 来源 |
| --- | --- | --- | --- | --- |
| Windows 11 | 25H2 | 10.0.26200.6584 | `0x1D8` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-11/25h2/_EPROCESS) |
| Windows 11 / Server 2025 | 24H2 | 10.0.26100.1742 | `0x1D8` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-11/24h2/_EPROCESS) |
| Windows 11 | 23H2 | 10.0.22631.2428 | `0x448` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-11/23h2/_EPROCESS) |
| Windows 11 | 22H2 | 10.0.22621.382 | `0x448` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-11/22h2/_EPROCESS) |
| Windows 11 | 21H2 | 10.0.22000.194 | `0x448` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-11/21h2/_EPROCESS) |
| Windows Server 2022 | 21H2 | 10.0.20348.169 | `0x448` | [结构定义](https://www.vergiliusproject.com/kernels/x64/server-2022/21h2/_EPROCESS) |
| Windows 10 | 22H2 | 10.0.19045.2965 | `0x448` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-10/22h2/_EPROCESS) |
| Windows 10 | 21H2 | 10.0.19044.1288 | `0x448` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-10/21h2/_EPROCESS) |
| Windows 10 | 21H1 | 10.0.19043.928 | `0x448` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-10/21h1/_EPROCESS) |
| Windows 10 | 20H2 | 10.0.19042.508 | `0x448` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-10/20h2/_EPROCESS) |
| Windows 10 | 2004 | 10.0.19041.264 | `0x448` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-10/2004/_EPROCESS) |
| Windows 10 | 1909 | 10.0.18362.418 | `0x2F0` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-10/1909/_EPROCESS) |
| Windows 10 | 1903 | 10.0.18362.30 | `0x2F0` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-10/1903/_EPROCESS) |
| Windows 10 / Server 2019 | 1809 | 10.0.17763.107 | `0x2E8` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-10/1809/_EPROCESS) |
| Windows 10 | 1803 | 10.0.17134.1 | `0x2E8` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-10/1803/_EPROCESS) |
| Windows 10 | 1709 | 10.0.16299.15 | `0x2E8` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-10/1709/_EPROCESS) |
| Windows 10 | 1703 | 10.0.15063.0 | `0x2E8` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-10/1703/_EPROCESS) |
| Windows 10 / Server 2016 | 1607 | 10.0.14393.0 | `0x2F0` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-10/1607/_EPROCESS) |
| Windows 10 | 1511 | 10.0.10586.0 | `0x2F0` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-10/1511/_EPROCESS) |
| Windows 10 | 1507 | 10.0.10240.16384 | `0x2F0` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-10/1507/_EPROCESS) |
| Windows 8.1 / Server 2012 R2 | Update 1 | 6.3.9600.17415 | `0x2E8` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-8.1/update-1/_EPROCESS) |
| Windows 8.1 / Server 2012 R2 | RTM | 6.3.9600.16384 | `0x2E8` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-8.1/rtm/_EPROCESS) |
| Windows 8 / Server 2012 | RTM | 6.2.9200.16384 | `0x2E8` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-8/rtm/_EPROCESS) |
| Windows 7 / Server 2008 R2 | SP1 | 6.1.7601.17514 | `0x188` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-7/sp1/_EPROCESS) |
| Windows 7 / Server 2008 R2 | RTM | 6.1.7600.16385 | `0x188` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-7/rtm/_EPROCESS) |
| Windows Vista | SP2 | 6.0.6002.18005 | `0xE8` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-vista/sp2/_EPROCESS) |
| Windows Vista | SP1 | 6.0.6001.18000 | `0xE8` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-vista/sp1/_EPROCESS) |
| Windows Vista | RTM | 6.0.6000.16386 | `0xE8` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-vista/rtm/_EPROCESS) |
| Windows XP | SP2 | 5.2.3790.3959 | `0xE0` | [结构定义](https://www.vergiliusproject.com/kernels/x64/windows-xp/sp2/_EPROCESS) |

## x86 内核

| Windows 版本 | 发行版 | 样本构建号 | ActiveProcessLinks 偏移（字节） | 来源 |
| --- | --- | --- | --- | --- |
| Windows 10 | 22H2 | 10.0.19045.2965 | `0xE8` | [结构定义](https://www.vergiliusproject.com/kernels/x86/windows-10/22h2/_EPROCESS) |
| Windows 10 | 21H2 | 10.0.19044.1288 | `0xE8` | [结构定义](https://www.vergiliusproject.com/kernels/x86/windows-10/21h2/_EPROCESS) |
| Windows 10 | 20H2 | 10.0.19042.508 | `0xE8` | [结构定义](https://www.vergiliusproject.com/kernels/x86/windows-10/20h2/_EPROCESS) |
| Windows 10 | 2004 | 10.0.19041.264 | `0xE8` | [结构定义](https://www.vergiliusproject.com/kernels/x86/windows-10/2004/_EPROCESS) |
| Windows 10 | 1909 | 10.0.18362.418 | `0xB8` | [结构定义](https://www.vergiliusproject.com/kernels/x86/windows-10/1909/_EPROCESS) |
| Windows 10 | 1903 | 10.0.18362.1 | `0xB8` | [结构定义](https://www.vergiliusproject.com/kernels/x86/windows-10/1903/_EPROCESS) |
| Windows 10 | 1809 | 10.0.17763.107 | `0xB8` | [结构定义](https://www.vergiliusproject.com/kernels/x86/windows-10/1809/_EPROCESS) |
| Windows 10 | 1803 | 10.0.17134.1 | `0xB8` | [结构定义](https://www.vergiliusproject.com/kernels/x86/windows-10/1803/_EPROCESS) |
| Windows 10 | 1709 | 10.0.16299.15 | `0xB8` | [结构定义](https://www.vergiliusproject.com/kernels/x86/windows-10/1709/_EPROCESS) |
| Windows 10 | 1703 | 10.0.15063.0 | `0xB8` | [结构定义](https://www.vergiliusproject.com/kernels/x86/windows-10/1703/_EPROCESS) |
| Windows 10 | 1607 | 10.0.14393.0 | `0xB8` | [结构定义](https://www.vergiliusproject.com/kernels/x86/windows-10/1607/_EPROCESS) |
| Windows 10 | 1511 | 10.0.10586.0 | `0xB8` | [结构定义](https://www.vergiliusproject.com/kernels/x86/windows-10/1511/_EPROCESS) |
| Windows 10 | 1507 | 10.0.10240.16384 | `0xB8` | [结构定义](https://www.vergiliusproject.com/kernels/x86/windows-10/1507/_EPROCESS) |
| Windows 8.1 | RTM | 6.3.9600.16384 | `0xB8` | [结构定义](https://www.vergiliusproject.com/kernels/x86/windows-8.1/rtm/_EPROCESS) |
| Windows 8 | RTM | 6.2.9200.16384 | `0xB8` | [结构定义](https://www.vergiliusproject.com/kernels/x86/windows-8/rtm/_EPROCESS) |
| Windows 7 | SP1 | 6.1.7601.17514 | `0xB8` | [结构定义](https://www.vergiliusproject.com/kernels/x86/windows-7/sp1/_EPROCESS) |
| Windows 7 | RTM | 6.1.7600.16385 | `0xB8` | [结构定义](https://www.vergiliusproject.com/kernels/x86/windows-7/rtm/_EPROCESS) |
| Windows Vista | SP2 | 6.0.6002.18005 | `0xA0` | [结构定义](https://www.vergiliusproject.com/kernels/x86/windows-vista/sp2/_EPROCESS) |
| Windows Vista | SP1 | 6.0.6001.18000 | `0xA0` | [结构定义](https://www.vergiliusproject.com/kernels/x86/windows-vista/sp1/_EPROCESS) |
| Windows XP | SP3 | 5.1.2600.5512 | `0x88` | [结构定义](https://www.vergiliusproject.com/kernels/x86/windows-xp/sp3/_EPROCESS) |

Windows 10 1909 的样本构建号按 Vergilius 原文记为 `10.0.18362.418`。[x64 版本索引](https://www.vergiliusproject.com/kernels/x64/windows-10) · [x86 版本索引](https://www.vergiliusproject.com/kernels/x86/windows-10)

