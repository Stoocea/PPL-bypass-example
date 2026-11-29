use std::ffi::c_void;
use std::mem::size_of;
use std::path::{Path, absolute};
use std::ptr::{null, null_mut};

use superfetch::MemoryMap;

pub const PAGE_SIZE: usize = 0x1000;
pub const PTR_SIZE: usize = size_of::<usize>();
pub const MAGNET_SERVICE_NAME: &str = "MagnetRAMCapture";
pub const MAGNET_DEVICE_PATH: &str = r"\\.\MagnetRAMCapture";

const MAX_READ_CHUNK: usize = 16 * 1024 * 1024;
const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;

const PFN_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
const HUGE_1G_PAGE_MASK: u64 = 0x000F_FFFF_C000_0000;
const LARGE_2M_PAGE_MASK: u64 = 0x000F_FFFF_FFE0_0000;
const PRESENT_BIT: u64 = 1 << 0;
const TRANSITION_BIT: u64 = 1 << 11;
const LARGE_PAGE_BIT: u64 = 1 << 7;

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    h_event: *mut c_void,
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenSCManagerW(machine: *const u16, db: *const u16, access: u32) -> *mut c_void;
    fn CreateServiceW(
        scm: *mut c_void,
        name: *const u16,
        display: *const u16,
        access: u32,
        svc_type: u32,
        start_type: u32,
        err_ctrl: u32,
        bin_path: *const u16,
        group: *const u16,
        tag: *mut u32,
        deps: *const u16,
        account: *const u16,
        pwd: *const u16,
    ) -> *mut c_void;
    fn OpenServiceW(scm: *mut c_void, name: *const u16, access: u32) -> *mut c_void;
    fn StartServiceW(svc: *mut c_void, argc: u32, argv: *const *const u16) -> i32;
    fn CloseServiceHandle(obj: *mut c_void) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> u32;
    fn CloseHandle(obj: *mut c_void) -> i32;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        sa: *mut c_void,
        disp: u32,
        flags: u32,
        tmpl: *mut c_void,
    ) -> *mut c_void;
    fn ReadFile(
        file: *mut c_void,
        buf: *mut u8,
        len: u32,
        read: *mut u32,
        ov: *mut Overlapped,
    ) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn QueryFullProcessImageNameW(
        proc_handle: *mut c_void,
        flags: u32,
        name: *mut u16,
        size: *mut u32,
    ) -> i32;
}

struct HandleGuard(*mut c_void, unsafe extern "system" fn(*mut c_void) -> i32);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { (self.1)(self.0) };
        }
    }
}

fn to_wide_null(s: &str) -> Result<Vec<u16>, String> {
    if s.contains('\0') {
        return Err("字符串包含非法 NUL 字符".to_string());
    }
    Ok(s.encode_utf16().chain(std::iter::once(0)).collect())
}

fn win32_err(action: &str) -> String {
    let code = unsafe { GetLastError() };
    let hint = match code {
        2 => "未找到设备或文件，请确认驱动已加载",
        5 => "拒绝访问，请以管理员权限运行",
        87 => "参数无效，请检查物理地址范围与页对齐",
        577 => "驱动签名验证失败",
        _ => return format!("{action} 失败 (Win32 错误码: {code})"),
    };
    format!("{action} 失败 (Win32 {code}: {hint})")
}

/// 通过 Windows SCM 注册并启动内核驱动 (`.sys`)；若服务已存在则直接打开并启动。
pub fn load_kernel_driver(service_name: &str, driver_path: &Path) -> Result<(), String> {
    if service_name.trim().is_empty() {
        return Err("服务名不能为空".to_string());
    }
    if !driver_path.is_file() {
        return Err(format!(
            "驱动文件不存在或不是常规文件: {}",
            driver_path.display()
        ));
    }
    let abs = absolute(driver_path)
        .map_err(|e| format!("解析驱动路径失败 ({}): {e}", driver_path.display()))?;
    let abs_str = abs
        .to_str()
        .ok_or_else(|| format!("驱动路径包含非 UTF-8 字符: {}", abs.display()))?;

    let svc_w = to_wide_null(service_name)?;
    let path_w = to_wide_null(abs_str)?;

    let scm = unsafe { OpenSCManagerW(null(), null(), 0x0003) };
    if scm.is_null() {
        return Err(win32_err("OpenSCManagerW"));
    }
    let _scm = HandleGuard(scm, CloseServiceHandle);

    let mut svc = unsafe {
        CreateServiceW(
            scm,
            svc_w.as_ptr(),
            svc_w.as_ptr(),
            0x0014,
            1,
            3,
            1,
            path_w.as_ptr(),
            null(),
            null_mut(),
            null(),
            null(),
            null(),
        )
    };
    if svc.is_null() {
        if unsafe { GetLastError() } != 1073 {
            return Err(win32_err("CreateServiceW"));
        }
        svc = unsafe { OpenServiceW(scm, svc_w.as_ptr(), 0x0014) };
        if svc.is_null() {
            return Err(win32_err("OpenServiceW"));
        }
    }
    let _svc = HandleGuard(svc, CloseServiceHandle);

    if unsafe { StartServiceW(svc, 0, null()) } == 0 && unsafe { GetLastError() } != 1056 {
        return Err(win32_err("StartServiceW"));
    }
    Ok(())
}

/// 将任意 `(pa, size)` 向下/向上对齐到 4KB 页边界，返回 `(aligned_pa, offset_in_page, aligned_size)`。
pub(crate) fn align_pa_range(pa: u64, size: usize) -> Result<(u64, usize, usize), String> {
    pa.checked_add(size as u64)
        .ok_or_else(|| format!("物理地址溢出: PA={pa:#x}, size={size:#x}"))?;
    let aligned_pa = pa & !((PAGE_SIZE as u64) - 1);
    let offset = (pa - aligned_pa) as usize;
    let aligned_size = offset
        .checked_add(size)
        .and_then(|v| v.checked_add(PAGE_SIZE - 1))
        .map(|v| v & !(PAGE_SIZE - 1))
        .ok_or_else(|| format!("页对齐长度溢出: offset={offset:#x}, size={size:#x}"))?;
    aligned_pa
        .checked_add(aligned_size as u64)
        .ok_or_else(|| format!("对齐后物理地址溢出: PA={aligned_pa:#x}, size={aligned_size:#x}"))?;
    Ok((aligned_pa, offset, aligned_size))
}

/// 通过 `MagnetRAMCapture` 驱动的 `IRP_MJ_READ` (`ReadFile`) 读取指定物理地址处 `size` 字节数据。
pub fn read_physical_memory(pa: u64, size: usize) -> Result<Vec<u8>, String> {
    if size == 0 {
        return Ok(Vec::new());
    }
    let (aligned_pa, offset, aligned_size) = align_pa_range(pa, size)?;
    let dev_w = to_wide_null(MAGNET_DEVICE_PATH)?;

    let handle = unsafe {
        CreateFileW(dev_w.as_ptr(), 0x8000_0000, 3, null_mut(), 3, 0x80, null_mut())
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(win32_err("CreateFileW"));
    }
    let _file = HandleGuard(handle, CloseHandle);

    let mut buf = vec![0u8; aligned_size];
    let mut done = 0usize;
    while done < aligned_size {
        let cur_pa = aligned_pa + done as u64;
        let chunk_len = (aligned_size - done).min(MAX_READ_CHUNK) as u32;
        let mut ov = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: cur_pa as u32,
            offset_high: (cur_pa >> 32) as u32,
            h_event: null_mut(),
        };
        let mut read = 0u32;
        if unsafe { ReadFile(handle, buf[done..].as_mut_ptr(), chunk_len, &mut read, &mut ov) } == 0
        {
            return Err(win32_err(&format!(
                "ReadFile(PA={cur_pa:#x}, size={chunk_len:#x})"
            )));
        }
        if read == 0 {
            return Err(format!("ReadFile 返回 0 字节 (PA={cur_pa:#x})"));
        }
        done += read as usize;
    }

    Ok(buf[offset..offset + size].to_vec())
}

/// 获取当前系统的 Superfetch 内存映射快照。
pub fn snapshot_memory_map() -> Result<MemoryMap, String> {
    unsafe { MemoryMap::snapshot() }.map_err(|e| format!("Superfetch snapshot failed: {e}"))
}

/// 借助 Superfetch 快照将内核/当前进程 VA 转换为物理地址 PA。
#[inline]
pub fn superfetch_translate(map: &MemoryMap, va: usize) -> Result<u64, String> {
    map.translate(va as *mut winapi::ctypes::c_void)
        .map_err(|e| format!("VA {va:#x} 转 PA 失败: {e}"))
}

/// x86-64 四级分页（PML4 -> PDPT -> PD -> PT）转换明细。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PagingTranslation {
    pub dtb: u64,
    pub va: u64,
    pub pa: u64,
    pub page_size: usize,
    pub pml4e: u64,
    pub pdpte: u64,
    pub pde: Option<u64>,
    pub pte: Option<u64>,
}

#[inline]
pub fn is_canonical_x64_va(va: u64) -> bool {
    let top = (va as i64) >> 47;
    top == 0 || top == -1
}

fn read_page_entry(
    table_pa: u64,
    index: u64,
    level: &str,
    read_pa: &impl Fn(u64, usize) -> Result<Vec<u8>, String>,
) -> Result<u64, String> {
    let entry_pa = table_pa
        .checked_add(index * 8)
        .ok_or_else(|| format!("{level} 页表项物理地址溢出: {table_pa:#x}"))?;
    let bytes = read_pa(entry_pa, 8)?;
    let entry = read_u64_le(&bytes, 0)
        .ok_or_else(|| format!("读取 {level} 表项失败 (PA={entry_pa:#x})"))?;
    if (entry & PRESENT_BIT) == 0 {
        return Err(format!(
            "{level} 表项未映射 (Present=0, PA={entry_pa:#x}, entry={entry:#x})"
        ));
    }
    Ok(entry)
}

/// 基于 x64 PML4 保护模式四级页表，将虚拟地址 `va` 转换为物理地址 `PA`（支持 4KB / 2MB / 1GB 页）。
/// 严格模式：任一级表项 `Present=0` 即失败。
pub fn translate_va_with_dtb_reader(
    dtb: u64,
    va: u64,
    read_pa: &impl Fn(u64, usize) -> Result<Vec<u8>, String>,
) -> Result<PagingTranslation, String> {
    translate_va_with_dtb_reader_impl(dtb, va, read_pa, false)
}

/// 同 `translate_va_with_dtb_reader`，但允许末级 PTE 处于 Transition 状态
/// （`Present=0` 且 bit 11 置位：页已被移出工作集却仍在物理内存的 standby/modified 链表上），
/// 此时按 PTE 中的 PFN 继续转换。
pub fn translate_va_with_dtb_transition_reader(
    dtb: u64,
    va: u64,
    read_pa: &impl Fn(u64, usize) -> Result<Vec<u8>, String>,
) -> Result<PagingTranslation, String> {
    translate_va_with_dtb_reader_impl(dtb, va, read_pa, true)
}

fn translate_va_with_dtb_reader_impl(
    dtb: u64,
    va: u64,
    read_pa: &impl Fn(u64, usize) -> Result<Vec<u8>, String>,
    allow_transition: bool,
) -> Result<PagingTranslation, String> {
    if !is_canonical_x64_va(va) {
        return Err(format!("非规范 x64 虚拟地址: {va:#x}"));
    }

    // KPTI / PCID 开启时 CR3 低 12 位可能携带 PCID，页表物理基址位于 [51:12]
    let pml4_pa = dtb & PFN_ADDR_MASK;
    if pml4_pa == 0 {
        return Err(format!("无效的 DirectoryTableBase (DTB={dtb:#x})"));
    }

    let pml4_idx = (va >> 39) & 0x1FF;
    let pdpt_idx = (va >> 30) & 0x1FF;
    let pd_idx = (va >> 21) & 0x1FF;
    let pt_idx = (va >> 12) & 0x1FF;

    let pml4e = read_page_entry(pml4_pa, pml4_idx, "PML4E", read_pa)?;
    let pdpt_pa = pml4e & PFN_ADDR_MASK;

    let pdpte = read_page_entry(pdpt_pa, pdpt_idx, "PDPTE", read_pa)?;
    if (pdpte & LARGE_PAGE_BIT) != 0 {
        let pa = (pdpte & HUGE_1G_PAGE_MASK) | (va & 0x3FFF_FFFF);
        return Ok(PagingTranslation {
            dtb: pml4_pa,
            va,
            pa,
            page_size: 1024 * 1024 * 1024,
            pml4e,
            pdpte,
            pde: None,
            pte: None,
        });
    }

    let pd_pa = pdpte & PFN_ADDR_MASK;
    let pde = read_page_entry(pd_pa, pd_idx, "PDE", read_pa)?;
    if (pde & LARGE_PAGE_BIT) != 0 {
        let pa = (pde & LARGE_2M_PAGE_MASK) | (va & 0x1F_FFFF);
        return Ok(PagingTranslation {
            dtb: pml4_pa,
            va,
            pa,
            page_size: 2 * 1024 * 1024,
            pml4e,
            pdpte,
            pde: Some(pde),
            pte: None,
        });
    }

    let pt_pa = pde & PFN_ADDR_MASK;
    let pte_entry_pa = pt_pa
        .checked_add(pt_idx * 8)
        .ok_or_else(|| format!("PTE 页表项物理地址溢出: {pt_pa:#x}"))?;
    let pte_bytes = read_pa(pte_entry_pa, 8)?;
    let pte = read_u64_le(&pte_bytes, 0)
        .ok_or_else(|| format!("读取 PTE 表项失败 (PA={pte_entry_pa:#x})"))?;
    let present = (pte & PRESENT_BIT) != 0
        || (allow_transition && (pte & TRANSITION_BIT) != 0 && (pte & PFN_ADDR_MASK) != 0);
    if !present {
        return Err(format!(
            "PTE 表项未映射 (Present=0, PA={pte_entry_pa:#x}, entry={pte:#x})"
        ));
    }
    let pa = (pte & PFN_ADDR_MASK) | (va & 0xFFF);

    Ok(PagingTranslation {
        dtb: pml4_pa,
        va,
        pa,
        page_size: 4096,
        pml4e,
        pdpte,
        pde: Some(pde),
        pte: Some(pte),
    })
}

/// 通过驱动读取物理内存，使用给定进程的 `DirectoryTableBase` (CR3) 将 `va` 转换为物理地址详情。
pub fn translate_va_with_dtb_details(dtb: u64, va: u64) -> Result<PagingTranslation, String> {
    translate_va_with_dtb_reader(dtb, va, &read_physical_memory)
}

/// 通过给定进程的 `DirectoryTableBase` (CR3) 将虚拟地址 `va` 转换为物理地址 `PA`。
pub fn translate_va_with_dtb(dtb: u64, va: u64) -> Result<u64, String> {
    translate_va_with_dtb_details(dtb, va).map(|res| res.pa)
}

/// 同 `translate_va_with_dtb`，但允许末级 PTE 处于 Transition 状态（页仍在物理内存）。
pub fn translate_va_with_dtb_transition(dtb: u64, va: u64) -> Result<u64, String> {
    translate_va_with_dtb_transition_reader(dtb, va, &read_physical_memory).map(|res| res.pa)
}

/// 基于目标进程的 `DirectoryTableBase` 跨页读取任意长度的用户态/内核态虚拟内存内容。
pub fn read_process_memory_by_dtb(dtb: u64, va: u64, size: usize) -> Result<Vec<u8>, String> {
    read_va_u64_with(
        &|cur_va| translate_va_with_dtb(dtb, cur_va),
        &read_physical_memory,
        va,
        size,
    )
}

#[inline]
pub fn is_kernel_pointer(addr: u64) -> bool {
    (addr & (PTR_SIZE as u64 - 1)) == 0
        && if PTR_SIZE == 8 {
            addr >= 0xFFFF_8000_0000_0000
        } else {
            addr >= 0x8000_0000 && addr <= u32::MAX as u64
        }
}

#[inline]
pub fn is_user_address(addr: u64) -> bool {
    (addr & (PTR_SIZE as u64 - 1)) == 0
        && addr > 0x10000
        && addr
            < if PTR_SIZE == 8 {
                0x7FFF_FFFF_FFFF
            } else {
                0x7FFF_FFFF
            }
}

#[inline]
pub fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes(s.try_into().ok()?))
}

#[inline]
pub fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes(s.try_into().ok()?))
}

#[inline]
pub fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let s = buf.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

#[inline]
pub fn read_ptr_at(buf: &[u8], off: usize) -> Option<u64> {
    if PTR_SIZE == 8 {
        read_u64_le(buf, off)
    } else {
        read_u32_le(buf, off).map(|v| v as u64)
    }
}

/// 从 `start` 起按 `step` 步长优先向后搜索偏移，未命中时再回扫 `[0..start)`。
pub fn find_offset_hinted(
    start: usize,
    limit: usize,
    step: usize,
    mut pred: impl FnMut(usize) -> bool,
) -> Option<usize> {
    let s = (start - (start % step)).min(limit);
    (s..=limit)
        .step_by(step)
        .chain((0..s).step_by(step))
        .find(|&off| pred(off))
}

pub fn get_process_image_name(pid: u32) -> Option<String> {
    if pid == 4 {
        return Some("System".to_string());
    }
    let h = unsafe { OpenProcess(0x1000, 0, pid) };
    if h.is_null() {
        return None;
    }
    let _guard = HandleGuard(h, CloseHandle);
    let mut buf = [0u16; 512];
    let mut len = buf.len() as u32;
    if unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) } == 0 || len == 0 {
        return None;
    }
    let full = String::from_utf16_lossy(&buf[..len as usize]);
    Path::new(&full).file_name()?.to_str().map(str::to_string)
}

pub fn read_va_u64_with(
    translate_va: &impl Fn(u64) -> Result<u64, String>,
    read_pa: &impl Fn(u64, usize) -> Result<Vec<u8>, String>,
    va: u64,
    size: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(size);
    let mut off = 0usize;
    while off < size {
        let cur_va = va
            .checked_add(off as u64)
            .ok_or_else(|| format!("虚拟地址溢出: {va:#x}"))?;
        let chunk_len = (PAGE_SIZE - ((cur_va as usize) & (PAGE_SIZE - 1))).min(size - off);
        let pa = translate_va(cur_va)?;
        let chunk = read_pa(pa, chunk_len)?;
        if chunk.len() != chunk_len {
            return Err(format!(
                "读取长度不匹配: 期望 {chunk_len:#x}, 实际 {:#x}",
                chunk.len()
            ));
        }
        out.extend_from_slice(&chunk);
        off += chunk_len;
    }
    Ok(out)
}

pub fn read_va_with(
    translate_va: &impl Fn(usize) -> Result<u64, String>,
    read_pa: &impl Fn(u64, usize) -> Result<Vec<u8>, String>,
    va: usize,
    size: usize,
) -> Result<Vec<u8>, String> {
    read_va_u64_with(
        &|cur_va| {
            let va_usize = usize::try_from(cur_va)
                .map_err(|_| format!("虚拟地址超出 usize 范围: {cur_va:#x}"))?;
            translate_va(va_usize)
        },
        read_pa,
        va as u64,
        size,
    )
}

pub fn print_hex_dump(base_addr: u64, data: &[u8]) {
    for (row_idx, chunk) in data.chunks(16).enumerate() {
        let addr = base_addr + (row_idx * 16) as u64;
        print!("{addr:016x}: ");
        for i in 0..16 {
            if let Some(byte) = chunk.get(i) {
                print!("{byte:02x} ");
            } else {
                print!("   ");
            }
            if i == 7 {
                print!(" ");
            }
        }
        print!(" |");
        for &byte in chunk {
            let ch = if byte.is_ascii_graphic() || byte == b' ' {
                byte as char
            } else {
                '.'
            };
            print!("{ch}");
        }
        println!("|");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn write_u64(page: &mut [u8], idx: u64, val: u64) {
        let off = (idx as usize) * 8;
        page[off..off + 8].copy_from_slice(&val.to_le_bytes());
    }

    #[test]
    fn test_pml4_4kb_2mb_1gb_and_cross_page_read() {
        let mut mem: HashMap<u64, Vec<u8>> = HashMap::new();
        for pa in [0x1000u64, 0x2000, 0x3000, 0x4000, 0x5000, 0x6000] {
            mem.insert(pa, vec![0u8; PAGE_SIZE]);
        }

        let va1: u64 = 0x0000_0055_8020_1234;
        let va1_next_page: u64 = 0x0000_0055_8020_2000;
        write_u64(
            mem.get_mut(&0x1000).unwrap(),
            (va1 >> 39) & 0x1FF,
            0x2000 | PRESENT_BIT,
        );
        write_u64(
            mem.get_mut(&0x2000).unwrap(),
            (va1 >> 30) & 0x1FF,
            0x3000 | PRESENT_BIT,
        );
        write_u64(
            mem.get_mut(&0x3000).unwrap(),
            (va1 >> 21) & 0x1FF,
            0x4000 | PRESENT_BIT,
        );
        write_u64(
            mem.get_mut(&0x4000).unwrap(),
            (va1 >> 12) & 0x1FF,
            0x5000 | PRESENT_BIT,
        );
        write_u64(
            mem.get_mut(&0x4000).unwrap(),
            (va1_next_page >> 12) & 0x1FF,
            0x6000 | PRESENT_BIT,
        );

        mem.get_mut(&0x5000).unwrap()[0xFFE..0x1000].copy_from_slice(&[0xAA, 0xBB]);
        mem.get_mut(&0x6000).unwrap()[0x000..0x002].copy_from_slice(&[0xCC, 0xDD]);

        let va_2m: u64 = 0x0000_0055_8040_5678;
        write_u64(
            mem.get_mut(&0x3000).unwrap(),
            (va_2m >> 21) & 0x1FF,
            0x4000_0000 | PRESENT_BIT | LARGE_PAGE_BIT,
        );

        let va_1g: u64 = 0x0000_0055_C123_4567;
        write_u64(
            mem.get_mut(&0x2000).unwrap(),
            (va_1g >> 30) & 0x1FF,
            0x8000_0000 | PRESENT_BIT | LARGE_PAGE_BIT,
        );

        let read_pa = |pa: u64, sz: usize| -> Result<Vec<u8>, String> {
            let page = mem.get(&(pa & !0xFFF)).ok_or("bad pa")?;
            let off = (pa & 0xFFF) as usize;
            Ok(page[off..off + sz].to_vec())
        };

        let t1 = translate_va_with_dtb_reader(0x1003, va1, &read_pa).unwrap();
        assert_eq!((t1.dtb, t1.pa, t1.page_size), (0x1000, 0x5234, 4096));

        let t2m = translate_va_with_dtb_reader(0x1000, va_2m, &read_pa).unwrap();
        assert_eq!(
            (t2m.pa, t2m.page_size, t2m.pte),
            (0x4000_5678, 2 * 1024 * 1024, None)
        );

        let t1g = translate_va_with_dtb_reader(0x1000, va_1g, &read_pa).unwrap();
        assert_eq!(
            (t1g.pa, t1g.page_size, t1g.pde),
            (0x8123_4567, 1024 * 1024 * 1024, None)
        );

        let cross = read_va_u64_with(
            &|v| translate_va_with_dtb_reader(0x1000, v, &read_pa).map(|r| r.pa),
            &read_pa,
            0x0000_0055_8020_1FFE,
            4,
        )
        .unwrap();
        assert_eq!(cross, vec![0xAA, 0xBB, 0xCC, 0xDD]);

        assert!(translate_va_with_dtb_reader(0x1000, 0x0001_0000_0000_0000, &read_pa).is_err());
        let missing = translate_va_with_dtb_reader(0x1000, 0x0000_0055_8020_9000, &read_pa)
            .unwrap_err();
        assert!(missing.contains("PTE 表项未映射"));
    }

    #[test]
    fn test_transition_pte_only_resolves_in_lenient_mode() {
        fn read_pa(mem: &HashMap<u64, Vec<u8>>, pa: u64, sz: usize) -> Result<Vec<u8>, String> {
            let page = mem.get(&(pa & !0xFFF)).ok_or("bad pa")?;
            let off = (pa & 0xFFF) as usize;
            Ok(page[off..off + sz].to_vec())
        }

        let mut mem: HashMap<u64, Vec<u8>> =
            (1..=5).map(|i| (i * 0x1000, vec![0u8; PAGE_SIZE])).collect();
        let va: u64 = 0x0000_0140_8020_5000;
        write_u64(mem.get_mut(&0x1000).unwrap(), (va >> 39) & 0x1FF, 0x2000 | PRESENT_BIT);
        write_u64(mem.get_mut(&0x2000).unwrap(), (va >> 30) & 0x1FF, 0x3000 | PRESENT_BIT);
        write_u64(mem.get_mut(&0x3000).unwrap(), (va >> 21) & 0x1FF, 0x4000 | PRESENT_BIT);
        // Transition PTE：Present=0、bit 11=1，PFN 仍指向物理页 0x5000
        write_u64(mem.get_mut(&0x4000).unwrap(), (va >> 12) & 0x1FF, 0x5000 | TRANSITION_BIT);

        assert!(translate_va_with_dtb_reader(0x1000, va, &|pa, sz| read_pa(&mem, pa, sz)).is_err());
        assert_eq!(
            translate_va_with_dtb_transition_reader(0x1000, va, &|pa, sz| read_pa(&mem, pa, sz))
                .unwrap()
                .pa,
            0x5000
        );

        // 非 Transition 的未映射 PTE 在宽松模式下同样失败
        write_u64(mem.get_mut(&0x4000).unwrap(), (va >> 12) & 0x1FF, 0x5000);
        assert!(
            translate_va_with_dtb_transition_reader(0x1000, va, &|pa, sz| read_pa(&mem, pa, sz))
                .is_err()
        );
    }
}
