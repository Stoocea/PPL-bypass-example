use std::collections::HashSet;

use crate::geteprocess::get_process_handle_info_VA;
pub use crate::tool::{
    MAGNET_DEVICE_PATH, MAGNET_SERVICE_NAME, PagingTranslation, load_kernel_driver,
    read_physical_memory,
};
use crate::tool::{
    PAGE_SIZE, PTR_SIZE, find_offset_hinted, get_process_image_name, is_kernel_pointer,
    is_user_address, read_ptr_at, read_va_with, snapshot_memory_map, superfetch_translate,
    translate_va_with_dtb_details,
};

pub const DEFAULT_EPROCESS_SCAN_SIZE: usize = 0x1000;
pub const KPROCESS_DTB_OFFSET: usize = if PTR_SIZE == 8 { 0x28 } else { 0x18 };
const IMAGE_FILE_NAME_LEN: usize = 15;
const PEB_HEADER_PROBE_SIZE: usize = 32;
const MAX_PROCESS_WALK: usize = 8192;

/// 扫描到的 `_EPROCESS` 关键字段偏移。同版本下的 Windows `_EPROCESS` 偏移布局可能不同。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EprocessOffsets {
    pub directory_table_base: usize,
    pub unique_process_id: usize,
    pub active_process_links: usize,
    pub image_file_name: Option<usize>,
    pub peb: Option<usize>,
    pub flink: u64,
    pub blink: u64,
    pub list_verified: bool,
}

/// 针对指定 PID 的 `EPROCESS` 物理内存扫描结果。
#[derive(Debug, Clone)]
pub struct ScanOffsetResult {
    pub pid: u32,
    pub eprocess_va: usize,
    pub eprocess_pa: u64,
    pub directory_table_base: u64,
    pub bytes_read: usize,
    pub offsets: EprocessOffsets,
}

/// 通过遍历 `ActiveProcessLinks` 定位到的目标进程 `_EPROCESS` 信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundEprocess {
    pub pid: u32,
    pub image_name: Option<String>,
    pub eprocess_va: usize,
    pub eprocess_pa: u64,
    pub directory_table_base: u64,
    pub directory_table_base_offset: usize,
    pub unique_process_id_offset: usize,
    pub active_process_links_offset: usize,
    pub image_file_name_offset: Option<usize>,
    /// `EPROCESS.Peb` 的偏移（由当前进程扫描得到；同一内核下对所有进程通用）。
    pub peb_offset: Option<usize>,
    pub steps: usize,
}

fn matches_image_name(slot: &[u8], expected: &str, require_zero_pad: bool) -> bool {
    if slot.len() < IMAGE_FILE_NAME_LEN || expected.is_empty() {
        return false;
    }
    let slot = &slot[..IMAGE_FILE_NAME_LEN];
    let name = match slot.iter().position(|&b| b == 0) {
        Some(pos) if require_zero_pad && slot[pos..].iter().any(|&b| b != 0) => return false,
        Some(pos) => &slot[..pos],
        None => slot,
    };
    let exp = expected.as_bytes();
    if exp.len() < IMAGE_FILE_NAME_LEN {
        name.eq_ignore_ascii_case(exp)
    } else {
        (name.len() == IMAGE_FILE_NAME_LEN - 1
            && name.eq_ignore_ascii_case(&exp[..IMAGE_FILE_NAME_LEN - 1]))
            || (name.len() == IMAGE_FILE_NAME_LEN
                && name.eq_ignore_ascii_case(&exp[..IMAGE_FILE_NAME_LEN]))
    }
}

fn format_image_name(slot: &[u8]) -> Option<String> {
    let end = slot
        .iter()
        .take(IMAGE_FILE_NAME_LEN)
        .position(|&b| b == 0)
        .unwrap_or(slot.len().min(IMAGE_FILE_NAME_LEN));
    (end > 0).then(|| String::from_utf8_lossy(&slot[..end]).into_owned())
}

/// 在 `_EPROCESS` 缓冲区中扫描 `UniqueProcessId`、`ActiveProcessLinks` 及可选的 `ImageFileName` 偏移。
pub fn scan_eprocess_offsets_in_buffer(
    buf: &[u8],
    pid: u32,
    eprocess_va: Option<usize>,
    expected_image_name: Option<&str>,
) -> Vec<EprocessOffsets> {
    let min_win = PTR_SIZE * 3;
    if buf.len() < min_win {
        return Vec::new();
    }

    (0..=buf.len() - min_win)
        .step_by(PTR_SIZE)
        .filter_map(|off| {
            if read_ptr_at(buf, off)? != pid as u64 {
                return None;
            }
            let links_off = off + PTR_SIZE;
            let flink = read_ptr_at(buf, links_off)?;
            let blink = read_ptr_at(buf, links_off + PTR_SIZE)?;
            if !is_kernel_pointer(flink) || !is_kernel_pointer(blink) {
                return None;
            }
            if let Some(base) = eprocess_va {
                let self_va = base.wrapping_add(links_off) as u64;
                if flink == self_va || blink == self_va {
                    return None;
                }
            }
            let image_file_name = expected_image_name.and_then(|name| {
                let max = buf.len().checked_sub(IMAGE_FILE_NAME_LEN)?;
                find_offset_hinted(links_off + PTR_SIZE * 2, max, 1, |i| {
                    matches_image_name(&buf[i..i + IMAGE_FILE_NAME_LEN], name, true)
                })
            });
            Some(EprocessOffsets {
                directory_table_base: KPROCESS_DTB_OFFSET,
                unique_process_id: off,
                active_process_links: links_off,
                image_file_name,
                peb: None,
                flink,
                blink,
                list_verified: false,
            })
        })
        .collect()
}

/// 扫描可能的 `Peb` 用户态指针，通过读取 32 字节 `_PEB` 头部校验 `ImageBaseAddress` 与 `Ldr` 是否均为有效用户态地址。
pub fn scan_peb_offset_in_buffer_with(
    buf: &[u8],
    search_start: usize,
    translate_va: &impl Fn(usize) -> Result<u64, String>,
    read_pa: &impl Fn(u64, usize) -> Result<Vec<u8>, String>,
) -> Option<usize> {
    let max = buf.len().checked_sub(PTR_SIZE)?;
    let (im_off, ldr_off) = if PTR_SIZE == 8 {
        (0x10, 0x18)
    } else {
        (0x08, 0x0C)
    };

    find_offset_hinted(search_start, max, PTR_SIZE, |off| {
        let Some(val) = read_ptr_at(buf, off).filter(|&v| is_user_address(v)) else {
            return false;
        };
        let Ok(peb_pa) = usize::try_from(val)
            .map_err(|_| String::new())
            .and_then(translate_va)
        else {
            return false;
        };
        let Ok(hdr) = read_pa(peb_pa, PEB_HEADER_PROBE_SIZE) else {
            return false;
        };
        let (Some(im), Some(ldr)) = (read_ptr_at(&hdr, im_off), read_ptr_at(&hdr, ldr_off)) else {
            return false;
        };
        is_user_address(im) && is_user_address(ldr) && im != val && ldr != val
    })
}

fn verify_active_process_links(
    translate_va: &impl Fn(usize) -> Result<u64, String>,
    eprocess_va: usize,
    cand: &EprocessOffsets,
) -> bool {
    let Some(self_links) = eprocess_va.checked_add(cand.active_process_links) else {
        return false;
    };
    let (Ok(flink_va), Ok(blink_va)) = (usize::try_from(cand.flink), usize::try_from(cand.blink))
    else {
        return false;
    };
    let Some(next_blink_va) = flink_va.checked_add(PTR_SIZE) else {
        return false;
    };
    let (Ok(nb), Ok(pf)) = (
        read_va_with(translate_va, &read_physical_memory, next_blink_va, PTR_SIZE),
        read_va_with(translate_va, &read_physical_memory, blink_va, PTR_SIZE),
    ) else {
        return false;
    };
    read_ptr_at(&nb, 0) == Some(self_links as u64) && read_ptr_at(&pf, 0) == Some(self_links as u64)
}

/// 根据目标 `pid` 定位 `_EPROCESS` VA/PA，通过驱动读取内存并记录 `DirectoryTableBase`、`UniqueProcessId`、`ActiveProcessLinks`、`ImageFileName` 与 `Peb` 偏移。
pub fn scan_process_eprocess_offsets(pid: u32, size: usize) -> Result<ScanOffsetResult, String> {
    if size < PTR_SIZE * 3 {
        return Err(format!("扫描大小 {size:#x} 过小"));
    }
    let vas = get_process_handle_info_VA(pid)?;
    if vas.is_empty() {
        return Err(format!("未在句柄表中找到 PID={pid} 的 EPROCESS VA"));
    }

    let map = snapshot_memory_map()?;
    let translate_va = |va: usize| superfetch_translate(&map, va);
    let expected_name = get_process_image_name(pid);
    let finalize_result =
        |eprocess_va: usize, eprocess_pa: u64, buf: Vec<u8>, mut cand: EprocessOffsets| {
            cand.peb = scan_peb_offset_in_buffer_with(
                &buf,
                cand.active_process_links + PTR_SIZE * 2,
                &translate_va,
                &read_physical_memory,
            );
            let directory_table_base = read_ptr_at(&buf, cand.directory_table_base).unwrap_or(0);
            ScanOffsetResult {
                pid,
                eprocess_va,
                eprocess_pa,
                directory_table_base,
                bytes_read: buf.len(),
                offsets: cand,
            }
        };

    let mut fallback: Option<(usize, u64, Vec<u8>, EprocessOffsets)> = None;
    let mut last_err = None;

    for va_ptr in vas {
        let eprocess_va = va_ptr as usize;
        let eprocess_pa = match translate_va(eprocess_va) {
            Ok(pa) => pa,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };

        let buf = match read_va_with(&translate_va, &read_physical_memory, eprocess_va, size) {
            Ok(b) => b,
            Err(e) => {
                let page_rem = PAGE_SIZE - ((eprocess_pa as usize) & (PAGE_SIZE - 1));
                match read_physical_memory(eprocess_pa, size.min(page_rem)) {
                    Ok(b) => b,
                    Err(e2) => {
                        last_err = Some(format!("{e}; 单页回退失败: {e2}"));
                        continue;
                    }
                }
            }
        };

        let cands =
            scan_eprocess_offsets_in_buffer(&buf, pid, Some(eprocess_va), expected_name.as_deref());
        if cands.is_empty() {
            last_err = Some(format!(
                "EPROCESS VA={eprocess_va:#x} 未匹配到 PID={pid} 偏移候选"
            ));
            continue;
        }

        for mut cand in cands {
            if verify_active_process_links(&translate_va, eprocess_va, &cand) {
                cand.list_verified = true;
                return Ok(finalize_result(eprocess_va, eprocess_pa, buf, cand));
            }
            if fallback.is_none() {
                fallback = Some((eprocess_va, eprocess_pa, buf.clone(), cand));
            }
        }
    }

    if let Some((eprocess_va, eprocess_pa, buf, cand)) = fallback {
        return Ok(finalize_result(eprocess_va, eprocess_pa, buf, cand));
    }

    Err(last_err.unwrap_or_else(|| format!("未能为 PID={pid} 扫描到有效 EPROCESS 偏移")))
}

fn walk_active_process_links_with(
    start_eprocess_va: usize,
    offsets: &EprocessOffsets,
    target_pid: Option<u32>,
    target_name: Option<&str>,
    translate_va: &impl Fn(usize) -> Result<u64, String>,
    read_pa: &impl Fn(u64, usize) -> Result<Vec<u8>, String>,
) -> Result<FoundEprocess, String> {
    if target_pid.is_none() && target_name.is_none() {
        return Err("必须指定 PID 或进程名".to_string());
    }
    if target_name.is_some() && offsets.image_file_name.is_none() {
        return Err("未扫描到 ImageFileName 偏移，无法按进程名遍历".to_string());
    }

    let start_links = start_eprocess_va
        .checked_add(offsets.active_process_links)
        .ok_or_else(|| format!("ActiveProcessLinks VA 溢出: {start_eprocess_va:#x}"))?;

    let mut visited = HashSet::new();
    let mut steps = 0usize;
    let mut last_err = None;

    for use_flink in [true, false] {
        let mut cur_links = start_links;
        while steps < MAX_PROCESS_WALK {
            if (use_flink || cur_links != start_links) && !visited.insert(cur_links) {
                break;
            }
            let Some(eprocess_va) = cur_links.checked_sub(offsets.active_process_links) else {
                break;
            };

            let node = (|| -> Result<_, String> {
                let pid_va = eprocess_va
                    .checked_add(offsets.unique_process_id)
                    .ok_or("UniqueProcessId VA 溢出")?;
                let pid_bytes = read_va_with(translate_va, read_pa, pid_va, PTR_SIZE)?;
                let node_pid = read_ptr_at(&pid_bytes, 0).ok_or("读取 PID 失败")?;
                let list_bytes = read_va_with(translate_va, read_pa, cur_links, PTR_SIZE * 2)?;
                let (Some(flink), Some(blink)) =
                    (read_ptr_at(&list_bytes, 0), read_ptr_at(&list_bytes, PTR_SIZE))
                else {
                    return Err("读取链表指针失败".to_string());
                };
                if !is_kernel_pointer(flink) || !is_kernel_pointer(blink) {
                    return Err(format!("无效链表指针 Flink={flink:#x}, Blink={blink:#x}"));
                }
                let img_slot = offsets.image_file_name.and_then(|off| {
                    let va = eprocess_va.checked_add(off)?;
                    let bytes = read_va_with(translate_va, read_pa, va, IMAGE_FILE_NAME_LEN).ok()?;
                    <[u8; IMAGE_FILE_NAME_LEN]>::try_from(bytes).ok()
                });
                Ok((node_pid, img_slot, flink as usize, blink as usize))
            })();

            let (node_pid, img_slot, flink_va, blink_va) = match node {
                Ok(v) => v,
                Err(e) => {
                    last_err = Some(e);
                    break;
                }
            };

            let pid_ok = target_pid.is_none_or(|p| node_pid == p as u64);
            let name_ok = target_name.is_none_or(|exp| {
                img_slot
                    .as_ref()
                    .is_some_and(|s| matches_image_name(s, exp, false))
            });
            if pid_ok && name_ok {
                let dtb = eprocess_va
                    .checked_add(offsets.directory_table_base)
                    .and_then(|va| read_va_with(translate_va, read_pa, va, PTR_SIZE).ok())
                    .and_then(|b| read_ptr_at(&b, 0))
                    .unwrap_or(0);
                return Ok(FoundEprocess {
                    pid: u32::try_from(node_pid).unwrap_or(0),
                    image_name: img_slot.as_ref().and_then(|s| format_image_name(s)),
                    eprocess_va,
                    eprocess_pa: translate_va(eprocess_va)?,
                    directory_table_base: dtb,
                    directory_table_base_offset: offsets.directory_table_base,
                    unique_process_id_offset: offsets.unique_process_id,
                    active_process_links_offset: offsets.active_process_links,
                    image_file_name_offset: offsets.image_file_name,
                    peb_offset: offsets.peb,
                    steps,
                });
            }

            steps += 1;
            let next = if use_flink { flink_va } else { blink_va };
            if next == start_links {
                break;
            }
            cur_links = next;
        }
    }

    match last_err {
        Some(err) => Err(format!(
            "遍历未命中目标 (pid={target_pid:?}, name={target_name:?}, steps={steps}, err={err})"
        )),
        None => Err(format!(
            "遍历 {steps} 个节点后未找到目标 (pid={target_pid:?}, name={target_name:?})"
        )),
    }
}

/// 从当前进程出发遍历 `ActiveProcessLinks`，支持按 `pid`、进程名 `image_name` 或两者同时定位 `_EPROCESS`。
pub fn find_eprocess_by_active_links(
    pid: Option<u32>,
    image_name: Option<&str>,
) -> Result<FoundEprocess, String> {
    let trimmed = image_name.map(str::trim).filter(|s| !s.is_empty());
    let anchor = scan_process_eprocess_offsets(std::process::id(), DEFAULT_EPROCESS_SCAN_SIZE)?;
    let map = snapshot_memory_map()?;
    let translate_va = |va: usize| superfetch_translate(&map, va);
    walk_active_process_links_with(
        anchor.eprocess_va,
        &anchor.offsets,
        pid,
        trimmed,
        &translate_va,
        &read_physical_memory,
    )
}

/// 遍历 `ActiveProcessLinks` 链表定位指定 `pid` 的 `_EPROCESS` 物理地址 (PA)。
pub fn find_eprocess_pa_by_pid(pid: u32) -> Result<u64, String> {
    find_eprocess_by_active_links(Some(pid), None).map(|f| f.eprocess_pa)
}

/// 遍历 `ActiveProcessLinks` 链表定位指定进程名 (`ImageFileName`) 的 `_EPROCESS` 物理地址 (PA)。
pub fn find_eprocess_pa_by_name(image_name: &str) -> Result<u64, String> {
    find_eprocess_by_active_links(None, Some(image_name)).map(|f| f.eprocess_pa)
}

/// 通过 `ActiveProcessLinks` 获取目标 `pid` 的 `DirectoryTableBase`，并用 PML4 四级页表将用户态 `user_va` 转为 PA。
pub fn translate_process_va_by_pid(pid: u32, user_va: u64) -> Result<PagingTranslation, String> {
    let proc_info = find_eprocess_by_active_links(Some(pid), None)?;
    if proc_info.directory_table_base == 0 {
        return Err(format!("PID={pid} 的 DirectoryTableBase 为 0"));
    }
    translate_va_with_dtb_details(proc_info.directory_table_base, user_va)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tool::align_pa_range;
    use std::collections::HashMap;
    use std::path::Path;

    fn write_ptr(buf: &mut [u8], off: usize, val: u64) {
        buf[off..off + PTR_SIZE].copy_from_slice(&val.to_le_bytes()[..PTR_SIZE]);
    }

    #[test]
    fn test_load_driver_and_pa_align() {
        assert!(
            load_kernel_driver(" ", Path::new("x.sys"))
                .unwrap_err()
                .contains("服务名不能为空")
        );
        assert!(
            load_kernel_driver(MAGNET_SERVICE_NAME, Path::new("Z:\\missing.sys"))
                .unwrap_err()
                .contains("不存在")
        );
        assert_eq!(align_pa_range(0x1000, 0x1000).unwrap(), (0x1000, 0, 0x1000));
        assert_eq!(
            align_pa_range(0x1234, 0x100).unwrap(),
            (0x1000, 0x234, 0x1000)
        );
        assert_eq!(
            align_pa_range(0x1f00, 0x200).unwrap(),
            (0x1000, 0xf00, 0x2000)
        );
        assert!(align_pa_range(u64::MAX - 4, 0x10).is_err());
        assert_eq!(read_physical_memory(0x1000, 0).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn test_scan_eprocess_and_peb_offsets() {
        let mut buf = vec![0u8; 0x600];
        let kbase: usize = if PTR_SIZE == 8 {
            0xFFFF_C001_0000_0000
        } else {
            0x8200_0000
        };
        let eproc_va = kbase + 0x1000;
        let (flink, blink) = (kbase as u64 + 0x21D8, kbase as u64 + 0x01D8);

        write_ptr(&mut buf, 0x40, 4321);
        write_ptr(&mut buf, 0x48, 0x1234);
        write_ptr(&mut buf, 0x1D0, 4321);
        write_ptr(&mut buf, 0x1D8, flink);
        write_ptr(&mut buf, 0x1D8 + PTR_SIZE, blink);
        buf[0x338..0x338 + 11].copy_from_slice(b"notepad.exe");

        let found =
            scan_eprocess_offsets_in_buffer(&buf, 4321, Some(eproc_va), Some("notepad.exe"));
        assert_eq!(found.len(), 1);
        assert_eq!(
            (
                found[0].directory_table_base,
                found[0].unique_process_id,
                found[0].active_process_links,
                found[0].image_file_name
            ),
            (KPROCESS_DTB_OFFSET, 0x1D0, 0x1D8, Some(0x338))
        );

        let (bad_peb, good_peb) = (0x0000_0055_1000_0000u64, 0x0000_0055_2000_0000u64);
        let (im_off, ldr_off) = if PTR_SIZE == 8 {
            (0x10, 0x18)
        } else {
            (0x08, 0x0C)
        };
        write_ptr(&mut buf, 0x200, 0x1000);
        write_ptr(&mut buf, 0x208, kbase as u64);
        write_ptr(&mut buf, 0x220, bad_peb);
        write_ptr(&mut buf, 0x2E0, good_peb);

        let (mut bad_hdr, mut good_hdr) = (vec![0u8; 32], vec![0u8; 32]);
        write_ptr(&mut bad_hdr, im_off, 0x7FF6_1234_0000);
        write_ptr(&mut bad_hdr, ldr_off, 0x123);
        write_ptr(&mut good_hdr, im_off, 0x7FF6_ABCD_0000);
        write_ptr(&mut good_hdr, ldr_off, 0x7FFA_DEAD_1000);

        let t = |va: usize| match va as u64 {
            v if v == bad_peb => Ok(0x2000_1000),
            v if v == good_peb => Ok(0x2000_2000),
            _ => Err("unmapped".into()),
        };
        let r = |pa: u64, sz: usize| match pa {
            0x2000_1000 => Ok(bad_hdr[..sz].to_vec()),
            0x2000_2000 => Ok(good_hdr[..sz].to_vec()),
            _ => Err("bad pa".into()),
        };
        assert_eq!(
            scan_peb_offset_in_buffer_with(&buf, 0x1E8, &t, &r),
            Some(0x2E0)
        );
    }

    #[test]
    fn test_walk_active_process_links_by_pid_and_name() {
        let offsets = EprocessOffsets {
            directory_table_base: KPROCESS_DTB_OFFSET,
            unique_process_id: 0x1D0,
            active_process_links: 0x1D8,
            image_file_name: Some(0x338),
            peb: None,
            flink: 0,
            blink: 0,
            list_verified: true,
        };
        let kbase: usize = if PTR_SIZE == 8 {
            0xFFFF_C001_0000_0000
        } else {
            0x8200_0000
        };
        let (p1, p2, p3, head) = (
            kbase + 0x1000,
            kbase + 0x2000,
            kbase + 0x3000,
            kbase + 0x41D8,
        );
        let (l1, l2, l3) = (p1 + 0x1D8, p2 + 0x1D8, p3 + 0x1D8);

        let mut pages: HashMap<u64, Vec<u8>> =
            (1..=4).map(|i| (i * 0x1000, vec![0u8; PAGE_SIZE])).collect();
        let va2pa = |va: usize| -> Result<u64, String> {
            let idx = ((va & !(PAGE_SIZE - 1)) - kbase) / 0x1000;
            if (1..=4).contains(&idx) {
                Ok((idx as u64) * 0x1000 + (va & (PAGE_SIZE - 1)) as u64)
            } else {
                Err("unmapped".into())
            }
        };
        let mut set_node =
            |va: usize, pid: Option<u64>, links: usize, flink: usize, blink: usize, name: &[u8]| {
                let mut wp = |target_va: usize, val: u64| {
                    let pa = va2pa(target_va).unwrap();
                    let page = pages.get_mut(&(pa & !0xFFF)).unwrap();
                    write_ptr(page, (pa & 0xFFF) as usize, val);
                };
                if let Some(id) = pid {
                    wp(va + 0x1D0, id);
                }
                wp(links, flink as u64);
                wp(links + PTR_SIZE, blink as u64);
                if !name.is_empty() {
                    let pa = va2pa(va + 0x338).unwrap();
                    let page = pages.get_mut(&(pa & !0xFFF)).unwrap();
                    let off = (pa & 0xFFF) as usize;
                    page[off..off + name.len()].copy_from_slice(name);
                }
            };
        set_node(p1, Some(100), l1, l2, l3, b"Research.exe");
        set_node(p2, Some(200), l2, head, l1, b"lsass.exe");
        set_node(kbase + 0x4000, None, head, l3, l2, b"");
        set_node(p3, Some(300), l3, l1, head, b"VeryLongProces");
        write_ptr(
            pages.get_mut(&0x3000).unwrap(),
            KPROCESS_DTB_OFFSET,
            0x1AA0_0000,
        );

        let read_pa = |pa: u64, sz: usize| -> Result<Vec<u8>, String> {
            let page = pages.get(&(pa & !0xFFF)).ok_or("bad pa")?;
            let off = (pa & 0xFFF) as usize;
            Ok(page[off..off + sz].to_vec())
        };

        let by_pid =
            walk_active_process_links_with(p1, &offsets, Some(300), None, &va2pa, &read_pa)
                .unwrap();
        assert_eq!(
            (
                by_pid.pid,
                by_pid.eprocess_pa,
                by_pid.directory_table_base_offset,
                by_pid.directory_table_base,
                by_pid.steps
            ),
            (300, 0x3000, KPROCESS_DTB_OFFSET, 0x1AA0_0000, 3)
        );

        let by_name = walk_active_process_links_with(
            p1,
            &offsets,
            None,
            Some("LSASS.EXE"),
            &va2pa,
            &read_pa,
        )
        .unwrap();
        assert_eq!(
            (by_name.pid, by_name.image_name.as_deref(), by_name.eprocess_pa),
            (200, Some("lsass.exe"), 0x2000)
        );

        let by_long = walk_active_process_links_with(
            p1,
            &offsets,
            None,
            Some("VeryLongProcessName.exe"),
            &va2pa,
            &read_pa,
        )
        .unwrap();
        assert_eq!((by_long.pid, by_long.eprocess_pa), (300, 0x3000));

        assert!(
            walk_active_process_links_with(p1, &offsets, Some(999), None, &va2pa, &read_pa)
                .is_err()
        );
    }
}
