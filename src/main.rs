pub mod geteprocess;
pub mod lsass_scan_analysis;
pub mod scan_mem_off;
pub mod tool;

use std::{env, io, path::Path, process::ExitCode};
use geteprocess::{get_process_handle_info_VA};
use lsass_scan_analysis::{LsassStage, analyze_lsass};
use scan_mem_off::{
    DEFAULT_EPROCESS_SCAN_SIZE, MAGNET_SERVICE_NAME, find_eprocess_by_active_links,
    load_kernel_driver, read_physical_memory, scan_process_eprocess_offsets,
    translate_process_va_by_pid,
};
use tool::{print_hex_dump, snapshot_memory_map, superfetch_translate};


fn run_va_to_pa() -> Result<(), String> {
    println!("Enter a hexadecimal VA to look up in a fresh Superfetch snapshot:");

    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .map_err(|e| e.to_string())?;
    let value = input.trim();
    let digits = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    let va = usize::from_str_radix(digits, 16).map_err(|_| "Invalid hexadecimal VA")?;

    // superfetch uses winapi's c_void, which is distinct from std::ffi::c_void.
    let map = snapshot_memory_map()?;
    let pa = superfetch_translate(&map, va)?;
    println!("VA {va:#x} -> snapshot PA {pa:#x} (process ownership unverified)");
    Ok(())
}

fn run_pid_to_va(pid: u32) -> Result<(), String> {
    let vas = get_process_handle_info_VA(pid)?;
    println!("[+] PID {pid} matched {} handle entries:", vas.len());
    if vas.is_empty() {
        return Err("未找到本进程中对应的进程句柄；目标可能已退出，或句柄信息查询未匹配".into());
    }

    println!("[+] Taking a Superfetch snapshot to translate the object VAs...");
    let map = snapshot_memory_map()?;
    for (idx, va) in vas.iter().enumerate() {
        let object_va = *va as usize;
        match superfetch_translate(&map, object_va) {
            Ok(pa) => println!("    [{idx}] EPROCESS object VA: {object_va:#x} -> snapshot PA {pa:#x}"),
            Err(e) => println!("    [{idx}] EPROCESS object VA: {object_va:#x}; not present in this snapshot ({e})"),
        }
    }
    Ok(())
}
fn parse_hex_u64(s: &str) -> Result<u64, String> {
    let digits = s
        .trim()
        .strip_prefix("0x")
        .or_else(|| s.trim().strip_prefix("0X"))
        .unwrap_or(s.trim());
    u64::from_str_radix(digits, 16).map_err(|_| format!("Invalid hexadecimal value: {s}"))
}

fn parse_size_usize(s: &str) -> Result<usize, String> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        usize::from_str_radix(hex, 16).map_err(|_| format!("Invalid hexadecimal size: {s}"))
    } else {
        trimmed
            .parse::<usize>()
            .map_err(|_| format!("Invalid size: {s}"))
    }
}

fn run_read_pa(pa: u64, size: usize) -> Result<(), String> {
    println!("[+] Reading {size:#x} bytes from physical address {pa:#x}...");
    let data = read_physical_memory(pa, size)?;
    print_hex_dump(pa, &data);
    Ok(())
}

fn run_scan_pid_offsets(pid: u32, size: usize) -> Result<(), String> {
    println!("[+] Scanning EPROCESS offsets for PID {pid} (size={size:#x})...");
    let res = scan_process_eprocess_offsets(pid, size)?;
    println!("[+] PID               : {}", res.pid);
    println!("[+] EPROCESS VA       : {:#x}", res.eprocess_va);
    println!("[+] EPROCESS PA       : {:#x}", res.eprocess_pa);
    println!("[+] Bytes read        : {:#x}", res.bytes_read);
    println!(
        "[+] DirectoryTableBase: +{:#x} -> {:#x}",
        res.offsets.directory_table_base, res.directory_table_base
    );
    println!("[+] UniqueProcessId   : +{:#x}", res.offsets.unique_process_id);
    println!("[+] ActiveProcessLinks: +{:#x}", res.offsets.active_process_links);
    match res.offsets.image_file_name {
        Some(off) => println!("[+] ImageFileName     : +{off:#x}"),
        None => println!("[+] ImageFileName     : not found"),
    }
    match res.offsets.peb {
        Some(off) => println!("[+] PEB               : +{off:#x}"),
        None => println!("[+] PEB               : not found"),
    }
    println!("    Flink             : {:#x}", res.offsets.flink);
    println!("    Blink             : {:#x}", res.offsets.blink);
    println!("    List verified     : {}", res.offsets.list_verified);
    Ok(())
}

fn run_load_driver(driver_path: &str, service_name: &str) -> Result<(), String> {
    let path = Path::new(driver_path);
    println!(
        "[+] Loading kernel driver '{}' as service '{}'...",
        path.display(),
        service_name
    );
    load_kernel_driver(service_name, path)?;
    println!("[+] Driver service '{service_name}' is running.");
    Ok(())
}

fn run_walk_target(pid: Option<u32>, image_name: Option<&str>) -> Result<(), String> {
    println!(
        "[+] Walking ActiveProcessLinks to locate EPROCESS PA (pid={pid:?}, name={image_name:?})..."
    );
    let found = find_eprocess_by_active_links(pid, image_name)?;
    println!("[+] PID               : {}", found.pid);
    if let Some(name) = &found.image_name {
        println!("[+] ImageFileName     : {name}");
    }
    println!("[+] EPROCESS VA       : {:#x}", found.eprocess_va);
    println!("[+] EPROCESS PA       : {:#x}", found.eprocess_pa);
    println!(
        "[+] DirectoryTableBase: +{:#x} -> {:#x}",
        found.directory_table_base_offset, found.directory_table_base
    );
    println!(
        "[+] Offsets           : UniqueProcessId=+{:#x}, ActiveProcessLinks=+{:#x}, ImageFileName={}",
        found.unique_process_id_offset,
        found.active_process_links_offset,
        found
            .image_file_name_offset
            .map_or_else(|| "none".to_string(), |o| format!("+{o:#x}"))
    );
    println!("[+] Traversed steps   : {}", found.steps);
    Ok(())
}

fn run_va2pa_by_pid(pid: u32, va: u64) -> Result<(), String> {
    println!("[+] Translating user VA {va:#x} for PID {pid} via PML4...");
    let res = translate_process_va_by_pid(pid, va)?;
    println!("[+] DTB (PML4 PA)     : {:#x}", res.dtb);
    println!("[+] Target VA         : {:#x}", res.va);
    println!("[+] Translated PA     : {:#x}", res.pa);
    println!("[+] Page size         : {:#x}", res.page_size);
    println!("[+] PML4E / PDPTE     : {:#x} / {:#x}", res.pml4e, res.pdpte);
    if let Some(pde) = res.pde {
        println!("[+] PDE               : {pde:#x}");
    }
    if let Some(pte) = res.pte {
        println!("[+] PTE               : {pte:#x}");
    }
    Ok(())
}

fn run_lsass(stage: Option<&str>, verbose: bool) -> Result<(), String> {
    let stage = LsassStage::parse(stage)?;
    println!("[+] 通过物理内存只读解析 lsass（阶段: {stage:?}），请确认驱动已加载...");
    analyze_lsass(stage)?.print(verbose);
    Ok(())
}

fn print_usage() {
    eprintln!("Usage:");
    eprintln!("  program                         # 默认：输入十六进制 VA，在快照中查询 PA");
    eprintln!("  program va                      # 输入十六进制 VA，在当前 Superfetch 快照中查询 PA");
    eprintln!("  program load <SYS_PATH> [SVC]   # 注册并启动内核驱动（默认服务名：{MAGNET_SERVICE_NAME}）");
    eprintln!("  program pid <PID>               # 查询目标进程对象 VA，并立即尝试在 Superfetch 快照中转换为 PA");
    eprintln!("  program --pid <PID>             # 同上");
    eprintln!("  program pa <PA> [SIZE]          # 通过驱动从 PA 读取指定大小物理内存（默认 0x100 字节）");
    eprintln!("  program scan <PID> [SIZE]       # 获取 PID 的 EPROCESS VA/PA，通过驱动读取并扫描偏移");
    eprintln!("  program walk <PID>              # 遍历 ActiveProcessLinks 链表定位指定 PID 的 EPROCESS PA");
    eprintln!("  program walk-name <NAME>        # 遍历 ActiveProcessLinks 链表按进程名定位 EPROCESS PA");
    eprintln!("  program va2pa <PID> <VA>        # 读取目标进程 DTB，通过四级页表(PML4)将用户态 VA 转为 PA");
    eprintln!("  program lsass [STAGE] [-v]      # 只读物理内存解析 lsass：LSA 密钥 / msv1_0 / WDigest 凭据；STAGE: all(默认)|modules|keys|sessions|msv|wdigest");
}
fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);

    match args.next().as_deref() {
        None | Some("va") => run_va_to_pa(),
        Some("load") | Some("--load") => {
            let driver_path = args.next().ok_or_else(|| {
                print_usage();
                "Missing <SYS_PATH> argument".to_string()
            })?;
            let service_name = args.next();
            let svc = service_name.as_deref().unwrap_or(MAGNET_SERVICE_NAME);
            run_load_driver(&driver_path, svc)
        }
        Some("pid") | Some("--pid") => {
            let pid_str = args.next().ok_or_else(|| {
                print_usage();
                "Missing <PID> argument".to_string()
            })?;
            let pid = pid_str
                .parse::<u32>()
                .map_err(|_| format!("Invalid PID: {pid_str}"))?;
            run_pid_to_va(pid)
        }
        Some("pa") | Some("--pa") => {
            let pa_str = args.next().ok_or_else(|| {
                print_usage();
                "Missing <PA> argument".to_string()
            })?;
            let pa = parse_hex_u64(&pa_str)?;
            let size = match args.next() {
                Some(s) => parse_size_usize(&s)?,
                None => 0x100,
            };
            run_read_pa(pa, size)
        }
        Some("scan") | Some("--scan") => {
            let pid_str = args.next().ok_or_else(|| {
                print_usage();
                "Missing <PID> argument".to_string()
            })?;
            let pid = pid_str
                .parse::<u32>()
                .map_err(|_| format!("Invalid PID: {pid_str}"))?;
            let size = match args.next() {
                Some(s) => parse_size_usize(&s)?,
                None => DEFAULT_EPROCESS_SCAN_SIZE,
            };
            run_scan_pid_offsets(pid, size)
        }
        Some("walk") | Some("--walk") => {
            let pid_str = args.next().ok_or_else(|| {
                print_usage();
                "Missing <PID> argument".to_string()
            })?;
            let pid = pid_str
                .parse::<u32>()
                .map_err(|_| format!("Invalid PID: {pid_str}"))?;
            run_walk_target(Some(pid), None)
        }
        Some("walk-name") | Some("--walk-name") => {
            let name = args.next().ok_or_else(|| {
                print_usage();
                "Missing <NAME> argument".to_string()
            })?;
            run_walk_target(None, Some(&name))
        }
        Some("va2pa") | Some("--va2pa") => {
            let pid_str = args.next().ok_or_else(|| {
                print_usage();
                "Missing <PID> argument".to_string()
            })?;
            let va_str = args.next().ok_or_else(|| {
                print_usage();
                "Missing <VA> argument".to_string()
            })?;
            let pid = pid_str
                .parse::<u32>()
                .map_err(|_| format!("Invalid PID: {pid_str}"))?;
            let va = parse_hex_u64(&va_str)?;
            run_va2pa_by_pid(pid, va)
        }
        Some("lsass") | Some("--lsass") => {
            let mut stage: Option<String> = None;
            let mut verbose = false;
            for arg in args.by_ref() {
                match arg.as_str() {
                    "-v" | "--verbose" => verbose = true,
                    _ => stage = Some(arg),
                }
            }
            run_lsass(stage.as_deref(), verbose)
        }
        Some("-h") | Some("--help") => {
            print_usage();
            Ok(())
        }
        Some(other) => {
            print_usage();
            Err(format!("Unknown argument: {other}"))
        }
    }
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
