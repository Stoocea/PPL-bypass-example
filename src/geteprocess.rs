use std::ffi::c_void;
use std::slice;
pub type NTSTATUS = i32;
pub const STATUS_SUCCESS: NTSTATUS = 0;
pub const STATUS_INFO_LENGTH_MISMATCH: NTSTATUS = 0xC0000004u32 as i32;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SystemHandleTableEntryInfo {
    pub unique_process_id: u16,
    pub creator_back_trace_index: u16,
    pub object_type_index: u8,
    pub handle_attributes: u8,
    pub handle_value: u16,
    pub object: *mut c_void,
    pub granted_access: u32,
}


/// 对应 SYSTEM_HANDLE_INFORMATION
#[repr(C)]
pub struct SystemHandleInformation {
    pub number_of_handles: u32,
    pub handles: [SystemHandleTableEntryInfo; 1],
}

#[derive(Debug, Clone)]
pub struct ProcessHandleInfo {
    pub pid: u32,
    pub handles: Vec<SystemHandleTableEntryInfo>,
}


pub const SYSTEM_HANDLE_INFORMATION: u32 = 16;
unsafe extern "system" {
    fn GetCurrentProcessId() -> u32;
    fn NtQuerySystemInformation(
        info_class: u32,
        buf: *mut c_void,
        buf_len: u32,
        ret_len: *mut u32,
    ) -> i32;
    fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
    fn CloseHandle(h_object: *mut c_void) -> i32;
}
pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

pub fn query_handle_information() -> Result<Vec<u8>, String> {
    let mut buf_size: usize = 0x100000; // 初始 1 MB，系统句柄较多时通常较大
    let mut buf = vec![0u8; buf_size];

    loop {
        let mut ret_len: u32 = 0;
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_HANDLE_INFORMATION,
                buf.as_mut_ptr() as *mut c_void,
                buf_size as u32,
                &mut ret_len,
            )
        };

        if status >= STATUS_SUCCESS {
            if (ret_len as usize) <= buf.len() {
                buf.truncate(ret_len as usize);
            }
            return Ok(buf);
        }

        if status != STATUS_INFO_LENGTH_MISMATCH {
            return Err(format!("NtQuerySystemInformation 失败, NTSTATUS: {:#x}", status));
        }

        let next_size = if (ret_len as usize) > buf_size {
            (ret_len as usize).saturating_mul(2)
        } else {
            buf_size.saturating_mul(2)
        };
        let Ok(next_u32) = u32::try_from(next_size) else {
            return Err("缓冲区大小超出 u32 上限".into());
        };
        buf_size = next_u32 as usize;
        buf.resize(buf_size, 0);
    }
}
pub fn get_process_handle_info_VA(pid: u32) -> Result<Vec<*mut c_void>, String> {
    //句柄表获取到VA是TargetHandle的EPROCES-VA，这里打开一下目标进程的句柄，此时句柄表中就会有本次调用的Entry，之后定位当前进程PID+Handle值
    let h_process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h_process.is_null() {
        return Err(format!("OpenProcess 失败, pid={pid}"));
    }
    let cur_pid = unsafe { GetCurrentProcessId() } as u16;
    let h_val = (h_process as usize) as u16;
    let raw = query_handle_information()?;
    let header_offset = size_of::<u64>();
    let entry_size = size_of::<SystemHandleTableEntryInfo>();
    if raw.len() < header_offset + size_of::<u32>() {
        return Err("返回缓冲区长度不足".into());
    }
    let total_handles = unsafe { *(raw.as_ptr() as *const u32) } as usize;
    let max_entries = (raw.len() - header_offset) / entry_size;
    let count = total_handles.min(max_entries);
    let mut vas = Vec::new();
    unsafe {
        let entries_ptr = raw.as_ptr().add(header_offset) as *const SystemHandleTableEntryInfo;
        for i in 0..count {
            let entry = &*entries_ptr.add(i);
            if entry.unique_process_id == cur_pid && entry.handle_value == h_val {
                vas.push(entry.object);
            }
        }
    }
    Ok(vas)

}