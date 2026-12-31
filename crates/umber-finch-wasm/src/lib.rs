

#![no_std]

#![allow(static_mut_refs)]

#[cfg(not(target_arch = "wasm32"))]
extern crate std;

#[cfg(not(target_arch = "wasm32"))]
pub mod collect;

#[cfg(all(target_arch = "wasm32", not(test)))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

const INPUT_CAP: usize = 256 * 1024;
const OUTPUT_CAP: usize = 256 * 1024;
static mut INPUT: [u8; INPUT_CAP] = [0; INPUT_CAP];
static mut OUTPUT: [u8; OUTPUT_CAP] = [0; OUTPUT_CAP];
static mut INPUT_LEN: usize = 0;
static mut OUTPUT_LEN: usize = 0;

const FIELDS: &[&[&str]] = &[
    
    &[
        "system_language",
        "system_country_region",
        "system_timezone",
        "ntp_sync_config",
    ],
    
    &[
        "machine_guid",
        "sqm_machine_id",
        "windows_product_id",
        "os_install_date",
        "hardware_profile_guid",
        "boot_id",
        "tpm_endorsement_pubkey",
        "tpm_storage_root_pubkey",
        "local_persistent_random_id",
        "hardware_key_pubkey_signature",
    ],
    
    &[
        "cpu_model",
        "cpu_architecture",
        "cpu_core_count",
        "cpu_revision",
        "cpu_topology",
        "memory_capacity",
        "gpu_vendor",
        "gpu_device_id",
        "gpu_driver_version",
        "disk_model",
        "home_dir_disk_capacity",
        "motherboard_info",
        "bios_vendor",
        "bios_model",
        "acpi_firmware_info",
        "smbios_firmware_info",
        "display_parameters",
        "audio_device_info",
    ],
    
    &[
        "network_interfaces",
        "local_ip_table",
        "listening_tcp_ports",
        "dns_config",
        "system_proxy_settings",
        "proxy_resolution_results",
        "clash_proxy_characteristics",
        "singbox_proxy_characteristics",
        "system_tls_cert_env",
        "nonpublic_root_certs_present",
        "hosts_file_domain_overrides",
        "rdp_service_status",
        "ssh_service_status",
        "domain_join_status",
        "azure_ad_join_status",
    ],
    
    &[
        "keyboard_actions_5s",
        "mouse_actions_5s",
        "computer_uptime",
        "computer_idle_time_categories",
        "screen_locked_now",
        "on_battery_power",
        "session_is_remote",
        "windows_session_type",
        "local_username",
        "administrator_username",
        "system_env_variables",
        "current_user_privileges",
        "user_permission_groups",
    ],
    
    &[
        "os_version",
        "os_build_number",
        "windows_activated",
        "windows_license_status",
        "kms_activation_info",
        "windows_developer_mode",
        "windows_insider_status",
        "secure_boot_status",
        "tpm_chip_status",
        "bitlocker_status",
        "defender_service_status",
        "defender_realtime_status",
        "defender_tamper_status",
        "defender_signature_status",
        "third_party_security_software",
        "security_center_providers",
        "code_integrity_policy",
        "test_signing_status",
    ],
    
    &[
        "vmware_characteristics",
        "virtualbox_characteristics",
        "qemu_characteristics",
        "parallels_characteristics",
        "xen_characteristics",
        "aws_cloud_characteristics",
        "gcp_cloud_characteristics",
        "azure_cloud_characteristics",
        "hypervisor_virtualization_flags",
        "sandbox_runtime_characteristics",
    ],
    
    &[
        "client_version",
        "client_install_channel",
        "client_build_age",
        "client_startup_time",
        "autostart_with_system",
        "runs_as_administrator",
        "gpu_hardware_acceleration",
        "developer_tools_enabled",
        "debugger_present",
        "startup_command_line_args",
        "loaded_dll_modules",
        "client_data_dir_path",
        "nondefault_data_dir",
        "local_secure_storage_method",
        "nodejs_version",
        "electron_version",
        "code_injection_characteristics",
        "hooking_tool_characteristics",
        "headless_execution_characteristics",
        "network_redirection_tool_characteristics",
        "time_spoofing_tool_characteristics",
    ],
    
    &[
        "cli_device_id",
        "cli_account_id",
        "cli_session_id",
        "login_email_conditional",
        "subscription_type",
        "current_working_dir_path",
        "shell_type",
        "terminal_type",
        "package_manager",
        "process_cpu_usage",
        "process_memory_usage",
        "git_branch",
        "git_username",
        "git_changed_files",
        "git_recent_commits",
        "git_current_commit_info",
        "git_repo_url_hash",
        "custom_service_domain",
        "gateway_software_type",
        "scheduled_tasks",
        "startup_items",
        "cron_jobs",
        "installed_services",
        "firewall_profile_status",
        "established_outbound_connections",
        "clipboard_manager_present",
        "recent_interactive_logins",
    ],
];

fn field_total() -> usize {
    let mut n = 0;
    let mut i = 0;
    while i < FIELDS.len() {
        n += FIELDS[i].len();
        i += 1;
    }
    n
}

fn field_name(id: usize) -> Option<&'static str> {
    if id < 1 {
        return None;
    }
    let mut base = 1;
    let mut s = 0;
    while s < FIELDS.len() {
        let n = FIELDS[s].len();
        if id < base + n {
            return Some(FIELDS[s][id - base]);
        }
        base += n;
        s += 1;
    }
    None
}

fn category_of(id: usize) -> Option<u8> {
    if id < 1 {
        return None;
    }
    let mut base = 1;
    let mut s = 0u8;
    while s < FIELDS.len() as u8 {
        let n = FIELDS[s as usize].len();
        if id < base + n {
            return Some(s + 1);
        }
        base += n;
        s += 1;
    }
    None
}

fn push(b: u8) {
    unsafe {
        if OUTPUT_LEN < OUTPUT_CAP {
            OUTPUT[OUTPUT_LEN] = b;
            OUTPUT_LEN += 1;
        }
    }
}

fn push_slice(s: &[u8]) {
    let mut i = 0;
    while i < s.len() {
        push(s[i]);
        i += 1;
    }
}

fn push_u32(mut v: u32) {
    let mut buf = [0u8; 10];
    let mut n = 0;
    if v == 0 {
        push(b'0');
        return;
    }
    while v > 0 {
        buf[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        push(buf[n]);
    }
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C" fn input_ptr() -> u32 {
    unsafe { INPUT.as_ptr() as u32 }
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C" fn output_ptr() -> u32 {
    unsafe { OUTPUT.as_ptr() as u32 }
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C" fn store(off: u32, byte: u32) {
    unsafe {
        let o = off as usize;
        if o < INPUT_CAP {
            INPUT[o] = byte as u8;
            if o + 1 > INPUT_LEN {
                INPUT_LEN = o + 1;
            }
        }
    }
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C" fn input_len(len: u32) {
    unsafe {
        INPUT_LEN = (len as usize).min(INPUT_CAP);
    }
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C" fn output_len() -> u32 {
    unsafe { OUTPUT_LEN as u32 }
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C" fn read(off: u32) -> u32 {
    unsafe {
        let o = off as usize;
        if o < OUTPUT_LEN {
            OUTPUT[o] as u32
        } else {
            0
        }
    }
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C" fn descriptor_len() -> u32 {

    descriptor_len_cached()
}

static mut DESC: [u8; 16 * 1024] = [0; 16 * 1024];
static mut DESC_LEN: usize = 0;
static mut DESC_BUILT: bool = false;

fn build_descriptor() {
    unsafe {
        if DESC_BUILT {
            return;
        }
        let mut id = 1usize;
        let mut s = 0usize;
        while s < FIELDS.len() {
            let mut f = 0usize;
            while f < FIELDS[s].len() {
                
                push_desc_u32(id as u32);
                push_desc(b'|');
                push_desc_u32((s + 1) as u32);
                push_desc(b'|');
                push_desc_slice(FIELDS[s][f].as_bytes());
                push_desc(b'\n');
                f += 1;
                id += 1;
            }
            s += 1;
        }
        DESC_LEN = desc_len_now();
        DESC_BUILT = true;
    }
}

fn push_desc(b: u8) {
    unsafe {
        if DESC_LEN < DESC.len() {
            DESC[DESC_LEN] = b;
            DESC_LEN += 1;
        }
    }
}

fn push_desc_slice(s: &[u8]) {
    let mut i = 0;
    while i < s.len() {
        push_desc(s[i]);
        i += 1;
    }
}

fn push_desc_u32(mut v: u32) {
    let mut buf = [0u8; 10];
    let mut n = 0;
    if v == 0 {
        push_desc(b'0');
        return;
    }
    while v > 0 {
        buf[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        push_desc(buf[n]);
    }
}

fn desc_len_now() -> usize {
    unsafe { DESC_LEN }
}

fn descriptor_len_cached() -> u32 {
    unsafe {
        build_descriptor();
        DESC_LEN as u32
    }
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C" fn descriptor_read(off: u32) -> u32 {
    unsafe {
        build_descriptor();
        let o = off as usize;
        if o < DESC_LEN {
            DESC[o] as u32
        } else {
            0
        }
    }
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C" fn run() -> i32 {
    unsafe {
        OUTPUT_LEN = 0;
        build_descriptor();
        let total = field_total();
        let mut present = [false; 160];
        let mut seen = 0usize;
        let mut off = 0usize;

        while off < INPUT_LEN {
            
            let mut line_end = off;
            while line_end < INPUT_LEN && INPUT[line_end] != b'\n' {
                line_end += 1;
            }
            if line_end == off {
                off = line_end + 1;
                continue;
            }
            
            let mut id: usize = 0;
            let mut p = off;
            let mut got_digit = false;
            while p < line_end && INPUT[p] != b'|' {
                let c = INPUT[p];
                if !c.is_ascii_digit() {
                    return 2;
                }
                id = id * 10 + (c - b'0') as usize;
                if id > 999 {
                    return 3;
                }
                got_digit = true;
                p += 1;
            }
            if !got_digit || p >= line_end {
                return 2;
            }
            p += 1; 
            if field_name(id).is_none() {
                return 3;
            }
            let vlen = line_end - p;
            if vlen > 2048 {
                return 4;
            }
            if !present[id] {
                present[id] = true;
                seen += 1;
            }
            off = line_end + 1;
        }

        push_slice(b"UF-REPORT-1\n");
        push_slice(b"fields_total:");
        push_u32(total as u32);
        push(b'\n');
        push_slice(b"fields_present:");
        push_u32(seen as u32);
        push(b'\n');
        
        let mut cat = 1u8;
        while cat <= FIELDS.len() as u8 {
            let mut c = 0u32;
            let mut id = 1usize;
            while id <= total {
                if present[id] && category_of(id) == Some(cat) {
                    c += 1;
                }
                id += 1;
            }
            push_slice(b"category_");
            push_u32(cat as u32);
            push(b':');
            push_u32(c);
            push(b'\n');
            cat += 1;
        }
        
        push_slice(b"missing:");
        let mut any = false;
        let mut id = 1usize;
        while id <= total {
            if !present[id] {
                if any {
                    push(b',');
                }
                push_u32(id as u32);
                any = true;
            }
            id += 1;
        }
        if !any {
            push_slice(b"none");
        }
        push(b'\n');
        0
    }
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C" fn unpack() -> i32 {
    1
}

#[cfg(test)]
mod tests {

}