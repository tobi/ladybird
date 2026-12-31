/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

//! The C ABI for in-process `socks5h+ssh://` / `socks5+ssh://` proxy tunnel management.

use std::ffi::c_void;

use crate::ffi_bytes::{FfiBytes, OnBytes};
use crate::rust_panic::abort_on_panic;
use crate::ssh_proxy;

/// Returns whether `url` uses the `socks5h+ssh://` or `socks5+ssh://` scheme.
///
/// # Safety
/// `url` must lend valid UTF-8/byte storage for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn webview_ssh_proxy_is_ssh_url(url: FfiBytes) -> bool {
    abort_on_panic(|| {
        // SAFETY: The caller passes a valid byte slice for this call.
        let url = unsafe { url.to_string_lossy() };
        ssh_proxy::is_ssh_proxy_url(&url)
    })
}

/// Ensures an in-process SSH SOCKS5 tunnel is running for `url` (`socks5h+ssh://...` or `socks5+ssh://...`).
///
/// On success, calls `on_resolved` with `socks5h://127.0.0.1:<port>` (or `socks5://127.0.0.1:<port>`) and returns true.
/// On failure, calls `on_error` with a human-readable diagnostic and returns false.
///
/// # Safety
/// `url` must lend valid bytes and `on_resolved`/`on_error` must accept `context`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn webview_ssh_proxy_resolve_url(
    url: FfiBytes,
    context: *mut c_void,
    on_resolved: OnBytes,
    on_error: OnBytes,
) -> bool {
    abort_on_panic(|| {
        // SAFETY: The caller passes a valid byte slice for this call.
        let url = unsafe { url.to_string_lossy() };
        match ssh_proxy::resolve_ssh_proxy_url(&url) {
            Ok(resolved) => {
                // SAFETY: The caller supplies a valid callback and context.
                unsafe { on_resolved(context, FfiBytes::from_slice(resolved.as_bytes())) };
                true
            }
            Err(error) => {
                // SAFETY: The caller supplies a valid callback and context.
                unsafe { on_error(context, FfiBytes::from_slice(error.as_bytes())) };
                false
            }
        }
    })
}

/// Stops any active in-process SSH tunnels not referenced in `active_urls[0..count]`.
///
/// # Safety
/// `active_urls` must point to `count` valid `FfiBytes` entries (or `count == 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn webview_ssh_proxy_retain_only(active_urls: *const FfiBytes, count: usize) {
    abort_on_panic(|| {
        // SAFETY: The caller supplies `count` valid `FfiBytes` entries (or `count == 0`).
        let entries = unsafe { ak::slice_from_raw_parts(active_urls, count) };
        let owned: Vec<String> = entries
            .iter()
            // SAFETY: Each entry is valid for the duration of this call.
            .map(|entry| unsafe { entry.to_string_lossy() })
            .collect();
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        ssh_proxy::retain_only_ssh_tunnels(&refs);
    });
}

/// Stops all active in-process SSH tunnels.
#[unsafe(no_mangle)]
pub extern "C" fn webview_ssh_proxy_stop_all() {
    abort_on_panic(ssh_proxy::stop_all_ssh_tunnels);
}
