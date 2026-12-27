//! Windows-only platform services for WinAuth.
//!
//! * **DPAPI** (`CryptProtectData` / `CryptUnprotectData`) — ties data to the
//!   current Windows user profile, with an application entropy string.
//! * **Credential Manager** — stores the DPAPI-protected vault key as a
//!   generic credential so the vault can be unlocked by Windows itself.
//! * **System preferences** — light/dark app theme
//!   (`HKCU\...\Themes\Personalize\AppsUseLightTheme`) and the client-area
//!   animation switch (`SPI_GETCLIENTAREAANIMATION`).
//!
//! On non-Windows targets every function degrades gracefully (errors /
//! defaults) so the workspace still type-checks everywhere; WinAuth only
//! ships on Windows.

#[derive(Debug, thiserror::Error)]
pub enum WindowsError {
    #[error("Windows API call failed (Win32 error {code})")]
    Api { code: u32 },
    #[error("this feature is only available on Windows")]
    UnsupportedPlatform,
}

pub type WindowsResult<T> = Result<T, WindowsError>;

#[cfg(windows)]
mod platform {
    use std::ffi::c_void;

    use windows_sys::Win32::Foundation::{GetLastError, LocalFree, FILETIME};
    use windows_sys::Win32::Security::Credentials::{
        CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE,
        CRED_TYPE_GENERIC,
    };
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY_CURRENT_USER, KEY_READ, REG_DWORD,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SystemParametersInfoW, SPI_GETCLIENTAREAANIMATION,
    };

    use super::{WindowsError, WindowsResult};

    fn last_error() -> WindowsError {
        WindowsError::Api {
            code: unsafe { GetLastError() },
        }
    }

    fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: if data.is_empty() {
                std::ptr::null_mut()
            } else {
                // SAFETY: the caller keeps `data` alive for the call.
                data.as_ptr() as *mut u8
            },
        }
    }

    fn copy_and_free(out: &CRYPT_INTEGER_BLOB) -> Vec<u8> {
        let data = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
        unsafe {
            LocalFree(out.pbData as *mut c_void);
        }
        data
    }

    pub fn dpapi_protect(data: &[u8], entropy: &[u8]) -> WindowsResult<Vec<u8>> {
        let input = blob(data);
        let entropy_blob = blob(entropy);
        let entropy_ptr: *const CRYPT_INTEGER_BLOB = if entropy.is_empty() {
            std::ptr::null()
        } else {
            &entropy_blob
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &input,
                std::ptr::null(),
                entropy_ptr,
                std::ptr::null_mut(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        Ok(copy_and_free(&output))
    }

    pub fn dpapi_unprotect(data: &[u8], entropy: &[u8]) -> WindowsResult<Vec<u8>> {
        let input = blob(data);
        let entropy_blob = blob(entropy);
        let entropy_ptr: *const CRYPT_INTEGER_BLOB = if entropy.is_empty() {
            std::ptr::null()
        } else {
            &entropy_blob
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let mut description: windows_sys::core::PWSTR = std::ptr::null_mut();
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                &mut description,
                entropy_ptr,
                std::ptr::null_mut(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if !description.is_null() {
            unsafe {
                LocalFree(description as *mut c_void);
            }
        }
        if ok == 0 {
            return Err(last_error());
        }
        Ok(copy_and_free(&output))
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn credential_set(target: &str, user_name: &str, blob_data: &[u8]) -> WindowsResult<()> {
        let target_wide = wide(target);
        let user_wide = wide(user_name);
        let mut blob_copy = blob_data.to_vec();
        let credential = CREDENTIALW {
            Flags: 0,
            Type: CRED_TYPE_GENERIC,
            TargetName: target_wide.as_ptr() as windows_sys::core::PWSTR,
            Comment: std::ptr::null_mut(),
            LastWritten: FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            },
            CredentialBlobSize: blob_copy.len() as u32,
            CredentialBlob: blob_copy.as_mut_ptr(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            AttributeCount: 0,
            Attributes: std::ptr::null_mut(),
            TargetAlias: std::ptr::null_mut(),
            UserName: user_wide.as_ptr() as windows_sys::core::PWSTR,
        };
        let ok = unsafe { CredWriteW(&credential, 0) };
        if ok == 0 {
            return Err(last_error());
        }
        Ok(())
    }

    pub fn credential_get(target: &str) -> WindowsResult<Option<Vec<u8>>> {
        let target_wide = wide(target);
        let mut credential: *mut CREDENTIALW = std::ptr::null_mut();
        let ok = unsafe { CredReadW(target_wide.as_ptr(), CRED_TYPE_GENERIC, 0, &mut credential) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            // ERROR_NOT_FOUND (1168): simply not enrolled.
            if code == 1168 {
                return Ok(None);
            }
            return Err(WindowsError::Api { code });
        }
        let result = unsafe {
            let cred = &*credential;
            std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize)
                .to_vec()
        };
        unsafe {
            CredFree(credential as *const c_void);
        }
        Ok(Some(result))
    }

    pub fn credential_delete(target: &str) -> WindowsResult<()> {
        let target_wide = wide(target);
        let ok = unsafe { CredDeleteW(target_wide.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code == 1168 {
                return Ok(());
            }
            return Err(WindowsError::Api { code });
        }
        Ok(())
    }

    pub fn system_uses_dark_theme() -> Option<bool> {
        let path = wide("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize");
        let value_name = wide("AppsUseLightTheme");
        let mut key: windows_sys::Win32::System::Registry::HKEY = std::ptr::null_mut();
        let status =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, KEY_READ, &mut key) };
        if status != 0 {
            return None;
        }
        let mut value_type: u32 = 0;
        let mut data: u32 = 1;
        let mut data_len = std::mem::size_of::<u32>() as u32;
        let status = unsafe {
            RegQueryValueExW(
                key,
                value_name.as_ptr(),
                std::ptr::null_mut(),
                &mut value_type,
                &mut data as *mut u32 as *mut u8,
                &mut data_len,
            )
        };
        unsafe {
            RegCloseKey(key);
        }
        if status != 0 || value_type != REG_DWORD {
            return None;
        }
        Some(data == 0)
    }

    pub fn animations_enabled() -> bool {
        let mut enabled: u32 = 1;
        let ok = unsafe {
            SystemParametersInfoW(
                SPI_GETCLIENTAREAANIMATION,
                0,
                &mut enabled as *mut u32 as *mut c_void,
                0,
            )
        };
        ok != 0 && enabled != 0
    }
}

/// Protect `data` with DPAPI for the current Windows user.
/// `entropy` is an application-defined secondary secret.
pub fn dpapi_protect(data: &[u8], entropy: &[u8]) -> WindowsResult<Vec<u8>> {
    #[cfg(windows)]
    {
        platform::dpapi_protect(data, entropy)
    }
    #[cfg(not(windows))]
    {
        let _ = (data, entropy);
        Err(WindowsError::UnsupportedPlatform)
    }
}

/// Reverse [`dpapi_protect`] (same user, same entropy required).
pub fn dpapi_unprotect(data: &[u8], entropy: &[u8]) -> WindowsResult<Vec<u8>> {
    #[cfg(windows)]
    {
        platform::dpapi_unprotect(data, entropy)
    }
    #[cfg(not(windows))]
    {
        let _ = (data, entropy);
        Err(WindowsError::UnsupportedPlatform)
    }
}

/// Store `blob` in Credential Manager as a generic credential for `target`.
pub fn credential_set(target: &str, user_name: &str, blob: &[u8]) -> WindowsResult<()> {
    #[cfg(windows)]
    {
        platform::credential_set(target, user_name, blob)
    }
    #[cfg(not(windows))]
    {
        let _ = (target, user_name, blob);
        Err(WindowsError::UnsupportedPlatform)
    }
}

/// Read a generic credential blob, or `None` if absent.
pub fn credential_get(target: &str) -> WindowsResult<Option<Vec<u8>>> {
    #[cfg(windows)]
    {
        platform::credential_get(target)
    }
    #[cfg(not(windows))]
    {
        let _ = target;
        Err(WindowsError::UnsupportedPlatform)
    }
}

/// Delete a generic credential (no error if already absent).
pub fn credential_delete(target: &str) -> WindowsResult<()> {
    #[cfg(windows)]
    {
        platform::credential_delete(target)
    }
    #[cfg(not(windows))]
    {
        let _ = target;
        Err(WindowsError::UnsupportedPlatform)
    }
}

/// Whether Windows is currently using a dark app theme, if detectable.
pub fn system_uses_dark_theme() -> Option<bool> {
    #[cfg(windows)]
    {
        platform::system_uses_dark_theme()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Whether the user has client-area animations enabled in Windows settings.
pub fn animations_enabled() -> bool {
    #[cfg(windows)]
    {
        platform::animations_enabled()
    }
    #[cfg(not(windows))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn animations_preference_readable() {
        // Just exercises the FFI path; the value itself is user-dependent.
        let _ = animations_enabled();
        let _ = system_uses_dark_theme();
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_round_trip() {
        let entropy = b"WinAuth test entropy v1";
        let protected = dpapi_protect(b"vault key material", entropy).unwrap();
        assert_ne!(protected, b"vault key material");
        let recovered = dpapi_unprotect(&protected, entropy).unwrap();
        assert_eq!(recovered, b"vault key material");
        assert!(dpapi_unprotect(&protected, b"other entropy").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn credential_round_trip() {
        let target = "WinAuth/WinauthWindowsTest";
        credential_set(target, "winauth-test", b"blob-bytes").unwrap();
        assert_eq!(
            credential_get(target).unwrap().as_deref(),
            Some(b"blob-bytes".as_slice())
        );
        credential_delete(target).unwrap();
        assert_eq!(credential_get(target).unwrap(), None);
    }
}
