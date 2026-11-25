//! Hand-written declarations for the libfido2 1.17 calls this crate uses, checked against
//! `/usr/include/fido.h`, `fido/err.h` and `fido/types.h`.

use std::ffi::{c_char, c_int, c_uchar};
use std::marker::{PhantomData, PhantomPinned};

/// Opaque `fido_dev_t`.
#[repr(C)]
pub(crate) struct FidoDev {
    _data: [u8; 0],
    _marker: PhantomData<(*mut u8, PhantomPinned)>,
}

/// Opaque `fido_dev_info_t`.
#[repr(C)]
pub(crate) struct FidoDevInfo {
    _data: [u8; 0],
    _marker: PhantomData<(*mut u8, PhantomPinned)>,
}

/// Opaque `fido_assert_t`.
#[repr(C)]
pub(crate) struct FidoAssert {
    _data: [u8; 0],
    _marker: PhantomData<(*mut u8, PhantomPinned)>,
}

/// Opaque `fido_credman_metadata_t`.
#[repr(C)]
pub(crate) struct FidoCredmanMetadata {
    _data: [u8; 0],
    _marker: PhantomData<(*mut u8, PhantomPinned)>,
}

/// Opaque `fido_cbor_info_t`.
#[repr(C)]
pub(crate) struct FidoCborInfo {
    _data: [u8; 0],
    _marker: PhantomData<(*mut u8, PhantomPinned)>,
}

/// `fido_opt_t`, a C enum, so passed as `int`.
pub(crate) type FidoOpt = c_int;
pub(crate) const FIDO_OPT_OMIT: FidoOpt = 0;
pub(crate) const FIDO_OPT_FALSE: FidoOpt = 1;
pub(crate) const FIDO_OPT_TRUE: FidoOpt = 2;

pub(crate) const FIDO_OK: c_int = 0x00;
pub(crate) const FIDO_ERR_TIMEOUT: c_int = 0x05;
pub(crate) const FIDO_ERR_NOT_ALLOWED: c_int = 0x30;
pub(crate) const FIDO_ERR_PIN_AUTH_INVALID: c_int = 0x33;
pub(crate) const FIDO_ERR_UNAUTHORIZED_PERM: c_int = 0x40;
pub(crate) const FIDO_ERR_TX: c_int = -1;
pub(crate) const FIDO_ERR_RX: c_int = -2;
pub(crate) const FIDO_ERR_RX_NOT_CBOR: c_int = -3;
pub(crate) const FIDO_ERR_RX_INVALID_CBOR: c_int = -4;
pub(crate) const FIDO_ERR_INVALID_COMMAND: c_int = 0x01;
pub(crate) const FIDO_ERR_UNSUPPORTED_OPTION: c_int = 0x2b;
pub(crate) const FIDO_ERR_KEEPALIVE_CANCEL: c_int = 0x2d;
pub(crate) const FIDO_ERR_NO_CREDENTIALS: c_int = 0x2e;
pub(crate) const FIDO_ERR_USER_ACTION_TIMEOUT: c_int = 0x2f;
pub(crate) const FIDO_ERR_PIN_INVALID: c_int = 0x31;
pub(crate) const FIDO_ERR_PIN_BLOCKED: c_int = 0x32;
pub(crate) const FIDO_ERR_PIN_AUTH_BLOCKED: c_int = 0x34;
pub(crate) const FIDO_ERR_PIN_NOT_SET: c_int = 0x35;
pub(crate) const FIDO_ERR_PIN_REQUIRED: c_int = 0x36;
pub(crate) const FIDO_ERR_ACTION_TIMEOUT: c_int = 0x3a;
pub(crate) const FIDO_ERR_INVALID_ARGUMENT: c_int = -7;
pub(crate) const FIDO_ERR_INTERNAL: c_int = -9;

#[link(name = "fido2")]
unsafe extern "C" {
    pub(crate) fn fido_init(flags: c_int);

    pub(crate) fn fido_dev_info_new(n: usize) -> *mut FidoDevInfo;
    pub(crate) fn fido_dev_info_manifest(
        devlist: *mut FidoDevInfo,
        ilen: usize,
        olen: *mut usize,
    ) -> c_int;
    pub(crate) fn fido_dev_info_ptr(devlist: *const FidoDevInfo, i: usize) -> *const FidoDevInfo;
    pub(crate) fn fido_dev_info_path(di: *const FidoDevInfo) -> *const c_char;
    pub(crate) fn fido_dev_info_free(devlist: *mut *mut FidoDevInfo, n: usize);

    pub(crate) fn fido_dev_new() -> *mut FidoDev;
    pub(crate) fn fido_dev_open(dev: *mut FidoDev, path: *const c_char) -> c_int;
    pub(crate) fn fido_dev_close(dev: *mut FidoDev) -> c_int;
    pub(crate) fn fido_dev_free(dev: *mut *mut FidoDev);
    pub(crate) fn fido_dev_cancel(dev: *mut FidoDev) -> c_int;
    pub(crate) fn fido_dev_set_timeout(dev: *mut FidoDev, ms: c_int) -> c_int;
    pub(crate) fn fido_dev_get_retry_count(dev: *mut FidoDev, retries: *mut c_int) -> c_int;
    pub(crate) fn fido_dev_get_assert(
        dev: *mut FidoDev,
        assert: *mut FidoAssert,
        pin: *const c_char,
    ) -> c_int;

    pub(crate) fn fido_assert_new() -> *mut FidoAssert;
    pub(crate) fn fido_assert_free(assert: *mut *mut FidoAssert);
    pub(crate) fn fido_assert_set_rp(assert: *mut FidoAssert, id: *const c_char) -> c_int;
    pub(crate) fn fido_assert_set_clientdata_hash(
        assert: *mut FidoAssert,
        hash: *const c_uchar,
        len: usize,
    ) -> c_int;
    pub(crate) fn fido_assert_allow_cred(
        assert: *mut FidoAssert,
        id: *const c_uchar,
        len: usize,
    ) -> c_int;
    pub(crate) fn fido_assert_set_up(assert: *mut FidoAssert, up: FidoOpt) -> c_int;
    pub(crate) fn fido_assert_set_uv(assert: *mut FidoAssert, uv: FidoOpt) -> c_int;
    pub(crate) fn fido_assert_sig_ptr(assert: *const FidoAssert, idx: usize) -> *const c_uchar;
    pub(crate) fn fido_assert_sig_len(assert: *const FidoAssert, idx: usize) -> usize;
    pub(crate) fn fido_assert_flags(assert: *const FidoAssert, idx: usize) -> u8;
    pub(crate) fn fido_assert_sigcount(assert: *const FidoAssert, idx: usize) -> u32;

    pub(crate) fn fido_credman_metadata_new() -> *mut FidoCredmanMetadata;
    pub(crate) fn fido_credman_metadata_free(metadata: *mut *mut FidoCredmanMetadata);
    pub(crate) fn fido_credman_get_dev_metadata(
        dev: *mut FidoDev,
        metadata: *mut FidoCredmanMetadata,
        pin: *const c_char,
    ) -> c_int;

    pub(crate) fn fido_cbor_info_new() -> *mut FidoCborInfo;
    pub(crate) fn fido_cbor_info_free(info: *mut *mut FidoCborInfo);
    pub(crate) fn fido_dev_get_cbor_info(dev: *mut FidoDev, info: *mut FidoCborInfo) -> c_int;
    pub(crate) fn fido_cbor_info_options_len(info: *const FidoCborInfo) -> usize;
    pub(crate) fn fido_cbor_info_options_name_ptr(info: *const FidoCborInfo) -> *mut *mut c_char;
    pub(crate) fn fido_cbor_info_options_value_ptr(info: *const FidoCborInfo) -> *const bool;
}
