/// Called from C with `len` taken from the network packet header.
#[no_mangle]
pub extern "C" fn copy_packet(src: *const u8, len: usize) -> u8 {
    let mut buf = [0u8; 64];
    unsafe { std::ptr::copy_nonoverlapping(src, buf.as_mut_ptr(), len) };
    buf[0]
}
