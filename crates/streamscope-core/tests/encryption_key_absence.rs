//! A missing `ENCRYPTION_KEY` is never cached: a reader before the variable is
//! set (a test, in a binary whose other tests set it) must not leave every
//! later reader without the key. Its own binary, one test: the cache is
//! process-wide.

#[test]
fn an_absent_key_is_not_remembered_and_a_found_one_is() {
    // SAFETY: this binary's only test; nothing else reads the environment.
    unsafe {
        std::env::remove_var("ENCRYPTION_KEY");
    }
    assert!(streamscope_core::crypto::get_encryption_key().is_none());
    // SAFETY: as above.
    unsafe {
        std::env::set_var("ENCRYPTION_KEY", "a-test-secret-long-enough-to-derive");
    }
    let key = streamscope_core::crypto::get_encryption_key().expect("the key once it is set");
    // Cached once found: a later change of the variable does not move it.
    // SAFETY: as above.
    unsafe {
        std::env::set_var("ENCRYPTION_KEY", "another-secret-long-enough-to-derive");
    }
    assert_eq!(streamscope_core::crypto::get_encryption_key(), Some(key));
}
