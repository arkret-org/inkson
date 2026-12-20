# Mobile secret bridge

Install one [HostSecretBridge](../src/secure_key_store/host_bridge.rs) before selecting the default store. Without it, Android and iOS reject secret operations. The mobile host supplies the JNI or Keychain implementation.

Use byte arrays for values and compare-exchange operands. Preserve absence separately from empty bytes. Wrap storage with an Android Keystore key or use iOS Keychain access control. Keep the service and key namespaces distinct. Serialize committed reads, writes, deletions and compare-exchange across processes with a native transaction or OS lock.

Implement ensure_unlocked with the platform authentication session. Coalesce concurrent prompts and recheck access in the native operation. Expire sessions on lock or backgrounding. A failed or cancelled prompt must return an error and must never write the value. Deletion must remain possible after enrollment changes.
