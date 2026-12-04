
longlong FUN_140038b50(void)

{
  return *(longlong *)((longlong)ThreadLocalStoragePointer + (ulonglong)_tls_index * 8) + 8;
}

