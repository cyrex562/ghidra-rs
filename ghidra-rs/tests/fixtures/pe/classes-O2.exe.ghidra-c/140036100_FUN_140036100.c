
longlong FUN_140036100(void)

{
  return *(longlong *)((longlong)ThreadLocalStoragePointer + (ulonglong)_tls_index * 8) + 8;
}

