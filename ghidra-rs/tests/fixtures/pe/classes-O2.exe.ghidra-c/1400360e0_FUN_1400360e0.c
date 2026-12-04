
longlong FUN_1400360e0(void)

{
  return *(longlong *)((longlong)ThreadLocalStoragePointer + (ulonglong)_tls_index * 8) + 8;
}

