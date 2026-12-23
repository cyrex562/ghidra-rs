
__cxa_eh_globals * __cdecl __cxa_get_globals_fast(void)

{
  return (__cxa_eh_globals *)
         (*(longlong *)((longlong)ThreadLocalStoragePointer + (ulonglong)_tls_index * 8) + 8);
}

