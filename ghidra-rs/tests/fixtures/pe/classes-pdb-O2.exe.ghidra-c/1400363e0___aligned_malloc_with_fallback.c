
void * __cdecl __cxxabiv1::__aligned_malloc_with_fallback(ulong64 param_1)

{
  void *pvVar1;
  
  pvVar1 = _aligned_malloc(param_1,0x10);
  if (pvVar1 == (void *)0x0) {
    pvVar1 = ::`anonymous_namespace'::fallback_malloc(param_1);
    return pvVar1;
  }
  return pvVar1;
}

