
void * __cdecl __cxxabiv1::__calloc_with_fallback(ulong64 param_1,ulong64 param_2)

{
  void *pvVar1;
  uchar *puVar2;
  
  pvVar1 = calloc(param_1,param_2);
  if (pvVar1 == (void *)0x0) {
    puVar2 = ::`anonymous_namespace'::fallback_malloc(param_2 * param_1);
    if (puVar2 != (uchar *)0x0) {
      puVar2 = fastMemset(puVar2,0,param_2 * param_1);
      return puVar2;
    }
    pvVar1 = (void *)0x0;
  }
  return pvVar1;
}

