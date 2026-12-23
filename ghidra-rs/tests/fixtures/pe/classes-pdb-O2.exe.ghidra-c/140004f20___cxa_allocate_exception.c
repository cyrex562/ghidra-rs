
void * __cdecl __cxa_allocate_exception(ulong64 param_1)

{
  uchar *puVar1;
  ulonglong uVar2;
  
  uVar2 = param_1 + 0xaf & 0xfffffffffffffff0;
  puVar1 = __cxxabiv1::__aligned_malloc_with_fallback(uVar2);
  if (puVar1 == (uchar *)0x0) {
                    /* WARNING: Subroutine does not return */
    std::terminate();
  }
  fastMemset(puVar1,0,uVar2);
  return puVar1 + 0xa0;
}

