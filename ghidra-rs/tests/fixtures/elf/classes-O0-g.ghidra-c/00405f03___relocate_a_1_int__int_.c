
/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* DWARF original name: __relocate_a_1<int, int> */

__enable_if_t
std::__relocate_a_1<int,_int>(int *__first,int *__last,int *__result,allocator<int> *__alloc)

{
  long lVar1;
  allocator<int> *__alloc_local;
  int *__result_local;
  int *__last_local;
  int *__first_local;
  ptrdiff_t __count;
  
  lVar1 = (long)__last - (long)__first >> 2;
  if (0 < lVar1) {
    memcpy(__result,__first,lVar1 * 4);
  }
  return __result + lVar1;
}

