
/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* DWARF original name: max<long unsigned int> */

ulong * std::max<long_unsigned_int>(ulong *__a,ulong *__b)

{
  ulong *__b_local;
  ulong *__a_local;
  
  if (*__b <= *__a) {
    __b = __a;
  }
  return __b;
}

