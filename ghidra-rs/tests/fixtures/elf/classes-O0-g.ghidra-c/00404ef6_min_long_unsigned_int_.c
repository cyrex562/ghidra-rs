
/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* DWARF original name: min<long unsigned int> */

ulong * std::min<long_unsigned_int>(ulong *__a,ulong *__b)

{
  ulong *__b_local;
  ulong *__a_local;
  
  if (*__a <= *__b) {
    __b = __a;
  }
  return __b;
}

