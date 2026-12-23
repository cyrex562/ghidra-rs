
/* DWARF original name: __to_chars_len<unsigned int> */

uint std::__detail::__to_chars_len<unsigned_int>(uint __value,int __base)

{
  uint uVar1;
  uint uVar2;
  int __base_local;
  uint __value_local;
  uint __n;
  uint __b2;
  uint __b3;
  ulong __b4;
  
  __n = 1;
  uVar1 = __base * __base * __base;
  uVar2 = __base * uVar1;
  __value_local = __value;
  while( true ) {
    if (__value_local < (uint)__base) {
      return __n;
    }
    if (__value_local < (uint)(__base * __base)) {
      return __n + 1;
    }
    if (__value_local < uVar1) {
      return __n + 2;
    }
    if (__value_local < uVar2) break;
    __value_local = __value_local / uVar2;
    __n = __n + 4;
  }
  return __n + 3;
}

