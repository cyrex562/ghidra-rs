
compiler_rt_f80__struct_2_Abi __floatunsixf(uint param_1)

{
  uint uVar1;
  compiler_rt_f80__struct_2_Abi cVar2;
  
  if (param_1 == 0) {
    return (compiler_rt_f80__struct_2_Abi)ZEXT816(0);
  }
  uVar1 = (uint)LZCOUNT(param_1) | 0x20;
  cVar2.mantissa = (ulonglong)param_1 << uVar1 | 0x8000000000000000;
  cVar2._8_8_ = (ulonglong)
                (((uint)LZCOUNT(param_1) ^ 0x1f) + 0x3fff + ((param_1 >> 1) >> (uVar1 ^ 0x3f))) &
                0xffff;
  return cVar2;
}

