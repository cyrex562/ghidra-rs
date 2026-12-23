
compiler_rt_f80__struct_2_Abi __floatsixf(int param_1)

{
  uint uVar1;
  uint uVar2;
  compiler_rt_f80__struct_2_Abi cVar3;
  
  if (param_1 == 0) {
    return (compiler_rt_f80__struct_2_Abi)ZEXT816(0);
  }
  uVar1 = -param_1;
  if (-1 < param_1) {
    uVar1 = param_1;
  }
  uVar2 = (uint)LZCOUNT(uVar1) | 0x20;
  cVar3.mantissa = (ulonglong)uVar1 << uVar2 | 0x8000000000000000;
  cVar3._8_8_ = (ulonglong)
                (((uint)LZCOUNT(uVar1) ^ 0x1f) + 0x3fff + ((uVar1 >> 1) >> (uVar2 ^ 0x3f)) |
                ((uint)param_1 >> 0x1f) << 0xf) & 0xffff;
  return cVar3;
}

