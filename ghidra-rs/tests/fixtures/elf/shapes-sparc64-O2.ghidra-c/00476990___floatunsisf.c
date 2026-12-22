
/* WARNING: Removing unreachable block (ram,0x00476990) */
/* WARNING: Removing unreachable block (ram,0x004769b0) */
/* WARNING: Removing unreachable block (ram,0x004769e8) */

ulonglong __floatunsisf(ulonglong param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  if ((int)param_1 == 0) {
    fzeros();
    return param_1;
  }
  uVar1 = 0;
  __clzdi2();
  uVar2 = uVar1 ^ 0x1f;
  if ((uint)uVar2 < 0x18) {
    uVar1 = param_1 << (0x17U - (char)uVar2 & 0x1f) ^ 0x800000;
  }
  else {
    uVar1 = 7 - uVar1 & 0x1f;
    uVar1 = (((param_1 & 0xffffffff) >> (sbyte)uVar1 ^ 0x1000000) + 1 & 0xffffffff) >> 1 &
            ~(ulonglong)
             ((uint)(byte)(&_LCPI309_0)[((param_1 & -param_1) * 0x77cb531 & 0xffffffff) >> 0x1b] ==
             (uint)uVar1);
  }
  return (uVar2 & 0x3f) * 0x800000 + uVar1 + 0x3f800000;
}

