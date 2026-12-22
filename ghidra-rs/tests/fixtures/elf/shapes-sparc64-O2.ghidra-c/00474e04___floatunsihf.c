
/* WARNING: Removing unreachable block (ram,0x00474e04) */
/* WARNING: Removing unreachable block (ram,0x00474e24) */
/* WARNING: Removing unreachable block (ram,0x00474e54) */

longlong __floatunsihf(ulonglong param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  uint uVar3;
  
  if ((int)param_1 == 0) {
    return 0;
  }
  uVar1 = param_1 << 0x20;
  __clzdi2();
  uVar3 = (uint)(uVar1 ^ 0x1f);
  if (uVar3 < 0xb) {
    uVar2 = param_1 << (10U - (char)(uVar1 ^ 0x1f) & 0xf) ^ 0x400;
  }
  else {
    uVar2 = 0x14 - uVar1 & 0x1f;
    if (0xf < (uVar3 & 0x3f)) {
      return 0x7c00;
    }
    uVar2 = (((param_1 & 0xffffffff) >> (sbyte)uVar2 ^ 0x800) + 1 & 0xfffe) >> 1 &
            ~(ulonglong)
             ((uint)(byte)(&_LCPI293_0)[((param_1 & -param_1) * 0x77cb531 & 0xffffffff) >> 0x1b] ==
             (uint)uVar2);
  }
  return uVar2 + (0x2e - uVar1) * 0x400;
}

