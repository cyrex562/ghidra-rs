
/* WARNING: Removing unreachable block (ram,0x00476eec) */
/* WARNING: Removing unreachable block (ram,0x00476f08) */
/* WARNING: Removing unreachable block (ram,0x00476f38) */

longlong __floatundihf(ulonglong param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  uint uVar3;
  
  if (param_1 == 0) {
    return 0;
  }
  uVar1 = param_1;
  __clzdi2();
  uVar3 = (uint)(uVar1 ^ 0x3f);
  if (uVar3 < 0xb) {
    uVar2 = param_1 << (10U - (char)(uVar1 ^ 0x3f) & 0xf) ^ 0x400;
  }
  else {
    uVar2 = 0x34 - uVar1 & 0x3f;
    if (0xf < (uVar3 & 0x7f)) {
      return 0x7c00;
    }
    uVar2 = ((param_1 >> (sbyte)uVar2 ^ 0x800) + 1 & 0xfffe) >> 1 &
            ~(ulonglong)
             ((byte)(&_LCPI312_0)[(param_1 & -param_1) * 0x218a392cd3d5dbf >> 0x3a] == uVar2);
  }
  return uVar2 + (0x4e - uVar1) * 0x400;
}

