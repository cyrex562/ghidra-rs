
/* WARNING: Removing unreachable block (ram,0x00274140) */
/* WARNING: Removing unreachable block (ram,0x00274174) */
/* WARNING: Removing unreachable block (ram,0x002741a4) */

ulonglong __floatsihf(ulonglong param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  uint uVar5;
  
  if ((int)param_1 == 0) {
    return 0;
  }
  uVar3 = (ulonglong)((int)param_1 >> 0x1f);
  uVar4 = (param_1 ^ uVar3) - uVar3;
  uVar1 = uVar4 << 0x20;
  __clzdi2();
  uVar5 = (uint)(uVar1 ^ 0x1f);
  if (uVar5 < 0xb) {
    uVar4 = uVar4 << (10U - (char)(uVar1 ^ 0x1f) & 0xf) ^ 0x400;
  }
  else {
    uVar2 = 0x14 - uVar1 & 0x1f;
    if (0xf < (uVar5 & 0x3f)) {
      return uVar3 & 0xffff8000 | 0x7c00;
    }
    uVar4 = (((uVar4 & 0xffffffff) >> (sbyte)uVar2 ^ 0x800) + 1 & 0xfffe) >> 1 &
            ~(ulonglong)
             ((uint)(byte)(&_LCPI313_0)[((param_1 & -param_1) * 0x77cb531 & 0xffffffff) >> 0x1b] ==
             (uint)uVar2);
  }
  return uVar4 + (0x2e - uVar1) * 0x400 | uVar3 & 0xffff8000;
}

