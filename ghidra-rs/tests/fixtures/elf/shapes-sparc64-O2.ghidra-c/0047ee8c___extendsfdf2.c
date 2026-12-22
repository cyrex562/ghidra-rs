
/* WARNING: Removing unreachable block (ram,0x0047ee8c) */
/* WARNING: Removing unreachable block (ram,0x0047ef2c) */

ulonglong __extendsfdf2(uint param_1)

{
  uint uVar1;
  longlong lVar2;
  ulonglong uVar3;
  
  uVar3 = (ulonglong)param_1 & 0xffffffff7fffffff;
  uVar1 = (uint)uVar3;
  if (uVar1 - 0x800000 < 0x7f000000) {
    uVar3 = uVar3 * 0x20000000 + 0x3800000000000000;
  }
  else if (uVar1 < 0x7f800000) {
    if (uVar1 == 0) {
      uVar3 = 0;
    }
    else {
      lVar2 = 0;
      __clzdi2();
      uVar3 = 0x381 - (lVar2 + 0x38U & 0x3f) << 0x34 |
              uVar3 << ((char)lVar2 + 0x15U & 0x3f) ^ 0x10000000000000;
    }
  }
  else {
    uVar3 = uVar3 << 0x1d | 0x7ff0000000000000;
  }
  return uVar3 | ((ulonglong)param_1 & 0x80000000) << 0x20;
}

