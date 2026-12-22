
/* WARNING: Removing unreachable block (ram,0x0027857c) */
/* WARNING: Removing unreachable block (ram,0x00278608) */
/* WARNING: Removing unreachable block (ram,0x002785f0) */

undefined8 __fixunshfti(ulonglong param_1)

{
  undefined8 uVar1;
  ulonglong uVar2;
  uint uVar3;
  
  uVar1 = 0;
  if (-1 < (int)(param_1 << 0x10) >> 0x10) {
    uVar2 = (param_1 & 0xfc00) >> 10;
    uVar3 = (uint)uVar2 & 0x1f;
    if ((0xe < uVar3) && (uVar1 = 0xffffffffffffffff, uVar3 != 0x1f)) {
      if (uVar3 < 0x19) {
        return 0;
      }
      uVar1 = 0;
      __ashlti3(0,param_1 & 0x3ff | 0x400,uVar2 + 0x67 & 0x7f);
    }
  }
  return uVar1;
}

