
/* WARNING: Removing unreachable block (ram,0x0027a00c) */
/* WARNING: Removing unreachable block (ram,0x0027a0b4) */
/* WARNING: Removing unreachable block (ram,0x0027a068) */

ulonglong __fixsfti(uint param_1)

{
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  
  uVar1 = param_1 >> 0x17;
  uVar4 = uVar1 & 0xff;
  uVar3 = 0;
  if (0x7e < uVar4) {
    if (uVar4 - 0xfe < 0xffffff81) {
      return (longlong)((int)param_1 >> 0x1f) ^ 0x7fffffffffffffff;
    }
    uVar3 = (ulonglong)param_1 & 0xffffffff007fffff | 0x800000;
    if (uVar4 < 0x96) {
      uVar2 = 0;
      uVar3 = uVar3 >> (0x16U - (char)uVar1 & 0x1f) & 0xffffffff;
    }
    else {
      uVar2 = 0;
      __ashlti3(0,uVar3,uVar1 + 0x6a & 0x7f);
    }
    uVar3 = -(uVar2 + (uVar3 != 0));
    if (-1 < (int)param_1) {
      uVar3 = uVar2;
    }
  }
  return uVar3;
}

