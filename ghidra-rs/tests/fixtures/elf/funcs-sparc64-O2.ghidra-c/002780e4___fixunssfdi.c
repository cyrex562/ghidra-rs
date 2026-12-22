
/* WARNING: Removing unreachable block (ram,0x002780e4) */
/* WARNING: Removing unreachable block (ram,0x00278154) */
/* WARNING: Removing unreachable block (ram,0x0027816c) */
/* WARNING: Removing unreachable block (ram,0x00278120) */

ulonglong __fixunssfdi(uint param_1)

{
  char cVar1;
  ulonglong uVar2;
  uint uVar3;
  
  uVar2 = 0;
  if (-1 < (int)param_1) {
    uVar3 = param_1 >> 0x17 & 0xff;
    if (0x7e < uVar3) {
      if (uVar3 - 0xbf < 0xffffffc0) {
        return 0xffffffffffffffff;
      }
      uVar2 = (ulonglong)param_1 & 0xffffffff007fffff | 0x800000;
      cVar1 = (char)(param_1 >> 0x17);
      if (uVar3 < 0x96) {
        return uVar2 >> (0x16U - cVar1 & 0x1f) & 0xffffffff;
      }
      uVar2 = uVar2 << (cVar1 + 0x2aU & 0x3f);
    }
  }
  return uVar2;
}

