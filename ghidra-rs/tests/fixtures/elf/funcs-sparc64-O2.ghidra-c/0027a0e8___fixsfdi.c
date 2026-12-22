
/* WARNING: Removing unreachable block (ram,0x0027a0e8) */
/* WARNING: Removing unreachable block (ram,0x0027a190) */
/* WARNING: Removing unreachable block (ram,0x0027a13c) */

ulonglong __fixsfdi(uint param_1)

{
  char cVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  
  uVar4 = param_1 >> 0x17 & 0xff;
  uVar3 = 0;
  if (0x7e < uVar4) {
    if (uVar4 - 0xbe < 0xffffffc1) {
      return (longlong)((int)param_1 >> 0x1f) ^ 0x7fffffffffffffff;
    }
    uVar2 = (ulonglong)param_1 & 0xffffffff007fffff | 0x800000;
    cVar1 = (char)(param_1 >> 0x17);
    if (uVar4 < 0x96) {
      uVar2 = uVar2 >> (0x16U - cVar1 & 0x1f) & 0xffffffff;
    }
    else {
      uVar2 = uVar2 << (cVar1 + 0x2aU & 0x3f);
    }
    uVar3 = -uVar2;
    if (param_1 < 0x80000000) {
      uVar3 = uVar2;
    }
  }
  return uVar3;
}

