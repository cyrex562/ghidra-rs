
ulonglong FUN_1400238f0(uint param_1)

{
  ulonglong uVar1;
  char cVar2;
  uint uVar3;
  uint uVar4;
  
  uVar4 = param_1 >> 0x17 & 0xff;
  if (uVar4 < 0x7f || (int)param_1 < 0) {
    return 0;
  }
  uVar1 = 0xffffffffffffffff;
  if (0xffffffbf < uVar4 - 0xbf) {
    uVar3 = param_1 & 0x7fffff | 0x800000;
    cVar2 = (char)(param_1 >> 0x17);
    if (uVar4 < 0x96) {
      return (ulonglong)(uVar3 >> (0x16U - cVar2 & 0x1f));
    }
    uVar1 = (ulonglong)uVar3 << (cVar2 + 0x2aU & 0x3f);
  }
  return uVar1;
}

