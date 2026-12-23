
ulonglong FUN_00426eb2(uint param_1)

{
  undefined4 uVar1;
  uint uVar2;
  int iVar3;
  undefined4 uVar4;
  uint uVar5;
  uint uVar6;
  
  uVar1 = 0;
  if ((int)param_1 < 0) {
    return 0;
  }
  uVar6 = (param_1 & 0x7fffffff) >> 0x17;
  uVar4 = 0;
  if (0x7e < uVar6) {
    if (0xffffffbf < uVar6 - 0xbf) {
      uVar5 = param_1 & 0x7fffff | 0x800000;
      if (uVar6 < 0x96) {
        return (ulonglong)(uVar5 >> (0x16 - (param_1 >> 0x17) & 0x1f));
      }
      uVar2 = (param_1 >> 0x17) + 0x2a & 0x3f;
      iVar3 = uVar5 << uVar2;
      uVar6 = uVar5 >> (0x20 - uVar2 & 0xff);
      if (-1 < (int)(uVar2 - 0x20)) {
        uVar6 = uVar5 << (uVar2 - 0x20 & 0xff);
        iVar3 = 0;
      }
      return CONCAT44(uVar6,iVar3);
    }
    uVar1 = 0xffffffff;
    uVar4 = 0xffffffff;
  }
  return CONCAT44(uVar4,uVar1);
}

