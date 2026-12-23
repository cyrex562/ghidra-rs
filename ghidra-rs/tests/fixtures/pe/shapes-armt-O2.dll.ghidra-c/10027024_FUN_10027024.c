
ulonglong FUN_10027024(uint param_1)

{
  undefined4 uVar1;
  uint uVar2;
  int iVar3;
  undefined4 uVar4;
  uint uVar5;
  uint uVar6;
  
  uVar1 = 0;
  if ((short)param_1 < 0) {
    return 0;
  }
  uVar4 = 0;
  uVar6 = (param_1 & 0x7fff) >> 10;
  if (0xe < uVar6) {
    if (uVar6 != 0x1f) {
      uVar2 = (param_1 & 0xffff) >> 10;
      if (uVar6 < 0x19) {
        return (ulonglong)((param_1 & 0x3ff | 0x400) >> (9 - uVar2 & 0xf));
      }
      uVar5 = param_1 & 0x3ff | 0x400;
      uVar2 = uVar2 + 0x27 & 0x3f;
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

