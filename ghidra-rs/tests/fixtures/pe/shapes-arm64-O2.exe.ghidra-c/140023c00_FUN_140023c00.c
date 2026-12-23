
ulonglong FUN_140023c00(ulonglong param_1,int param_2)

{
  int iVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  
  if ((param_2 != 0) && (uVar3 = (uint)param_1, uVar3 != 0)) {
    uVar7 = (uint)LZCOUNT(param_2) - (int)LZCOUNT(uVar3);
    if (uVar7 < 0x20) {
      if (uVar7 == 0x1f) {
        return param_1;
      }
      uVar4 = uVar3 << (ulonglong)((uVar7 ^ 0x1f) & 0x1f);
      uVar7 = uVar3 >> (ulonglong)(uVar7 + 1 & 0x1f);
      uVar5 = 0;
      iVar6 = ~(uint)LZCOUNT(param_2) + (int)LZCOUNT(uVar3);
      do {
        uVar7 = (uint)(CONCAT44(uVar7,uVar4) >> 0x1f);
        uVar4 = uVar5 | uVar4 << 1;
        uVar3 = param_2 + ~uVar7;
        uVar5 = uVar3 >> 0x1f;
        iVar1 = param_2;
        if (-1 < (int)uVar3) {
          iVar1 = 0;
        }
        bVar2 = iVar6 != -1;
        iVar6 = iVar6 + 1;
        uVar7 = uVar7 - iVar1;
      } while (bVar2);
      return (ulonglong)(uVar5 | uVar4 << 1);
    }
  }
  return 0;
}

