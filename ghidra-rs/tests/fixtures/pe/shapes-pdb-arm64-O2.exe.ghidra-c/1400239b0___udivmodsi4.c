
uint __udivmodsi4(uint param_1,uint param_2,uint *param_3)

{
  uint uVar1;
  uint uVar2;
  bool bVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  
  uVar5 = 0;
  if ((param_2 != 0) && (param_1 != 0)) {
    uVar7 = (uint)LZCOUNT(param_2) - (int)LZCOUNT(param_1);
    if (uVar7 < 0x20) {
      uVar5 = param_1;
      if (uVar7 != 0x1f) {
        uVar4 = param_1 << (ulonglong)((uVar7 ^ 0x1f) & 0x1f);
        uVar7 = param_1 >> (ulonglong)(uVar7 + 1 & 0x1f);
        uVar5 = 0;
        iVar6 = ~(uint)LZCOUNT(param_2) + (int)LZCOUNT(param_1);
        do {
          uVar7 = (uint)(CONCAT44(uVar7,uVar4) >> 0x1f);
          uVar4 = uVar5 | uVar4 << 1;
          uVar1 = param_2 + ~uVar7;
          uVar5 = uVar1 >> 0x1f;
          uVar2 = param_2;
          if (-1 < (int)uVar1) {
            uVar2 = 0;
          }
          bVar3 = iVar6 != -1;
          iVar6 = iVar6 + 1;
          uVar7 = uVar7 - uVar2;
        } while (bVar3);
        uVar5 = uVar5 | uVar4 << 1;
      }
    }
    else {
      uVar5 = 0;
    }
  }
  *param_3 = param_1 - uVar5 * param_2;
  return uVar5;
}

