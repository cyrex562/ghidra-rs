
uint FUN_10002fda(uint param_1,int param_2)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  bool bVar5;
  
  uVar3 = 0;
  if (param_2 != 0 && param_1 != 0) {
    uVar3 = LZCOUNT(param_2) - LZCOUNT(param_1);
    if (uVar3 < 0x20) {
      if ((uVar3 ^ 0x1f) == 0) {
        uVar3 = param_1;
      }
      else {
        iVar2 = ~LZCOUNT(param_2) + LZCOUNT(param_1);
        uVar1 = param_1 << ((uVar3 ^ 0x1f) & 0xff);
        uVar4 = 0;
        uVar3 = param_1 >> (uVar3 + 1 & 0xff);
        do {
          uVar3 = uVar3 << 1 | uVar1 >> 0x1f;
          uVar1 = uVar4 | uVar1 << 1;
          uVar4 = ~uVar3;
          if ((int)(uVar4 + param_2) < 0) {
            uVar3 = uVar3 - param_2;
          }
          bVar5 = iVar2 != -1;
          iVar2 = iVar2 + 1;
          uVar4 = uVar4 + param_2 >> 0x1f;
        } while (bVar5);
        uVar3 = uVar4 | uVar1 << 1;
      }
    }
    else {
      uVar3 = 0;
    }
  }
  return uVar3;
}

