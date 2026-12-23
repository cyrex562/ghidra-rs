
uint FUN_004030f2(uint param_1,int param_2,int *param_3)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  bool bVar5;
  
  uVar4 = 0;
  if (param_2 != 0 && param_1 != 0) {
    uVar2 = LZCOUNT(param_2) - LZCOUNT(param_1);
    if ((uVar2 < 0x20) && (uVar4 = param_1, (uVar2 ^ 0x1f) != 0)) {
      iVar3 = LZCOUNT(param_1) + ~LZCOUNT(param_2);
      uVar1 = param_1 << ((uVar2 ^ 0x1f) & 0xff);
      uVar4 = 0;
      uVar2 = param_1 >> (uVar2 + 1 & 0xff);
      do {
        uVar2 = uVar2 << 1 | uVar1 >> 0x1f;
        uVar1 = uVar4 | uVar1 << 1;
        uVar4 = ~uVar2;
        if ((int)(uVar4 + param_2) < 0) {
          uVar2 = uVar2 - param_2;
        }
        bVar5 = iVar3 != -1;
        iVar3 = iVar3 + 1;
        uVar4 = uVar4 + param_2 >> 0x1f;
      } while (bVar5);
      uVar4 = uVar4 | uVar1 << 1;
    }
  }
  *param_3 = param_1 - uVar4 * param_2;
  return uVar4;
}

