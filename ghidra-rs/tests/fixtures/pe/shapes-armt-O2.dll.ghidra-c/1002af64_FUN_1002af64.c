
int FUN_1002af64(uint param_1,int param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  bool bVar5;
  
  uVar3 = 0;
  if (param_2 != 0 && param_1 != 0) {
    uVar2 = LZCOUNT(param_2) - LZCOUNT(param_1);
    if ((uVar2 < 0x20) && (uVar3 = param_1, (uVar2 ^ 0x1f) != 0)) {
      iVar4 = ~LZCOUNT(param_2) + LZCOUNT(param_1);
      uVar1 = param_1 << ((uVar2 ^ 0x1f) & 0xff);
      uVar2 = param_1 >> (uVar2 + 1 & 0xff);
      uVar3 = 0;
      do {
        uVar2 = uVar2 << 1 | uVar1 >> 0x1f;
        uVar1 = uVar3 | uVar1 << 1;
        uVar3 = ~uVar2;
        if ((int)(uVar3 + param_2) < 0) {
          uVar2 = uVar2 - param_2;
        }
        bVar5 = iVar4 != -1;
        iVar4 = iVar4 + 1;
        uVar3 = uVar3 + param_2 >> 0x1f;
      } while (bVar5);
      uVar3 = uVar3 | uVar1 << 1;
    }
  }
  return param_1 - uVar3 * param_2;
}

