
int FUN_004251c6(int param_1)

{
  int iVar1;
  uint uVar2;
  
  if (param_1 == 0) {
    return 0;
  }
  if (param_1 < 0) {
    param_1 = -param_1;
  }
  uVar2 = 0x34 - (LZCOUNT(param_1) ^ 0x1fU) & 0x3f;
  iVar1 = param_1 << uVar2;
  if (-1 < (int)(uVar2 - 0x20)) {
    iVar1 = 0;
  }
  return iVar1;
}

