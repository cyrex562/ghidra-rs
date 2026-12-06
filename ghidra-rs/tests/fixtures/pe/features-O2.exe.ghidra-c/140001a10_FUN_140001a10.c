
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int FUN_140001a10(int param_1)

{
  int iVar1;
  
  if (param_1 < 1) {
    return 0;
  }
  iVar1 = DAT_140038170 + _DAT_140038180;
  if (((param_1 != 1) && (iVar1 = iVar1 + _DAT_140038188 + _DAT_140038190, param_1 != 2)) &&
     (iVar1 = iVar1 + DAT_1400381a0 * 2, param_1 != 3)) {
    iVar1 = iVar1 + _DAT_1400381b8 + _DAT_1400381b0;
  }
  return iVar1;
}

