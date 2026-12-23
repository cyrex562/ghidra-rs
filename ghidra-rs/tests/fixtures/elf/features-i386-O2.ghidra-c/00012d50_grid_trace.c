
int grid_trace(int param_1)

{
  int iVar1;
  
  if (param_1 < 1) {
    iVar1 = 0;
  }
  else {
    iVar1 = grid + DAT_00015d90;
    if (((param_1 != 1) && (iVar1 = iVar1 + DAT_00015d98 + DAT_00015da0, param_1 != 2)) &&
       (iVar1 = iVar1 + DAT_00015db0 * 2, param_1 != 3)) {
      iVar1 = iVar1 + DAT_00015dc8 + DAT_00015dc0;
    }
  }
  return iVar1;
}

