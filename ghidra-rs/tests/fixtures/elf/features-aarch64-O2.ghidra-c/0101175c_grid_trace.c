
int grid_trace(int param_1)

{
  int iVar1;
  
  if (param_1 < 1) {
    iVar1 = 0;
  }
  else {
    iVar1 = grid + DAT_01032440;
    if (param_1 != 1) {
      iVar1 = DAT_01032448 + DAT_01032450 + iVar1;
      if (param_1 != 2) {
        iVar1 = iVar1 + DAT_01032460 * 2;
        if (param_1 != 3) {
          return DAT_01032478 + DAT_01032470 + iVar1;
        }
      }
    }
  }
  return iVar1;
}

