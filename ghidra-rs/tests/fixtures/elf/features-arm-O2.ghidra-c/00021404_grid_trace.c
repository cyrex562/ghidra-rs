
int grid_trace(int param_1)

{
  int iVar1;
  
  if (param_1 < 1) {
    iVar1 = 0;
  }
  else {
    iVar1 = grid._0_4_ + grid._16_4_;
    if ((param_1 != 1) && (iVar1 = grid._24_4_ + iVar1 + grid._32_4_, param_1 != 2)) {
      iVar1 = iVar1 + grid._48_4_ * 2;
      if (param_1 == 3) {
        return iVar1;
      }
      return grid._72_4_ + iVar1 + grid._64_4_;
    }
  }
  return iVar1;
}

