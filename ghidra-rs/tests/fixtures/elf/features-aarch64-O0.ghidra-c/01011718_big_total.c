
undefined1  [16] big_total(int *param_1)

{
  undefined1 auVar1 [16];
  int local_14;
  double local_10;
  
  local_10 = 0.0;
  for (local_14 = 0; local_14 < 4; local_14 = local_14 + 1) {
    local_10 = local_10 + *(double *)(param_1 + (long)local_14 * 2 + 2);
  }
  auVar1._0_8_ = local_10 + (double)*(long *)(param_1 + 0xe) + (double)*param_1;
  auVar1._8_8_ = 0;
  return auVar1;
}

