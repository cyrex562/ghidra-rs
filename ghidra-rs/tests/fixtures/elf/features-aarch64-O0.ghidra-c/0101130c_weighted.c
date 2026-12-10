
undefined1  [16] weighted(long param_1,int param_2)

{
  undefined1 auVar1 [16];
  int local_1c;
  double local_18;
  
  local_18 = 0.0;
  for (local_1c = 0; local_1c < param_2; local_1c = local_1c + 1) {
    local_18 = local_18 +
               *(double *)(weights + (long)(local_1c % 5) * 8) *
               *(double *)(param_1 + (long)local_1c * 8);
  }
  auVar1._8_8_ = 0;
  auVar1._0_8_ = local_18;
  return auVar1;
}

