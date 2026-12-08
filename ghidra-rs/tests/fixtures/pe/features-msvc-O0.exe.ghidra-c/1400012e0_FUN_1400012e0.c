
double FUN_1400012e0(longlong param_1,int param_2)

{
  int local_28;
  double local_20;
  
  local_20 = 0.0;
  for (local_28 = 0; local_28 < param_2; local_28 = local_28 + 1) {
    local_20 = local_20 +
               *(double *)(param_1 + (longlong)local_28 * 8) *
               *(double *)(&DAT_1400052a0 + (longlong)(local_28 % 5) * 8);
  }
  return local_20;
}

