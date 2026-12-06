
double FUN_1400012a0(longlong param_1,int param_2)

{
  int local_24;
  double local_20;
  
  local_20 = 0.0;
  for (local_24 = 0; local_24 < param_2; local_24 = local_24 + 1) {
    local_20 = *(double *)(param_1 + (longlong)local_24 * 8) *
               *(double *)(&DAT_14002b2b0 + (longlong)(local_24 % 5) * 8) + local_20;
  }
  return local_20;
}

