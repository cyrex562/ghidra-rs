
double weighted(long param_1,int param_2)

{
  int local_14;
  double local_10;
  
  local_10 = 0.0;
  for (local_14 = 0; local_14 < param_2; local_14 = local_14 + 1) {
    local_10 = *(double *)(weights + (long)(local_14 % 5) * 8) *
               *(double *)(param_1 + (long)local_14 * 8) + local_10;
  }
  return local_10;
}

