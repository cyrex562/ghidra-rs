
double FUN_1400017f0(int *param_1)

{
  int local_18;
  double local_10;
  
  local_10 = 0.0;
  for (local_18 = 0; local_18 < 4; local_18 = local_18 + 1) {
    local_10 = local_10 + *(double *)(param_1 + (longlong)local_18 * 2 + 2);
  }
  return local_10 + (double)*(longlong *)(param_1 + 0xe) + (double)*param_1;
}

