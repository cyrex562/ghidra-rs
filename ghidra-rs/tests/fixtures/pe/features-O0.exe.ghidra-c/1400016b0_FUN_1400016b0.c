
double FUN_1400016b0(int *param_1)

{
  int local_1c;
  double local_18;
  
  local_18 = 0.0;
  for (local_1c = 0; local_1c < 4; local_1c = local_1c + 1) {
    local_18 = *(double *)(param_1 + (longlong)local_1c * 2 + 2) + local_18;
  }
  return local_18 + (double)*(longlong *)(param_1 + 0xe) + (double)*param_1;
}

