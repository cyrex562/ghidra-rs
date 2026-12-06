
double FUN_140001c50(int param_1,double *param_2)

{
  int local_24;
  double local_20;
  double *local_18;
  
  local_20 = 0.0;
  local_18 = param_2;
  for (local_24 = 0; local_24 < param_1; local_24 = local_24 + 1) {
    local_20 = *local_18 + local_20;
    local_18 = local_18 + 1;
  }
  return local_20;
}

