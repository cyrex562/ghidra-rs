
double FUN_140001ed0(int param_1,double *param_2)

{
  double *local_res10;
  int local_18;
  double local_10;
  
  local_10 = 0.0;
  local_res10 = param_2;
  for (local_18 = 0; local_18 < param_1; local_18 = local_18 + 1) {
    local_10 = local_10 + *local_res10;
    local_res10 = local_res10 + 1;
  }
  return local_10;
}

