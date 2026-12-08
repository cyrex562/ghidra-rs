
float10 __cdecl FUN_00401ab0(int param_1,double *param_2)

{
  double local_10;
  int local_8;
  
  local_10 = 0.0;
  for (local_8 = 0; local_8 < param_1; local_8 = local_8 + 1) {
    local_10 = *param_2 + local_10;
    param_2 = param_2 + 1;
  }
  return (float10)local_10;
}

