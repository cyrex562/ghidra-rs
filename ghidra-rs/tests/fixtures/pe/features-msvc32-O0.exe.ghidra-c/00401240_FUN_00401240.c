
float10 __cdecl FUN_00401240(int param_1,int param_2)

{
  double local_10;
  int local_8;
  
  local_10 = 0.0;
  for (local_8 = 0; local_8 < param_2; local_8 = local_8 + 1) {
    local_10 = *(double *)(param_1 + local_8 * 8) * *(double *)(&DAT_00404150 + (local_8 % 5) * 8) +
               local_10;
  }
  return (float10)local_10;
}

