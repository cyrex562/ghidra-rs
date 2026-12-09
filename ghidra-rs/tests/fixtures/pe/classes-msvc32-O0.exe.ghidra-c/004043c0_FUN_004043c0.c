
int __fastcall FUN_004043c0(int *param_1)

{
  int local_c;
  int local_8;
  
  local_c = 0;
  for (local_8 = 0; local_8 < param_1[2]; local_8 = local_8 + 1) {
    local_c = local_c + *(int *)(*param_1 + local_8 * 4);
  }
  return local_c;
}

