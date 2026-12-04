
int FUN_140001900(int *param_1)

{
  int local_14;
  int *local_10;
  
  local_14 = 0;
  for (local_10 = param_1; local_10 != (int *)0x0; local_10 = *(int **)(local_10 + 2)) {
    local_14 = *local_10 + local_14;
  }
  return local_14;
}

