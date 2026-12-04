
int list_sum(int *param_1)

{
  int *local_20;
  int local_c;
  
  local_c = 0;
  for (local_20 = param_1; local_20 != (int *)0x0; local_20 = *(int **)(local_20 + 2)) {
    local_c = local_c + *local_20;
  }
  return local_c;
}

