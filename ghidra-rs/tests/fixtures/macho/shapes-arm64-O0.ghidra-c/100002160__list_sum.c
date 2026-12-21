
int _list_sum(int *param_1)

{
  int local_c;
  int *local_8;
  
  local_c = 0;
  for (local_8 = param_1; local_8 != (int *)0x0; local_8 = *(int **)(local_8 + 2)) {
    local_c = local_c + *local_8;
  }
  return local_c;
}

