
int list_sum(int *param_1)

{
  int local_10;
  int *local_c;
  
  local_10 = 0;
  for (local_c = param_1; local_c != (int *)0x0; local_c = (int *)local_c[1]) {
    local_10 = local_10 + *local_c;
  }
  return local_10;
}

