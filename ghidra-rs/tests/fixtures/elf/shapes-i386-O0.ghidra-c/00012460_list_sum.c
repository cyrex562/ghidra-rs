
int list_sum(int *param_1)

{
  int local_8;
  
  local_8 = 0;
  for (; param_1 != (int *)0x0; param_1 = (int *)param_1[1]) {
    local_8 = *param_1 + local_8;
  }
  return local_8;
}

