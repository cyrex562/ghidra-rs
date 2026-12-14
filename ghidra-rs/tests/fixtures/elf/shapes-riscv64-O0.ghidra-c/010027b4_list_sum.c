
long list_sum(int *param_1)

{
  int local_1c;
  int *local_18;
  
  gp = &__global_pointer_;
  local_1c = 0;
  for (local_18 = param_1; local_18 != (int *)0x0; local_18 = *(int **)(local_18 + 2)) {
    local_1c = local_1c + *local_18;
  }
  return (long)local_1c;
}

