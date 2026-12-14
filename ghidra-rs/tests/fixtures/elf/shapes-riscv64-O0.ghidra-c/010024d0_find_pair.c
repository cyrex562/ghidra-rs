
long find_pair(long param_1,int param_2,int param_3)

{
  int local_2c;
  int local_28;
  int local_24;
  
  gp = &__global_pointer_;
  local_24 = -1;
  for (local_28 = 0; local_2c = local_28, local_28 < param_2; local_28 = local_28 + 1) {
    do {
      local_2c = local_2c + 1;
      if ((param_2 <= local_2c) ||
         (1000 < *(int *)((long)local_28 * 4 + param_1) + *(int *)(param_1 + (long)local_2c * 4)))
      goto LAB_ram_010025a6;
    } while ((*(int *)((long)local_28 * 4 + param_1) == *(int *)(param_1 + (long)local_2c * 4)) ||
            (*(int *)((long)local_28 * 4 + param_1) + *(int *)(param_1 + (long)local_2c * 4) !=
             param_3));
    local_24 = local_28 * 0x10 + local_2c;
LAB_ram_010025a6:
    if (-1 < local_24) break;
  }
  return (long)local_24;
}

