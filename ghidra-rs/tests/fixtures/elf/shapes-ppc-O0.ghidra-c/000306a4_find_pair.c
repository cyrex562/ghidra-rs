
int find_pair(int param_1,int param_2,int param_3)

{
  int local_1c;
  int local_18;
  int local_14;
  
  local_14 = -1;
  local_18 = 0;
  do {
    local_1c = local_18;
    if (param_2 <= local_18) {
      return local_14;
    }
    do {
      local_1c = local_1c + 1;
      if ((param_2 <= local_1c) ||
         (1000 < *(int *)(param_1 + local_18 * 4) + *(int *)(param_1 + local_1c * 4)))
      goto LAB_000307c0;
    } while ((*(int *)(param_1 + local_18 * 4) == *(int *)(param_1 + local_1c * 4)) ||
            (*(int *)(param_1 + local_18 * 4) + *(int *)(param_1 + local_1c * 4) != param_3));
    local_14 = local_18 * 0x10 + local_1c;
LAB_000307c0:
    if (-1 < local_14) {
      return local_14;
    }
    local_18 = local_18 + 1;
  } while( true );
}

