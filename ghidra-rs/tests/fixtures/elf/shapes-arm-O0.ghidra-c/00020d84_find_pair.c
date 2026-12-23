
int find_pair(int param_1,int param_2,int param_3)

{
  int local_20;
  int local_1c;
  int local_18;
  
  local_18 = -1;
  local_1c = 0;
  do {
    local_20 = local_1c;
    if (param_2 <= local_1c) {
      return local_18;
    }
    do {
      local_20 = local_20 + 1;
      if ((param_2 <= local_20) ||
         (1000 < *(int *)(param_1 + local_1c * 4) + *(int *)(param_1 + local_20 * 4)))
      goto LAB_00020e78;
    } while ((*(int *)(param_1 + local_1c * 4) == *(int *)(param_1 + local_20 * 4)) ||
            (*(int *)(param_1 + local_1c * 4) + *(int *)(param_1 + local_20 * 4) != param_3));
    local_18 = local_1c * 0x10 + local_20;
LAB_00020e78:
    if (-1 < local_18) {
      return local_18;
    }
    local_1c = local_1c + 1;
  } while( true );
}

