
int find_pair(long param_1,int param_2,int param_3)

{
  int local_14;
  int local_10;
  int local_c;
  
  local_14 = -1;
  local_10 = 0;
  do {
    local_c = local_10;
    if (param_2 <= local_10) {
      return local_14;
    }
    do {
      local_c = local_c + 1;
      if ((param_2 <= local_c) ||
         (1000 < *(int *)(param_1 + (long)local_c * 4) + *(int *)(param_1 + (long)local_10 * 4)))
      goto LAB_004019d5;
    } while ((*(int *)(param_1 + (long)local_10 * 4) == *(int *)(param_1 + (long)local_c * 4)) ||
            (param_3 !=
             *(int *)(param_1 + (long)local_c * 4) + *(int *)(param_1 + (long)local_10 * 4)));
    local_14 = local_c + local_10 * 0x10;
LAB_004019d5:
    if (-1 < local_14) {
      return local_14;
    }
    local_10 = local_10 + 1;
  } while( true );
}

