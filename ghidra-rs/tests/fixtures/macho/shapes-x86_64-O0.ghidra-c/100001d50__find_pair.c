
int _find_pair(long param_1,int param_2,int param_3)

{
  int local_24;
  int local_20;
  int local_1c;
  
  local_1c = -1;
  local_20 = 0;
  do {
    local_24 = local_20;
    if (param_2 <= local_20) {
      return local_1c;
    }
    do {
      local_24 = local_24 + 1;
      if ((param_2 <= local_24) ||
         (1000 < *(int *)(param_1 + (long)local_20 * 4) + *(int *)(param_1 + (long)local_24 * 4)))
      goto LAB_100001df8;
    } while ((*(int *)(param_1 + (long)local_20 * 4) == *(int *)(param_1 + (long)local_24 * 4)) ||
            (*(int *)(param_1 + (long)local_20 * 4) + *(int *)(param_1 + (long)local_24 * 4) !=
             param_3));
    local_1c = local_20 * 0x10 + local_24;
LAB_100001df8:
    if (-1 < local_1c) {
      return local_1c;
    }
    local_20 = local_20 + 1;
  } while( true );
}

