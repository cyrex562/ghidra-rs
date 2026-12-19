
int find_pair(int param_1,int param_2,int param_3)

{
  int local_10;
  int local_c;
  int local_8;
  
  local_8 = -1;
  local_c = 0;
  do {
    local_10 = local_c;
    if (param_2 <= local_c) {
      return local_8;
    }
    do {
      local_10 = local_10 + 1;
      if ((param_2 <= local_10) ||
         (1000 < *(int *)(param_1 + local_c * 4) + *(int *)(param_1 + local_10 * 4)))
      goto LAB_0001226d;
    } while ((*(int *)(param_1 + local_c * 4) == *(int *)(param_1 + local_10 * 4)) ||
            (*(int *)(param_1 + local_c * 4) + *(int *)(param_1 + local_10 * 4) != param_3));
    local_8 = local_c * 0x10 + local_10;
LAB_0001226d:
    if (-1 < local_8) {
      return local_8;
    }
    local_c = local_c + 1;
  } while( true );
}

