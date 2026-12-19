
int sum_all(int param_1,int param_2)

{
  int in_GS_OFFSET;
  int local_18;
  int local_14;
  int *local_10;
  
  local_14 = 0;
  local_10 = &param_2;
  for (local_18 = 0; local_18 < param_1; local_18 = local_18 + 1) {
    local_14 = *local_10 + local_14;
    local_10 = local_10 + 1;
  }
  if (*(int *)(in_GS_OFFSET + 0x14) != *(int *)(in_GS_OFFSET + 0x14)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return local_14;
}

