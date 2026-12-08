
int FUN_140004f00(longlong *param_1)

{
  int local_18;
  int local_14;
  
  local_14 = 0;
  for (local_18 = 0; local_18 < *(int *)((longlong)param_1 + 0xc); local_18 = local_18 + 1) {
    local_14 = local_14 + *(int *)(*param_1 + (longlong)local_18 * 4);
  }
  return local_14;
}

