
int FUN_140002a90(longlong *param_1)

{
  int local_18;
  int local_14;
  
  local_14 = 0;
  for (local_18 = 0; local_18 < *(int *)((longlong)param_1 + 0xc); local_18 = local_18 + 1) {
    local_14 = *(int *)(*param_1 + (longlong)local_18 * 4) + local_14;
  }
  return local_14;
}

