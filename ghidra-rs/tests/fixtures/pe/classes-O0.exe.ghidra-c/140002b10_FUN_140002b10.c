
longlong FUN_140002b10(longlong *param_1)

{
  int local_1c;
  longlong local_18;
  
  local_18 = 0;
  for (local_1c = 0; local_1c < *(int *)((longlong)param_1 + 0xc); local_1c = local_1c + 1) {
    local_18 = *(longlong *)(*param_1 + (longlong)local_1c * 8) + local_18;
  }
  return local_18;
}

