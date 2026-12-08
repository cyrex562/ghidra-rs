
longlong FUN_140004f60(longlong *param_1)

{
  int local_18;
  longlong local_10;
  
  local_10 = 0;
  for (local_18 = 0; local_18 < *(int *)((longlong)param_1 + 0xc); local_18 = local_18 + 1) {
    local_10 = local_10 + *(longlong *)(*param_1 + (longlong)local_18 * 8);
  }
  return local_10;
}

