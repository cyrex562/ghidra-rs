
int FUN_140001f50(int param_1)

{
  int local_14;
  int local_10;
  
  local_10 = 0;
  for (local_14 = 0; local_14 < param_1 && local_14 < 4; local_14 = local_14 + 1) {
    local_10 = *(int *)(&DAT_140038170 + (longlong)local_14 * 4 + (longlong)local_14 * 0x14) +
               *(int *)(&DAT_140038170 + (longlong)(4 - local_14) * 4 + (longlong)local_14 * 0x14) +
               local_10;
  }
  return local_10;
}

