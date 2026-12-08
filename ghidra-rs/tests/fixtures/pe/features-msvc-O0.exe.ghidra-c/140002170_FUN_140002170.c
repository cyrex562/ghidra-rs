
int FUN_140002170(int param_1)

{
  int local_18;
  int local_14;
  
  local_14 = 0;
  for (local_18 = 0; (local_18 < param_1 && (local_18 < 4)); local_18 = local_18 + 1) {
    local_14 = local_14 +
               *(int *)(&DAT_140007150 + (longlong)local_18 * 4 + (longlong)local_18 * 0x14) +
               *(int *)(&DAT_140007150 + (longlong)(4 - local_18) * 4 + (longlong)local_18 * 0x14);
  }
  return local_14;
}

