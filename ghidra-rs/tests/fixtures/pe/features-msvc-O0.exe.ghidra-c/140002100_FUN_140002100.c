
void FUN_140002100(void)

{
  int local_18;
  int local_14;
  
  for (local_18 = 0; local_18 < 4; local_18 = local_18 + 1) {
    for (local_14 = 0; local_14 < 5; local_14 = local_14 + 1) {
      *(int *)(&DAT_140007150 + (longlong)local_14 * 4 + (longlong)local_18 * 0x14) =
           local_18 * 10 + local_14;
    }
  }
  return;
}

