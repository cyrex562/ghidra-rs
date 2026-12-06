
void FUN_140001fe0(longlong param_1,longlong param_2,longlong param_3)

{
  int local_28;
  int local_24;
  
  for (local_24 = 0; local_24 < 2; local_24 = local_24 + 1) {
    for (local_28 = 0; local_28 < 2; local_28 = local_28 + 1) {
      *(int *)(param_3 + (longlong)local_24 * 8 + (longlong)local_28 * 4) =
           *(int *)(param_1 + (longlong)local_24 * 8) * *(int *)(param_2 + (longlong)local_28 * 4) +
           *(int *)(param_1 + 4 + (longlong)local_24 * 8) *
           *(int *)(param_2 + 8 + (longlong)local_28 * 4);
    }
  }
  return;
}

