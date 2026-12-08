
void FUN_140002200(longlong param_1,longlong param_2,longlong param_3)

{
  int local_18;
  int local_14;
  
  for (local_18 = 0; local_18 < 2; local_18 = local_18 + 1) {
    for (local_14 = 0; local_14 < 2; local_14 = local_14 + 1) {
      *(int *)(param_3 + (longlong)local_18 * 8 + (longlong)local_14 * 4) =
           *(int *)(param_1 + (longlong)local_18 * 8) * *(int *)(param_2 + (longlong)local_14 * 4) +
           *(int *)(param_1 + (longlong)local_18 * 8 + 4) *
           *(int *)(param_2 + 8 + (longlong)local_14 * 4);
    }
  }
  return;
}

