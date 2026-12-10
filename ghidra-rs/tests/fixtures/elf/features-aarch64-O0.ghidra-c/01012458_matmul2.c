
void matmul2(long param_1,long param_2,long param_3)

{
  int local_20;
  int local_1c;
  
  for (local_1c = 0; local_1c < 2; local_1c = local_1c + 1) {
    for (local_20 = 0; local_20 < 2; local_20 = local_20 + 1) {
      *(int *)(param_3 + (long)local_1c * 8 + (long)local_20 * 4) =
           *(int *)(param_1 + (long)local_1c * 8) * *(int *)(param_2 + (long)local_20 * 4) +
           *(int *)(param_1 + (long)local_1c * 8 + 4) * *(int *)(param_2 + 8 + (long)local_20 * 4);
    }
  }
  return;
}

