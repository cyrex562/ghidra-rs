
void matmul2(long param_1,long param_2,long param_3)

{
  int local_10;
  int local_c;
  
  for (local_10 = 0; local_10 < 2; local_10 = local_10 + 1) {
    for (local_c = 0; local_c < 2; local_c = local_c + 1) {
      *(int *)(param_3 + (long)local_10 * 8 + (long)local_c * 4) =
           *(int *)(param_1 + (long)local_10 * 8) * *(int *)(param_2 + (long)local_c * 4) +
           *(int *)(param_2 + 8 + (long)local_c * 4) * *(int *)(param_1 + (long)local_10 * 8 + 4);
    }
  }
  return;
}

