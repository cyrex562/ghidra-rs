
void __cdecl FUN_00401d30(int param_1,int param_2,int param_3)

{
  int local_c;
  int local_8;
  
  for (local_8 = 0; local_8 < 2; local_8 = local_8 + 1) {
    for (local_c = 0; local_c < 2; local_c = local_c + 1) {
      *(int *)(param_3 + local_8 * 8 + local_c * 4) =
           *(int *)(param_1 + local_8 * 8) * *(int *)(param_2 + local_c * 4) +
           *(int *)(param_1 + local_8 * 8 + 4) * *(int *)(param_2 + 8 + local_c * 4);
    }
  }
  return;
}

