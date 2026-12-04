
void FUN_140001d50(longlong param_1,int param_2)

{
  *(int *)(param_1 + 0x18) = param_2 + *(int *)(param_1 + 0x1c) + *(int *)(param_1 + 0x18);
  return;
}

