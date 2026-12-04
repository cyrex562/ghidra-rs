
void FUN_1400027d0(longlong param_1,int param_2)

{
  *(int *)(param_1 + 0xc) = param_2 + *(int *)(param_1 + 0xc);
  *(int *)(param_1 + 0x10) = param_2 + *(int *)(param_1 + 0x10);
  return;
}

