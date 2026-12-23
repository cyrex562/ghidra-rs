
void FUN_140086460(longlong param_1,longlong param_2)

{
  longlong lVar1;
  
  lVar1 = *(longlong *)(*(longlong *)(param_1 + 0x28) + 0x10);
  if (lVar1 != 0) {
    *(longlong *)(*(longlong *)(param_1 + 0x28) + 0x10) = lVar1 - **(int **)(param_2 + 0x28);
  }
  return;
}

