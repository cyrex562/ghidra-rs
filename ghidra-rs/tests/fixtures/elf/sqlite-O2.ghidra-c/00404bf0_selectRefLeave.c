
void selectRefLeave(long param_1,long param_2)

{
  long lVar1;
  
  lVar1 = *(long *)(*(long *)(param_1 + 0x28) + 0x10);
  if (lVar1 != 0) {
    *(long *)(*(long *)(param_1 + 0x28) + 0x10) = lVar1 - **(int **)(param_2 + 0x28);
  }
  return;
}

