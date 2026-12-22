
long list_sum(int *param_1)

{
  int iVar1;
  long lVar2;
  
  if (param_1 == (int *)0x0) {
    return 0;
  }
  lVar2 = 0;
  do {
    iVar1 = *param_1;
    param_1 = *(int **)(param_1 + 2);
    lVar2 = (long)(iVar1 + (int)lVar2);
  } while (param_1 != (int *)0x0);
  return lVar2;
}

