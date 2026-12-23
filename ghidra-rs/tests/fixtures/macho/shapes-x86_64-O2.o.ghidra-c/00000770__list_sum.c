
int _list_sum(int *param_1)

{
  int iVar1;
  
  if (param_1 == (int *)0x0) {
    return 0;
  }
  iVar1 = 0;
  do {
    iVar1 = iVar1 + *param_1;
    param_1 = *(int **)(param_1 + 2);
  } while (param_1 != (int *)0x0);
  return iVar1;
}

