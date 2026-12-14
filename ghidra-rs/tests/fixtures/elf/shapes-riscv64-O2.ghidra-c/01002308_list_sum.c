
long list_sum(int *param_1)

{
  int iVar1;
  long lVar2;
  
  gp = &__global_pointer_;
  if (param_1 == (int *)0x0) {
    return 0;
  }
  lVar2 = 0;
  do {
    iVar1 = *param_1;
    param_1 = *(int **)(param_1 + 2);
    lVar2 = (long)((int)lVar2 + iVar1);
  } while (param_1 != (int *)0x0);
  return lVar2;
}

