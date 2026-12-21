
int list_sum(int *param_1)

{
  int iVar1;
  int iVar2;
  
  if (param_1 == (int *)0x0) {
    iVar2 = 0;
  }
  else {
    iVar2 = 0;
    do {
      iVar1 = *param_1;
      param_1 = (int *)param_1[1];
      iVar2 = iVar1 + iVar2;
    } while (param_1 != (int *)0x0);
  }
  return iVar2;
}

