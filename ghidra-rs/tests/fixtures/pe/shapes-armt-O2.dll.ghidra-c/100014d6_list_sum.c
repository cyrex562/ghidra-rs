
int list_sum(int *param_1)

{
  int iVar1;
  int iVar2;
  
                    /* 0x14d7  21  list_sum */
  if (param_1 == (int *)0x0) {
    iVar1 = 0;
  }
  else {
    iVar1 = 0;
    do {
      iVar2 = *param_1;
      param_1 = (int *)param_1[1];
      iVar1 = iVar1 + iVar2;
    } while (param_1 != (int *)0x0);
  }
  return iVar1;
}

