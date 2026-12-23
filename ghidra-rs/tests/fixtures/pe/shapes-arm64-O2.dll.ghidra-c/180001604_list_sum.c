
int list_sum(int *param_1)

{
  int iVar1;
  
                    /* 0x1604  21  list_sum */
  iVar1 = 0;
  for (; param_1 != (int *)0x0; param_1 = *(int **)(param_1 + 2)) {
    iVar1 = *param_1 + iVar1;
  }
  return iVar1;
}

