
void FUN_140089db0(char *param_1,undefined4 param_2)

{
  int *piVar1;
  longlong lVar2;
  longlong lVar3;
  
  if (param_1 != (char *)0x0) {
    do {
      param_1[4] = param_1[4] | 1;
      *(undefined4 *)(param_1 + 0x34) = param_2;
      if (((*param_1 == -0x55) && (piVar1 = *(int **)(param_1 + 0x20), piVar1 != (int *)0x0)) &&
         (0 < *piVar1)) {
        lVar2 = 8;
        lVar3 = 0;
        do {
          FUN_140089db0(*(char **)((longlong)piVar1 + lVar2),param_2);
          lVar3 = lVar3 + 1;
          piVar1 = *(int **)(param_1 + 0x20);
          lVar2 = lVar2 + 0x20;
        } while (lVar3 < *piVar1);
      }
      FUN_140089db0(*(char **)(param_1 + 0x10),param_2);
      param_1 = *(char **)(param_1 + 0x18);
    } while (param_1 != (char *)0x0);
  }
  return;
}

