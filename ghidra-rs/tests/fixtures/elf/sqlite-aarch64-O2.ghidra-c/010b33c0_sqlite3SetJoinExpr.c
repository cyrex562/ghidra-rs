
void sqlite3SetJoinExpr(char *param_1,undefined4 param_2)

{
  int *piVar1;
  long lVar2;
  long lVar3;
  
  if (param_1 != (char *)0x0) {
    do {
      *(undefined4 *)(param_1 + 0x34) = param_2;
      *(uint *)(param_1 + 4) = *(uint *)(param_1 + 4) | 1;
      if (((*param_1 == -0x55) && (piVar1 = *(int **)(param_1 + 0x20), piVar1 != (int *)0x0)) &&
         (0 < *piVar1)) {
        lVar2 = 0;
        lVar3 = 8;
        do {
          sqlite3SetJoinExpr(*(undefined8 *)((long)piVar1 + lVar3),param_2);
          piVar1 = *(int **)(param_1 + 0x20);
          lVar2 = lVar2 + 1;
          lVar3 = lVar3 + 0x18;
        } while (lVar2 < *piVar1);
      }
      sqlite3SetJoinExpr(*(undefined8 *)(param_1 + 0x10),param_2);
      param_1 = *(char **)(param_1 + 0x18);
    } while (param_1 != (char *)0x0);
  }
  return;
}

