
void sqlite3SetJoinExpr(char *param_1,undefined4 param_2)

{
  int *piVar1;
  undefined8 uVar2;
  int *piVar3;
  
  if (param_1 == (char *)0x0) {
    return;
  }
  do {
    *(uint *)(param_1 + 4) = *(uint *)(param_1 + 4) | 1;
    *(undefined4 *)(param_1 + 0x34) = param_2;
    if (((*param_1 == -0x55) && (piVar1 = *(int **)(param_1 + 0x20), piVar1 != (int *)0x0)) &&
       (0 < *piVar1)) {
      piVar3 = piVar1 + 2;
      piVar1 = piVar3 + (long)*piVar1 * 6;
      do {
        uVar2 = *(undefined8 *)piVar3;
        piVar3 = piVar3 + 6;
        sqlite3SetJoinExpr(uVar2,param_2);
      } while (piVar3 != piVar1);
    }
    sqlite3SetJoinExpr(*(undefined8 *)(param_1 + 0x10),param_2);
    param_1 = *(char **)(param_1 + 0x18);
  } while (param_1 != (char *)0x0);
  return;
}

