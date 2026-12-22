
void unsetJoinExpr(char *param_1,int param_2)

{
  int *piVar1;
  undefined8 uVar2;
  int *piVar3;
  
  if (param_1 == (char *)0x0) {
    return;
  }
  do {
    if (((*(uint *)(param_1 + 4) & 1) != 0) &&
       ((param_2 < 0 || (*(int *)(param_1 + 0x34) == param_2)))) {
      *(uint *)(param_1 + 4) = *(uint *)(param_1 + 4) & 0xfffffffe;
    }
    if (*param_1 == -0x5a) {
      if (*(int *)(param_1 + 0x2c) == param_2) {
        *(uint *)(param_1 + 4) = *(uint *)(param_1 + 4) & 0xffefffff;
      }
    }
    else if (((*param_1 == -0x55) && (piVar1 = *(int **)(param_1 + 0x20), piVar1 != (int *)0x0)) &&
            (0 < *piVar1)) {
      piVar3 = piVar1 + 2;
      piVar1 = piVar3 + (long)*piVar1 * 6;
      do {
        uVar2 = *(undefined8 *)piVar3;
        piVar3 = piVar3 + 6;
        unsetJoinExpr(uVar2,param_2);
      } while (piVar3 != piVar1);
    }
    unsetJoinExpr(*(undefined8 *)(param_1 + 0x10),param_2);
    param_1 = *(char **)(param_1 + 0x18);
  } while (param_1 != (char *)0x0);
  return;
}

