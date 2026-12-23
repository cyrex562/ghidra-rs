
void unsetJoinExpr(char *param_1,int param_2)

{
  uint uVar1;
  int *piVar2;
  long lVar3;
  long lVar4;
  
  if (param_1 != (char *)0x0) {
    do {
      uVar1 = *(uint *)(param_1 + 4);
      if (((uVar1 & 1) != 0) && ((param_2 < 0 || (*(int *)(param_1 + 0x34) == param_2)))) {
        uVar1 = uVar1 & 0xfffffffe;
        *(uint *)(param_1 + 4) = uVar1;
      }
      if (*param_1 == -0x55) {
        piVar2 = *(int **)(param_1 + 0x20);
        if ((piVar2 != (int *)0x0) && (0 < *piVar2)) {
          lVar3 = 0;
          lVar4 = 8;
          do {
            unsetJoinExpr(*(undefined8 *)((long)piVar2 + lVar4),param_2);
            piVar2 = *(int **)(param_1 + 0x20);
            lVar3 = lVar3 + 1;
            lVar4 = lVar4 + 0x18;
          } while (lVar3 < *piVar2);
        }
      }
      else if ((*param_1 == -0x5a) && (*(int *)(param_1 + 0x2c) == param_2)) {
        *(uint *)(param_1 + 4) = uVar1 & 0xffefffff;
      }
      unsetJoinExpr(*(undefined8 *)(param_1 + 0x10),param_2);
      param_1 = *(char **)(param_1 + 0x18);
    } while (param_1 != (char *)0x0);
  }
  return;
}

