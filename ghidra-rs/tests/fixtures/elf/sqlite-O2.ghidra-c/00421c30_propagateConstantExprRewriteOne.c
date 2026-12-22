
undefined8 propagateConstantExprRewriteOne(undefined8 *param_1,char *param_2,int param_3)

{
  uint uVar1;
  long lVar2;
  char *pcVar3;
  char cVar4;
  undefined8 uVar5;
  long lVar6;
  
  if (*(char *)param_1[1] == '\0') {
    if (*param_2 != -0x5a) {
      return 0;
    }
    uVar1 = *(uint *)(param_2 + 4);
    if ((uVar1 & 9) != 0) {
      return 0;
    }
    if (0 < *(int *)(param_1 + 2)) {
      lVar2 = param_1[4];
      lVar6 = 0;
      do {
        pcVar3 = *(char **)(lVar2 + lVar6 * 8);
        if (((param_2 != pcVar3) && (*(int *)(pcVar3 + 0x2c) == *(int *)(param_2 + 0x2c))) &&
           (*(short *)(pcVar3 + 0x30) == *(short *)(param_2 + 0x30))) {
          if ((param_3 == 0) || (cVar4 = sqlite3ExprAffinity(pcVar3), cVar4 != 'A')) {
            lVar2 = *(long *)(lVar2 + 8 + lVar6 * 8);
            *(int *)((long)param_1 + 0x14) = *(int *)((long)param_1 + 0x14) + 1;
            *(uint *)(param_2 + 4) = uVar1 & 0xff7fffff | 8;
            uVar5 = 0;
            if (lVar2 != 0) {
              uVar5 = exprDup(*(undefined8 *)*param_1,lVar2,0,0);
            }
            *(undefined8 *)(param_2 + 0x10) = uVar5;
          }
          return 1;
        }
        lVar6 = lVar6 + 2;
      } while ((long)*(int *)(param_1 + 2) * 2 != lVar6);
    }
  }
  return 1;
}

