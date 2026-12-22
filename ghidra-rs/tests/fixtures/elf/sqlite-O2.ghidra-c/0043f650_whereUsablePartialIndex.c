
undefined8 whereUsablePartialIndex(int param_1,int param_2,undefined8 *param_3,char *param_4)

{
  char cVar1;
  long lVar2;
  int iVar3;
  long *plVar4;
  undefined8 uVar5;
  long *plVar6;
  
  plVar6 = *(long **)*param_3;
  cVar1 = *param_4;
  while (cVar1 == ',') {
    iVar3 = whereUsablePartialIndex(param_1,param_2,param_3,*(undefined8 *)(param_4 + 0x10));
    if (iVar3 == 0) {
      return 0;
    }
    param_4 = *(char **)(param_4 + 0x18);
    cVar1 = *param_4;
  }
  plVar4 = (long *)0x0;
  if ((*(byte *)(*plVar6 + 0x32) & 0x80) == 0) {
    plVar4 = plVar6;
  }
  if (0 < *(int *)((long)param_3 + 0x14)) {
    plVar6 = (long *)param_3[4];
    iVar3 = 0;
    do {
      lVar2 = *plVar6;
      if ((*(byte *)(lVar2 + 4) & 1) == 0) {
        if (param_2 == 0) goto LAB_0043f6f1;
      }
      else if (*(int *)(lVar2 + 0x34) == param_1) {
LAB_0043f6f1:
        uVar5 = sqlite3ExprImpliesExpr(plVar4,lVar2,param_4,param_1);
        if (((int)uVar5 != 0) && ((*(byte *)((long)plVar6 + 0x12) & 0x80) == 0)) {
          return uVar5;
        }
      }
      iVar3 = iVar3 + 1;
      plVar6 = plVar6 + 7;
    } while (iVar3 < *(int *)((long)param_3 + 0x14));
  }
  return 0;
}

