
undefined8 whereUsablePartialIndex(int param_1,int param_2,undefined8 *param_3,char *param_4)

{
  char cVar1;
  int iVar2;
  undefined8 uVar3;
  long lVar4;
  long *plVar5;
  long *plVar6;
  int iVar7;
  
  plVar5 = *(long **)*param_3;
  cVar1 = *param_4;
  while (cVar1 == ',') {
    uVar3 = whereUsablePartialIndex(param_1,param_2,param_3,*(undefined8 *)(param_4 + 0x10));
    if ((int)uVar3 == 0) {
      return uVar3;
    }
    param_4 = *(char **)(param_4 + 0x18);
    cVar1 = *param_4;
  }
  if ((*(byte *)(*plVar5 + 0x32) & 0x80) != 0) {
    plVar5 = (long *)0x0;
  }
  if (0 < *(int *)((long)param_3 + 0x14)) {
    plVar6 = (long *)param_3[4];
    iVar7 = 0;
    do {
      lVar4 = *plVar6;
      if ((*(byte *)(lVar4 + 4) & 1) == 0) {
        if (param_2 == 0) goto LAB_010ce2a4;
      }
      else if (*(int *)(lVar4 + 0x34) == param_1) {
LAB_010ce2a4:
        iVar2 = sqlite3ExprImpliesExpr(plVar5,lVar4,param_4,param_1);
        if ((iVar2 != 0) && ((*(ushort *)((long)plVar6 + 0x12) >> 7 & 1) == 0)) {
          return 1;
        }
      }
      iVar7 = iVar7 + 1;
      plVar6 = plVar6 + 7;
    } while (iVar7 < *(int *)((long)param_3 + 0x14));
  }
  return 0;
}

