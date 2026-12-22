
undefined8 exprNodeIsConstantOrGroupBy(undefined8 *param_1,long param_2)

{
  int *piVar1;
  long *plVar2;
  int iVar3;
  long lVar4;
  undefined8 uVar5;
  int iVar6;
  long *plVar7;
  
  piVar1 = (int *)param_1[5];
  if (0 < *piVar1) {
    plVar7 = (long *)(piVar1 + 2);
    iVar6 = 0;
    do {
      lVar4 = *plVar7;
      if ((lVar4 == 0) || (param_2 == 0)) {
        if (param_2 == lVar4) goto LAB_0043e4b8;
      }
      else {
        iVar3 = sqlite3ExprCompare_part_0(0,param_2,lVar4,0xffffffff);
        if (iVar3 != 2) {
LAB_0043e4b8:
          plVar2 = (long *)*param_1;
          lVar4 = sqlite3ExprCollSeq(plVar2,lVar4);
          if (((lVar4 == 0) && (lVar4 = *(long *)(*plVar2 + 0x10), lVar4 == 0)) ||
             (*(code **)(lVar4 + 0x18) == binCollFunc)) {
            return 1;
          }
        }
      }
      iVar6 = iVar6 + 1;
      plVar7 = plVar7 + 3;
    } while (iVar6 < *piVar1);
  }
  if ((*(byte *)(param_2 + 5) & 8) == 0) {
    uVar5 = exprNodeIsConstant(param_1,param_2);
    return uVar5;
  }
  *(undefined2 *)((long)param_1 + 0x24) = 0;
  return 2;
}

