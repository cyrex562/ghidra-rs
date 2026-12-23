
undefined8 exprNodeIsConstantOrGroupBy(undefined8 *param_1,long param_2)

{
  uint uVar1;
  long lVar2;
  undefined8 uVar3;
  long *plVar4;
  int *piVar5;
  long lVar6;
  long lVar7;
  
  piVar5 = (int *)param_1[5];
  if (0 < *piVar5) {
    lVar6 = 0;
    lVar7 = 8;
    do {
      uVar3 = *(undefined8 *)((long)piVar5 + lVar7);
      uVar1 = sqlite3ExprCompare(0,param_2,uVar3,0xffffffff);
      if (uVar1 < 2) {
        plVar4 = (long *)*param_1;
        lVar2 = sqlite3ExprCollSeq(plVar4,uVar3);
        if (((lVar2 == 0) && (lVar2 = *(long *)(*plVar4 + 0x10), lVar2 == 0)) ||
           (*(code **)(lVar2 + 0x18) == binCollFunc)) {
          return 1;
        }
      }
      lVar6 = lVar6 + 1;
      lVar7 = lVar7 + 0x18;
    } while (lVar6 < *piVar5);
  }
  if ((*(byte *)(param_2 + 5) >> 3 & 1) == 0) {
    uVar3 = exprNodeIsConstant(param_1,param_2);
    return uVar3;
  }
  *(undefined2 *)((long)param_1 + 0x24) = 0;
  return 2;
}

