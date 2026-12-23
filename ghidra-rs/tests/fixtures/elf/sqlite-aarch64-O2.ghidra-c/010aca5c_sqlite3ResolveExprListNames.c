
undefined8 sqlite3ResolveExprListNames(long *param_1,int *param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  long *plVar4;
  uint uVar5;
  int iVar6;
  long lVar7;
  uint uVar8;
  long lVar9;
  long lVar10;
  long *local_90;
  code *local_88;
  code *pcStack_80;
  undefined8 local_78;
  long *local_68;
  
  if (param_2 == (int *)0x0) {
    return 0;
  }
  local_88 = resolveExprStep;
  pcStack_80 = resolveSelectStep;
  iVar6 = *param_2;
  plVar4 = (long *)*param_1;
  uVar5 = *(uint *)(param_1 + 5) & 0xf7ff6fef;
  uVar8 = *(uint *)(param_1 + 5) & 0x8009010;
  local_78 = 0;
  *(uint *)(param_1 + 5) = uVar5;
  if (0 < iVar6) {
    lVar9 = 0;
    lVar10 = 8;
    local_90 = plVar4;
    local_68 = param_1;
    do {
      lVar7 = *(long *)((long)param_2 + lVar10);
      if (lVar7 != 0) {
        iVar6 = *(int *)((long)plVar4 + 0x114) + *(int *)(lVar7 + 0x28);
        *(int *)((long)plVar4 + 0x114) = iVar6;
        if (*(int *)(*plVar4 + 0x94) < iVar6) {
          sqlite3ErrorMsg(plVar4,"Expression tree is too large (maximum depth %d)");
          return 2;
        }
        walkExpr(&local_90,lVar7);
        uVar5 = *(uint *)(param_1 + 5);
        uVar2 = uVar5 & 0x8009010;
        *(int *)((long)local_90 + 0x114) = *(int *)((long)local_90 + 0x114) - *(int *)(lVar7 + 0x28)
        ;
        if (uVar2 != 0) {
          uVar3 = *(uint *)(lVar7 + 4);
          uVar1 = uVar5 & 0x8010;
          uVar5 = uVar5 & 0xf7ff6fef;
          uVar8 = uVar2 | uVar8;
          *(uint *)(param_1 + 5) = uVar5;
          *(uint *)(lVar7 + 4) = uVar3 | uVar1;
        }
        if (0 < (int)local_90[6]) {
          return 2;
        }
        iVar6 = *param_2;
        plVar4 = local_90;
      }
      lVar9 = lVar9 + 1;
      lVar10 = lVar10 + 0x18;
    } while (lVar9 < iVar6);
  }
  *(uint *)(param_1 + 5) = uVar5 | uVar8;
  return 0;
}

