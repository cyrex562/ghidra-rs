
void renameWalkTrigger(undefined8 param_1,long param_2)

{
  int iVar1;
  int *piVar2;
  long lVar3;
  int iVar4;
  undefined8 *puVar5;
  long lVar6;
  long *plVar7;
  long lVar8;
  
  if (*(long *)(param_2 + 0x18) != 0) {
    walkExpr(param_1);
  }
  for (lVar3 = *(long *)(param_2 + 0x38); lVar3 != 0; lVar3 = *(long *)(lVar3 + 0x50)) {
    sqlite3WalkSelect(param_1,*(undefined8 *)(lVar3 + 0x10));
    if (*(long *)(lVar3 + 0x28) != 0) {
      walkExpr(param_1);
    }
    piVar2 = *(int **)(lVar3 + 0x30);
    if ((piVar2 != (int *)0x0) && (iVar4 = *piVar2, 0 < iVar4)) {
      plVar7 = (long *)(piVar2 + 2);
      for (; ((*plVar7 == 0 || (iVar1 = walkExpr(param_1), iVar1 == 0)) && (1 < iVar4));
          iVar4 = iVar4 + -1) {
        plVar7 = plVar7 + 3;
      }
    }
    puVar5 = *(undefined8 **)(lVar3 + 0x40);
    if (puVar5 != (undefined8 *)0x0) {
      piVar2 = (int *)*puVar5;
      if ((piVar2 != (int *)0x0) && (iVar4 = *piVar2, 0 < iVar4)) {
        plVar7 = (long *)(piVar2 + 2);
        for (; ((*plVar7 == 0 || (iVar1 = walkExpr(param_1), iVar1 == 0)) && (1 < iVar4));
            iVar4 = iVar4 + -1) {
          plVar7 = plVar7 + 3;
        }
      }
      piVar2 = (int *)puVar5[2];
      if ((piVar2 != (int *)0x0) && (iVar4 = *piVar2, 0 < iVar4)) {
        plVar7 = (long *)(piVar2 + 2);
        for (; ((*plVar7 == 0 || (iVar1 = walkExpr(param_1), iVar1 == 0)) && (1 < iVar4));
            iVar4 = iVar4 + -1) {
          plVar7 = plVar7 + 3;
        }
      }
      if (puVar5[3] != 0) {
        walkExpr(param_1);
      }
      if (puVar5[1] != 0) {
        walkExpr(param_1);
      }
    }
    piVar2 = *(int **)(lVar3 + 0x20);
    if ((piVar2 != (int *)0x0) && (0 < *piVar2)) {
      lVar6 = 0;
      lVar8 = 0x30;
      do {
        sqlite3WalkSelect(param_1,*(undefined8 *)((long)piVar2 + lVar8));
        piVar2 = *(int **)(lVar3 + 0x20);
        lVar6 = lVar6 + 1;
        lVar8 = lVar8 + 0x70;
      } while (lVar6 < *piVar2);
    }
  }
  return;
}

