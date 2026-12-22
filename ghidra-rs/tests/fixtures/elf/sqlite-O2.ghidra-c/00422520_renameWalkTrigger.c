
void renameWalkTrigger(undefined8 param_1,long param_2)

{
  long lVar1;
  undefined8 *puVar2;
  int iVar3;
  long lVar4;
  int *piVar5;
  int iVar6;
  long *plVar7;
  
  if (*(long *)(param_2 + 0x18) != 0) {
    walkExpr();
  }
  lVar1 = *(long *)(param_2 + 0x38);
  do {
    if (lVar1 == 0) {
      return;
    }
    sqlite3WalkSelect(param_1,*(undefined8 *)(lVar1 + 0x10));
    if (*(long *)(lVar1 + 0x28) != 0) {
      walkExpr(param_1);
    }
    piVar5 = *(int **)(lVar1 + 0x30);
    if ((piVar5 != (int *)0x0) && (iVar6 = *piVar5, 0 < iVar6)) {
      plVar7 = (long *)(piVar5 + 2);
      do {
        if ((*plVar7 != 0) && (iVar3 = walkExpr(param_1), iVar3 != 0)) break;
        plVar7 = plVar7 + 3;
      } while (plVar7 != (long *)(piVar5 + (ulong)(iVar6 - 1) * 6 + 8));
    }
    puVar2 = *(undefined8 **)(lVar1 + 0x40);
    if (puVar2 != (undefined8 *)0x0) {
      piVar5 = (int *)*puVar2;
      if ((piVar5 != (int *)0x0) && (iVar6 = *piVar5, 0 < iVar6)) {
        plVar7 = (long *)(piVar5 + 2);
        do {
          if ((*plVar7 != 0) && (iVar3 = walkExpr(param_1), iVar3 != 0)) break;
          plVar7 = plVar7 + 3;
        } while ((long *)(piVar5 + (ulong)(iVar6 - 1) * 6 + 8) != plVar7);
      }
      piVar5 = (int *)puVar2[2];
      if ((piVar5 != (int *)0x0) && (iVar6 = *piVar5, 0 < iVar6)) {
        plVar7 = (long *)(piVar5 + 2);
        do {
          if ((*plVar7 != 0) && (iVar3 = walkExpr(param_1), iVar3 != 0)) break;
          plVar7 = plVar7 + 3;
        } while (plVar7 != (long *)(piVar5 + (ulong)(iVar6 - 1) * 6 + 8));
      }
      if (puVar2[3] != 0) {
        walkExpr(param_1);
      }
      if (puVar2[1] != 0) {
        walkExpr(param_1);
      }
    }
    piVar5 = *(int **)(lVar1 + 0x20);
    if ((piVar5 != (int *)0x0) && (0 < *piVar5)) {
      iVar6 = 0;
      do {
        lVar4 = (long)iVar6;
        iVar6 = iVar6 + 1;
        sqlite3WalkSelect(param_1,*(undefined8 *)(piVar5 + lVar4 * 0x1c + 0xc));
        piVar5 = *(int **)(lVar1 + 0x20);
      } while (iVar6 < *piVar5);
    }
    lVar1 = *(long *)(lVar1 + 0x50);
  } while( true );
}

