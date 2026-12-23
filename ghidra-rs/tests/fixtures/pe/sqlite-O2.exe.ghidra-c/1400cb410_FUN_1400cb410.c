
void FUN_1400cb410(longlong *param_1,longlong param_2)

{
  undefined8 *puVar1;
  uint uVar2;
  int *piVar3;
  longlong *plVar4;
  longlong lVar5;
  longlong lVar6;
  longlong lVar7;
  int iVar8;
  
  if (*(longlong *)(param_2 + 0x18) != 0) {
    FUN_14007c080((longlong)param_1,*(longlong *)(param_2 + 0x18));
  }
  for (lVar6 = *(longlong *)(param_2 + 0x38); lVar6 != 0; lVar6 = *(longlong *)(lVar6 + 0x50)) {
    FUN_14007c190(param_1,*(longlong *)(lVar6 + 0x10));
    if (*(longlong *)(lVar6 + 0x28) != 0) {
      FUN_14007c080((longlong)param_1,*(longlong *)(lVar6 + 0x28));
    }
    piVar3 = *(int **)(lVar6 + 0x30);
    if ((piVar3 != (int *)0x0) && (iVar8 = *piVar3, 0 < iVar8)) {
      plVar4 = (longlong *)(piVar3 + 2);
      for (; ((*plVar4 == 0 || (uVar2 = FUN_14007c080((longlong)param_1,*plVar4), uVar2 == 0)) &&
             (1 < iVar8)); iVar8 = iVar8 + -1) {
        plVar4 = plVar4 + 4;
      }
    }
    puVar1 = *(undefined8 **)(lVar6 + 0x40);
    if (puVar1 != (undefined8 *)0x0) {
      piVar3 = (int *)*puVar1;
      if ((piVar3 != (int *)0x0) && (iVar8 = *piVar3, 0 < iVar8)) {
        plVar4 = (longlong *)(piVar3 + 2);
        for (; ((*plVar4 == 0 || (uVar2 = FUN_14007c080((longlong)param_1,*plVar4), uVar2 == 0)) &&
               (1 < iVar8)); iVar8 = iVar8 + -1) {
          plVar4 = plVar4 + 4;
        }
      }
      piVar3 = (int *)puVar1[2];
      if ((piVar3 != (int *)0x0) && (iVar8 = *piVar3, 0 < iVar8)) {
        plVar4 = (longlong *)(piVar3 + 2);
        for (; ((*plVar4 == 0 || (uVar2 = FUN_14007c080((longlong)param_1,*plVar4), uVar2 == 0)) &&
               (1 < iVar8)); iVar8 = iVar8 + -1) {
          plVar4 = plVar4 + 4;
        }
      }
      if (puVar1[3] != 0) {
        FUN_14007c080((longlong)param_1,puVar1[3]);
      }
      if (puVar1[1] != 0) {
        FUN_14007c080((longlong)param_1,puVar1[1]);
      }
    }
    piVar3 = *(int **)(lVar6 + 0x20);
    if ((piVar3 != (int *)0x0) && (0 < *piVar3)) {
      lVar5 = 0x30;
      lVar7 = 0;
      do {
        FUN_14007c190(param_1,*(longlong *)((longlong)piVar3 + lVar5));
        lVar7 = lVar7 + 1;
        piVar3 = *(int **)(lVar6 + 0x20);
        lVar5 = lVar5 + 0x70;
      } while (lVar7 < *piVar3);
    }
  }
  return;
}

