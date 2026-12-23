
void substSelect(undefined8 param_1,long param_2,int param_3)

{
  bool bVar1;
  int iVar2;
  undefined8 uVar3;
  int iVar4;
  int *piVar5;
  long lVar6;
  long lVar7;
  int *piVar8;
  
  if (param_2 != 0) {
    do {
      piVar5 = *(int **)(param_2 + 0x20);
      if ((piVar5 != (int *)0x0) && (0 < *piVar5)) {
        lVar6 = 0;
        lVar7 = 8;
        do {
          uVar3 = substExpr(param_1,*(undefined8 *)((long)piVar5 + lVar7));
          iVar4 = *piVar5;
          lVar6 = lVar6 + 1;
          *(undefined8 *)((long)piVar5 + lVar7) = uVar3;
          lVar7 = lVar7 + 0x18;
        } while (lVar6 < iVar4);
      }
      piVar5 = *(int **)(param_2 + 0x38);
      if ((piVar5 != (int *)0x0) && (0 < *piVar5)) {
        lVar6 = 0;
        lVar7 = 8;
        do {
          uVar3 = substExpr(param_1,*(undefined8 *)((long)piVar5 + lVar7));
          iVar4 = *piVar5;
          lVar6 = lVar6 + 1;
          *(undefined8 *)((long)piVar5 + lVar7) = uVar3;
          lVar7 = lVar7 + 0x18;
        } while (lVar6 < iVar4);
      }
      piVar5 = *(int **)(param_2 + 0x48);
      if ((piVar5 != (int *)0x0) && (0 < *piVar5)) {
        lVar6 = 0;
        lVar7 = 8;
        do {
          uVar3 = substExpr(param_1,*(undefined8 *)((long)piVar5 + lVar7));
          iVar4 = *piVar5;
          lVar6 = lVar6 + 1;
          *(undefined8 *)((long)piVar5 + lVar7) = uVar3;
          lVar7 = lVar7 + 0x18;
        } while (lVar6 < iVar4);
      }
      uVar3 = substExpr(param_1,*(undefined8 *)(param_2 + 0x40));
      *(undefined8 *)(param_2 + 0x40) = uVar3;
      uVar3 = substExpr(param_1,*(undefined8 *)(param_2 + 0x30));
      *(undefined8 *)(param_2 + 0x30) = uVar3;
      iVar4 = **(int **)(param_2 + 0x28);
      if (0 < iVar4) {
        piVar5 = *(int **)(param_2 + 0x28) + 2;
        do {
          substSelect(param_1,*(undefined8 *)(piVar5 + 10),1);
          if ((((*(ushort *)((long)piVar5 + 0x3d) >> 2 & 1) != 0) &&
              (piVar8 = *(int **)(piVar5 + 0x18), piVar8 != (int *)0x0)) && (0 < *piVar8)) {
            lVar6 = 0;
            lVar7 = 8;
            do {
              uVar3 = substExpr(param_1,*(undefined8 *)((long)piVar8 + lVar7));
              iVar2 = *piVar8;
              lVar6 = lVar6 + 1;
              *(undefined8 *)((long)piVar8 + lVar7) = uVar3;
              lVar7 = lVar7 + 0x18;
            } while (lVar6 < iVar2);
          }
          iVar2 = iVar4 + -1;
          piVar5 = piVar5 + 0x1c;
          bVar1 = 0 < iVar4;
          iVar4 = iVar2;
        } while (iVar2 != 0 && bVar1);
      }
    } while ((param_3 != 0) && (param_2 = *(long *)(param_2 + 0x50), param_2 != 0));
  }
  return;
}

