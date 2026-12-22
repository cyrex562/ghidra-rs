
void substSelect_part_0(undefined8 param_1,long param_2,int param_3)

{
  int *piVar1;
  int *piVar2;
  undefined8 uVar3;
  int *piVar4;
  int iVar5;
  int *piVar6;
  int iVar7;
  
  do {
    piVar1 = *(int **)(param_2 + 0x20);
    if ((piVar1 != (int *)0x0) && (0 < *piVar1)) {
      iVar5 = 0;
      piVar4 = piVar1 + 2;
      do {
        iVar5 = iVar5 + 1;
        uVar3 = substExpr(param_1,*(undefined8 *)piVar4);
        *(undefined8 *)piVar4 = uVar3;
        piVar4 = piVar4 + 6;
      } while (iVar5 < *piVar1);
    }
    piVar1 = *(int **)(param_2 + 0x38);
    if ((piVar1 != (int *)0x0) && (0 < *piVar1)) {
      iVar5 = 0;
      piVar4 = piVar1 + 2;
      do {
        iVar5 = iVar5 + 1;
        uVar3 = substExpr(param_1,*(undefined8 *)piVar4);
        *(undefined8 *)piVar4 = uVar3;
        piVar4 = piVar4 + 6;
      } while (iVar5 < *piVar1);
    }
    piVar1 = *(int **)(param_2 + 0x48);
    if ((piVar1 != (int *)0x0) && (0 < *piVar1)) {
      iVar5 = 0;
      piVar4 = piVar1 + 2;
      do {
        iVar5 = iVar5 + 1;
        uVar3 = substExpr(param_1,*(undefined8 *)piVar4);
        *(undefined8 *)piVar4 = uVar3;
        piVar4 = piVar4 + 6;
      } while (iVar5 < *piVar1);
    }
    uVar3 = substExpr(param_1,*(undefined8 *)(param_2 + 0x40));
    *(undefined8 *)(param_2 + 0x40) = uVar3;
    uVar3 = substExpr(param_1,*(undefined8 *)(param_2 + 0x30));
    *(undefined8 *)(param_2 + 0x30) = uVar3;
    piVar1 = *(int **)(param_2 + 0x28);
    iVar5 = *piVar1;
    if (0 < iVar5) {
      piVar4 = piVar1 + 2;
      do {
        if (*(long *)(piVar4 + 10) != 0) {
          substSelect_part_0(param_1,*(long *)(piVar4 + 10),1);
        }
        if ((((*(byte *)((long)piVar4 + 0x3d) & 4) != 0) &&
            (piVar2 = *(int **)(piVar4 + 0x18), piVar2 != (int *)0x0)) && (0 < *piVar2)) {
          iVar7 = 0;
          piVar6 = piVar2 + 2;
          do {
            iVar7 = iVar7 + 1;
            uVar3 = substExpr(param_1,*(undefined8 *)piVar6);
            *(undefined8 *)piVar6 = uVar3;
            piVar6 = piVar6 + 6;
          } while (iVar7 < *piVar2);
        }
        piVar4 = piVar4 + 0x1c;
      } while (piVar4 != piVar1 + (ulong)(iVar5 - 1) * 0x1c + 0x1e);
    }
  } while ((param_3 != 0) && (param_2 = *(long *)(param_2 + 0x50), param_2 != 0));
  return;
}

