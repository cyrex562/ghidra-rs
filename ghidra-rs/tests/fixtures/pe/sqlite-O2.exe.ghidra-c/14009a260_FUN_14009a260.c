
void FUN_14009a260(undefined8 *param_1,longlong param_2,int param_3)

{
  bool bVar1;
  byte *pbVar2;
  longlong lVar3;
  int *piVar4;
  int *piVar5;
  int iVar6;
  int iVar7;
  int *piVar8;
  
  if (param_2 != 0) {
    do {
      piVar5 = *(int **)(param_2 + 0x20);
      if ((piVar5 != (int *)0x0) && (0 < *piVar5)) {
        piVar8 = piVar5 + 2;
        lVar3 = 0;
        do {
          pbVar2 = FUN_14009a5a0(param_1,*(byte **)piVar8);
          *(byte **)piVar8 = pbVar2;
          lVar3 = lVar3 + 1;
          piVar8 = piVar8 + 8;
        } while (lVar3 < *piVar5);
      }
      piVar5 = *(int **)(param_2 + 0x38);
      if ((piVar5 != (int *)0x0) && (0 < *piVar5)) {
        piVar8 = piVar5 + 2;
        lVar3 = 0;
        do {
          pbVar2 = FUN_14009a5a0(param_1,*(byte **)piVar8);
          *(byte **)piVar8 = pbVar2;
          lVar3 = lVar3 + 1;
          piVar8 = piVar8 + 8;
        } while (lVar3 < *piVar5);
      }
      piVar5 = *(int **)(param_2 + 0x48);
      if ((piVar5 != (int *)0x0) && (0 < *piVar5)) {
        piVar8 = piVar5 + 2;
        lVar3 = 0;
        do {
          pbVar2 = FUN_14009a5a0(param_1,*(byte **)piVar8);
          *(byte **)piVar8 = pbVar2;
          lVar3 = lVar3 + 1;
          piVar8 = piVar8 + 8;
        } while (lVar3 < *piVar5);
      }
      pbVar2 = FUN_14009a5a0(param_1,*(byte **)(param_2 + 0x40));
      *(byte **)(param_2 + 0x40) = pbVar2;
      pbVar2 = FUN_14009a5a0(param_1,*(byte **)(param_2 + 0x30));
      *(byte **)(param_2 + 0x30) = pbVar2;
      iVar7 = **(int **)(param_2 + 0x28);
      if (0 < iVar7) {
        piVar5 = *(int **)(param_2 + 0x28) + 2;
        do {
          FUN_14009a260(param_1,*(longlong *)(piVar5 + 10),1);
          if ((((*(byte *)(piVar5 + 0x10) & 4) != 0) &&
              (piVar8 = *(int **)(piVar5 + 0x18), piVar8 != (int *)0x0)) && (0 < *piVar8)) {
            piVar4 = piVar8 + 2;
            lVar3 = 0;
            do {
              pbVar2 = FUN_14009a5a0(param_1,*(byte **)piVar4);
              *(byte **)piVar4 = pbVar2;
              lVar3 = lVar3 + 1;
              piVar4 = piVar4 + 8;
            } while (lVar3 < *piVar8);
          }
          piVar5 = piVar5 + 0x1c;
          iVar6 = iVar7 + -1;
          bVar1 = 0 < iVar7;
          iVar7 = iVar6;
        } while (iVar6 != 0 && bVar1);
      }
    } while ((param_3 != 0) && (param_2 = *(longlong *)(param_2 + 0x50), param_2 != 0));
  }
  return;
}

