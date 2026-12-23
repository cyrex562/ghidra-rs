
void resetAccumulator(long *param_1,long param_2)

{
  undefined4 uVar1;
  undefined4 uVar2;
  int iVar3;
  undefined8 uVar4;
  int *piVar5;
  undefined8 *puVar6;
  long lVar7;
  int iVar8;
  int *piVar9;
  
  if (((*(int *)(param_2 + 0x38) + *(int *)(param_2 + 0x28) != 0) && ((int)param_1[6] == 0)) &&
     (*(char *)(*param_1 + 99) == '\0')) {
    lVar7 = param_1[2];
    uVar1 = *(undefined4 *)(param_2 + 0x10);
    uVar2 = *(undefined4 *)(param_2 + 0x14);
    iVar8 = *(int *)(lVar7 + 0x98);
    if (iVar8 < *(int *)(lVar7 + 0x9c)) {
      puVar6 = (undefined8 *)(*(long *)(lVar7 + 0x90) + (long)iVar8 * 0x18);
      *(int *)(lVar7 + 0x98) = iVar8 + 1;
      *puVar6 = 0x49;
      *(undefined4 *)(puVar6 + 1) = uVar1;
      *(undefined4 *)((long)puVar6 + 0xc) = uVar2;
      puVar6[2] = 0;
    }
    else {
      growOp3(lVar7,0x49,0);
    }
    if (0 < *(int *)(param_2 + 0x38)) {
      iVar8 = 0;
      piVar9 = (int *)(*(long *)(param_2 + 0x30) + 0x14);
      do {
        if (-1 < *piVar9) {
          piVar5 = *(int **)(*(long *)(piVar9 + -5) + 0x20);
          if ((piVar5 == (int *)0x0) || (*piVar5 != 1)) {
            sqlite3ErrorMsg(param_1,"DISTINCT aggregates must have exactly one argument");
            *piVar9 = -1;
          }
          else {
            uVar4 = sqlite3KeyInfoFromExprList(param_1,piVar5,0,0);
            iVar3 = sqlite3VdbeAddOp4(lVar7,0x73,*piVar9,0,0,uVar4,0xfffffff7);
            piVar9[1] = iVar3;
            sqlite3VdbeExplain(param_1,0,"USE TEMP B-TREE FOR %s(DISTINCT)",
                               *(undefined8 *)(*(long *)(piVar9 + -3) + 0x38));
          }
        }
        iVar8 = iVar8 + 1;
        piVar9 = piVar9 + 8;
      } while (iVar8 < *(int *)(param_2 + 0x38));
    }
  }
  return;
}

