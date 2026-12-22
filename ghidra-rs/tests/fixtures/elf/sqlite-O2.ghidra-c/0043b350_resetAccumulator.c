
void resetAccumulator(long *param_1,long param_2)

{
  undefined4 uVar1;
  long lVar2;
  int *piVar3;
  long lVar4;
  int iVar5;
  undefined8 uVar6;
  long lVar7;
  long *plVar8;
  int iVar9;
  
  if (*(int *)(param_2 + 0x28) + *(int *)(param_2 + 0x38) == 0) {
    return;
  }
  if (((int)param_1[6] == 0) && (*(char *)(*param_1 + 99) == '\0')) {
    lVar2 = param_1[2];
    sqlite3VdbeAddOp3(lVar2,0x49,0,*(undefined4 *)(param_2 + 0x10),*(undefined4 *)(param_2 + 0x14));
    if (0 < *(int *)(param_2 + 0x38)) {
      plVar8 = *(long **)(param_2 + 0x30);
      iVar9 = 0;
      do {
        if (-1 < *(int *)((long)plVar8 + 0x14)) {
          piVar3 = *(int **)(*plVar8 + 0x20);
          if ((piVar3 == (int *)0x0) || (*piVar3 != 1)) {
            sqlite3ErrorMsg(param_1,"DISTINCT aggregates must have exactly one argument");
            *(undefined4 *)((long)plVar8 + 0x14) = 0xffffffff;
          }
          else {
            uVar6 = sqlite3KeyInfoFromExprList(param_1,piVar3,0,0);
            uVar1 = *(undefined4 *)((long)plVar8 + 0x14);
            iVar5 = *(int *)(lVar2 + 0x98);
            if (iVar5 < *(int *)(lVar2 + 0x9c)) {
              *(int *)(lVar2 + 0x98) = iVar5 + 1;
              lVar7 = (long)iVar5;
              lVar4 = *(long *)(lVar2 + 0x90);
              *(undefined4 *)(lVar4 + 4 + lVar7 * 0x18) = uVar1;
              *(undefined8 *)(lVar4 + 8 + lVar7 * 0x18) = 0;
              *(undefined8 *)(lVar4 + 0x10 + lVar7 * 0x18) = 0;
              *(undefined4 *)(lVar4 + lVar7 * 0x18) = 0x73;
            }
            else {
              iVar5 = growOp3(lVar2,0x73,uVar1,0,0);
            }
            sqlite3VdbeChangeP4(lVar2,iVar5,uVar6,0xfffffff7);
            *(int *)(plVar8 + 3) = iVar5;
            sqlite3VdbeExplain(param_1,0,"USE TEMP B-TREE FOR %s(DISTINCT)");
          }
        }
        iVar9 = iVar9 + 1;
        plVar8 = plVar8 + 4;
      } while (iVar9 < *(int *)(param_2 + 0x38));
    }
  }
  return;
}

