
void FUN_1400741f0(ulonglong *param_1,undefined4 param_2,int param_3,undefined8 *param_4,int param_5
                  )

{
  short sVar1;
  undefined4 uVar2;
  longlong *plVar3;
  longlong lVar4;
  int iVar5;
  int *piVar6;
  longlong lVar7;
  undefined1 uVar8;
  longlong lVar9;
  
  plVar3 = (longlong *)param_1[2];
  if ((param_3 != 1) &&
     (*(char *)(*(longlong *)(*(longlong *)(*param_1 + 0x20) + 8 + (longlong)param_3 * 0x20) + 0x11)
      != '\0')) {
    FUN_1400745f0((longlong *)param_1,param_3,*(int *)(param_4 + 5),param_5 == 0x65,*param_4);
  }
  uVar8 = (undefined1)param_5;
  if ((*(byte *)(param_4 + 6) & 0x80) == 0) {
    uVar2 = *(undefined4 *)(param_4 + 5);
    sVar1 = *(short *)(param_4 + 7);
    iVar5 = (int)plVar3[0x13];
    if (iVar5 < *(int *)((longlong)plVar3 + 0x9c)) {
      lVar7 = (longlong)iVar5;
      *(int *)(plVar3 + 0x13) = iVar5 + 1;
      lVar9 = plVar3[0x12];
      *(undefined1 *)(lVar9 + lVar7 * 0x18) = uVar8;
      *(undefined2 *)(lVar9 + 2 + lVar7 * 0x18) = 0;
      *(undefined4 *)(lVar9 + 4 + lVar7 * 0x18) = param_2;
      *(undefined4 *)(lVar9 + 8 + lVar7 * 0x18) = uVar2;
      *(int *)(lVar9 + 0xc + lVar7 * 0x18) = param_3;
      *(undefined8 *)(lVar9 + 0x10 + lVar7 * 0x18) = 0;
      *(undefined1 *)(lVar9 + 1 + lVar7 * 0x18) = 0;
    }
    else {
      iVar5 = FUN_1400535b0((longlong)plVar3,uVar8,param_2,uVar2,param_3);
    }
    if (*(char *)(*plVar3 + 99) == '\0') {
      lVar9 = plVar3[0x12];
      *(undefined1 *)(lVar9 + 1 + (longlong)iVar5 * 0x18) = 0xfd;
      *(int *)(lVar9 + 0x10 + (longlong)iVar5 * 0x18) = (int)sVar1;
    }
  }
  else {
    for (lVar9 = param_4[2]; lVar9 != 0; lVar9 = *(longlong *)(lVar9 + 0x28)) {
      if ((*(uint *)(lVar9 + 100) & 3) == 2) goto LAB_1400742e8;
    }
    lVar9 = 0;
LAB_1400742e8:
    uVar2 = *(undefined4 *)(lVar9 + 0x58);
    iVar5 = (int)plVar3[0x13];
    lVar7 = (longlong)iVar5;
    if (iVar5 < *(int *)((longlong)plVar3 + 0x9c)) {
      *(int *)(plVar3 + 0x13) = iVar5 + 1;
      lVar4 = plVar3[0x12];
      *(undefined1 *)(lVar4 + lVar7 * 0x18) = uVar8;
      *(undefined2 *)(lVar4 + 2 + lVar7 * 0x18) = 0;
      *(undefined4 *)(lVar4 + 4 + lVar7 * 0x18) = param_2;
      *(undefined4 *)(lVar4 + 8 + lVar7 * 0x18) = uVar2;
      *(int *)(lVar4 + 0xc + lVar7 * 0x18) = param_3;
      *(undefined8 *)(lVar4 + 0x10 + lVar7 * 0x18) = 0;
      *(undefined1 *)(lVar4 + 1 + lVar7 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar3,uVar8,param_2,uVar2,param_3);
    }
    plVar3 = (longlong *)param_1[2];
    piVar6 = FUN_140074710(param_1,lVar9);
    if (piVar6 != (int *)0x0) {
      if (*(char *)(*plVar3 + 99) == '\0') {
        lVar9 = plVar3[0x12];
        lVar7 = plVar3[0x13];
        *(undefined1 *)(lVar9 + -0x17 + (longlong)(int)lVar7 * 0x18) = 0xf7;
        *(int **)(lVar9 + -8 + (longlong)(int)lVar7 * 0x18) = piVar6;
      }
      else if ((*(longlong *)(*plVar3 + 0x300) == 0) && (*piVar6 = *piVar6 + -1, *piVar6 == 0)) {
        lVar9 = *(longlong *)(piVar6 + 4);
        if (lVar9 != 0) {
          if (*(longlong *)(lVar9 + 0x300) != 0) {
            FUN_14001cf80(lVar9,(ulonglong)piVar6);
            return;
          }
          if (piVar6 < *(int **)(lVar9 + 0x1f0)) {
            if (*(int **)(lVar9 + 0x1e0) <= piVar6) {
              *(undefined8 *)piVar6 = *(undefined8 *)(lVar9 + 0x1d8);
              *(int **)(lVar9 + 0x1d8) = piVar6;
              return;
            }
            if (*(int **)(lVar9 + 0x1e8) <= piVar6) {
              *(undefined8 *)piVar6 = *(undefined8 *)(lVar9 + 0x1c8);
              *(int **)(lVar9 + 0x1c8) = piVar6;
              return;
            }
          }
        }
        if (DAT_14011ca28 != 0) {
          iVar5 = (*DAT_14011ca60)(piVar6);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
                    /* WARNING: Could not recover jumptable at 0x00014007445f. Too many branches */
                    /* WARNING: Treating indirect jump as call */
        (*DAT_14011ca50)(piVar6);
        return;
      }
    }
  }
  return;
}

