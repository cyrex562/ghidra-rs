
void FUN_1400ade30(undefined8 *param_1,undefined4 param_2,int param_3)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  longlong *plVar4;
  longlong lVar5;
  longlong *plVar6;
  longlong lVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  
  lVar7 = param_1[1];
  piVar3 = *(int **)(lVar7 + 0x18);
  if (piVar3 != (int *)0x0) {
    plVar4 = (longlong *)*param_1;
    plVar6 = (longlong *)plVar4[2];
    if (plVar6 == (longlong *)0x0) {
      if ((plVar4[0x14] == 0) && ((*(byte *)(*plVar4 + 0x5c) & 8) == 0)) {
        *(undefined1 *)((longlong)plVar4 + 0x23) = 1;
      }
      plVar6 = FUN_1400119b0(plVar4);
    }
    if (*(int **)(lVar7 + 0x10) == (int *)0x0) {
      iVar10 = 0;
      iVar1 = *piVar3;
    }
    else {
      iVar10 = **(int **)(lVar7 + 0x10);
      iVar1 = *piVar3;
    }
    if (0 < iVar1) {
      iVar1 = *(int *)(lVar7 + 0x78);
      iVar9 = 0;
      do {
        iVar8 = iVar10 + iVar1 + iVar9;
        iVar2 = (int)plVar6[0x13];
        lVar7 = (longlong)iVar2;
        if (iVar2 < *(int *)((longlong)plVar6 + 0x9c)) {
          *(int *)(plVar6 + 0x13) = iVar2 + 1;
          lVar5 = plVar6[0x12];
          *(undefined4 *)(lVar5 + lVar7 * 0x18) = 0x5c;
          *(undefined4 *)(lVar5 + 4 + lVar7 * 0x18) = param_2;
          *(int *)(lVar5 + 8 + lVar7 * 0x18) = iVar8;
          *(int *)(lVar5 + 0xc + lVar7 * 0x18) = param_3 + iVar9;
          *(undefined8 *)(lVar5 + 0x10 + lVar7 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar6,0x5c,param_2,iVar8,param_3 + iVar9);
        }
        iVar9 = iVar9 + 1;
      } while (iVar9 < *piVar3);
    }
  }
  return;
}

