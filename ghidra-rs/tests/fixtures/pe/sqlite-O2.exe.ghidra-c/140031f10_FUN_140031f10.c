
void FUN_140031f10(int *param_1)

{
  undefined8 *puVar1;
  longlong lVar2;
  longlong lVar3;
  longlong *plVar4;
  int iVar5;
  longlong lVar6;
  longlong lVar7;
  
  if (param_1 == (int *)0x0) {
    return;
  }
  if (0 < *param_1) {
    lVar6 = 0x48;
    lVar7 = 0;
    do {
      lVar2 = *(longlong *)(param_1 + 6);
      lVar3 = *(longlong *)(lVar2 + -0x28 + lVar6);
      if (lVar3 != 0) {
        if (DAT_14011ca28 != 0) {
          iVar5 = (*DAT_14011ca60)(lVar3);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(lVar3);
      }
      lVar3 = *(longlong *)(lVar2 + -0x18 + lVar6);
      if (lVar3 != 0) {
        if (DAT_14011ca28 != 0) {
          iVar5 = (*DAT_14011ca60)(lVar3);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(lVar3);
      }
      if (*(longlong *)(lVar2 + -8 + lVar6) != 0) {
        plVar4 = *(longlong **)(lVar2 + -0x30 + lVar6);
        (**(code **)(*plVar4 + 0x90))(plVar4,0);
      }
      lVar3 = *(longlong *)(lVar2 + lVar6);
      if (lVar3 != 0) {
        FUN_140031f10(*(int **)(lVar3 + 8));
        if (DAT_14011ca28 != 0) {
          iVar5 = (*DAT_14011ca60)(lVar3);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(lVar3);
      }
      puVar1 = (undefined8 *)(lVar2 + lVar6);
      puVar1[-1] = 0;
      *puVar1 = 0;
      puVar1[-3] = 0;
      puVar1[-2] = 0;
      puVar1[-5] = 0;
      puVar1[-4] = 0;
      puVar1[-7] = 0;
      puVar1[-6] = 0;
      puVar1[-9] = 0;
      puVar1[-8] = 0;
      lVar7 = lVar7 + 1;
      lVar6 = lVar6 + 0x50;
    } while (lVar7 < *param_1);
  }
  if (DAT_14011ca28 != 0) {
    iVar5 = (*DAT_14011ca60)(param_1);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x00014003208a. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_1);
  return;
}

