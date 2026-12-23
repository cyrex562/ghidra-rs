
void FUN_1400d0320(longlong *param_1)

{
  uint uVar1;
  uint uVar2;
  longlong lVar3;
  longlong lVar4;
  undefined8 *puVar5;
  longlong lVar6;
  longlong lVar7;
  int iVar8;
  int iVar9;
  ulonglong uVar10;
  uint uVar11;
  
  lVar3 = *param_1;
  if ((int)param_1[7] != 0) {
    uVar1 = *(uint *)((longlong)param_1 + 0x2c);
    uVar2 = *(uint *)((longlong)param_1 + 0x3c);
    uVar11 = (uVar2 >> 1) - 1;
    if (uVar1 < uVar2) {
      uVar11 = uVar1;
    }
    uVar10 = (ulonglong)(uVar2 >> 1);
    if (uVar1 < uVar2) {
      uVar10 = 0;
    }
    while( true ) {
      lVar4 = param_1[8];
      while (puVar5 = *(undefined8 **)(lVar4 + uVar10 * 8), puVar5 != (undefined8 *)0x0) {
        *(int *)(param_1 + 7) = (int)param_1[7] + -1;
        *(undefined8 *)(lVar4 + uVar10 * 8) = puVar5[3];
        lVar6 = puVar5[5];
        if (lVar6 != 0) {
          lVar7 = puVar5[6];
          *(longlong *)(lVar7 + 0x28) = lVar6;
          *(longlong *)(lVar6 + 0x30) = lVar7;
          puVar5[5] = 0;
          *(int *)(puVar5[4] + 0x34) = *(int *)(puVar5[4] + 0x34) + -1;
        }
        FUN_1400d06d0(puVar5);
      }
      if ((uint)uVar10 == uVar11) break;
      uVar10 = (ulonglong)((uint)uVar10 + 1) % (ulonglong)*(uint *)((longlong)param_1 + 0x3c);
    }
  }
  iVar8 = *(int *)(lVar3 + 8) - *(int *)((longlong)param_1 + 0x24);
  *(int *)(lVar3 + 8) = iVar8;
  iVar9 = *(int *)(lVar3 + 0xc) - (int)param_1[4];
  *(int *)(lVar3 + 0xc) = iVar9;
  *(int *)(lVar3 + 0x10) = (iVar8 - iVar9) + 10;
  FUN_1400d05f0(param_1);
  lVar3 = param_1[10];
  if (lVar3 != 0) {
    if (DAT_14011ca28 != 0) {
      iVar8 = (*DAT_14011ca60)(lVar3);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar3);
  }
  lVar3 = param_1[8];
  if (lVar3 != 0) {
    if (DAT_14011ca28 != 0) {
      iVar8 = (*DAT_14011ca60)(lVar3);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar3);
  }
  if (DAT_14011ca28 != 0) {
    iVar8 = (*DAT_14011ca60)(param_1);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0001400d048f. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_1);
  return;
}

