
undefined8 FUN_1400149f0(longlong *param_1,uint param_2,longlong param_3,longlong param_4)

{
  int iVar1;
  longlong lVar2;
  undefined8 *puVar3;
  undefined8 uVar4;
  uint uVar5;
  double dVar6;
  longlong *plVar7;
  uint uVar8;
  longlong lVar9;
  ulonglong uVar10;
  undefined8 uVar11;
  
  iVar1 = *(int *)((longlong)param_1 + 0x14);
  uVar5 = param_2 << (param_3 != 0 && iVar1 == 0);
  dVar6 = (double)(ulonglong)uVar5;
  uVar8 = *(int *)((longlong)param_1 + 0x1c) + uVar5;
  plVar7 = (longlong *)(ulonglong)uVar8;
  lVar9 = param_4;
  if (*(uint *)(param_1 + 2) < uVar8) {
    uVar5 = uVar5 + *(uint *)(param_1 + 2) * 2;
    *(uint *)(param_1 + 2) = uVar5;
    dVar6 = (double)((ulonglong)uVar5 << 3);
    lVar2 = FUN_140002de0(*param_1,(ulonglong)dVar6);
    if (lVar2 != 0) {
      *param_1 = lVar2;
      iVar1 = *(int *)((longlong)param_1 + 0x14);
      goto LAB_140014a54;
    }
LAB_140014b81:
    *(undefined4 *)(param_1 + 4) = 7;
LAB_140014b88:
    uVar11 = 1;
  }
  else {
LAB_140014a54:
    if (iVar1 == 0) {
      *(uint *)(param_1 + 3) = param_2;
      if (0 < (int)param_2) {
        uVar10 = 0;
        do {
          puVar3 = FUN_140005e30((undefined1 (*) [16])&DAT_1400fd3c2,
                                 *(double *)(param_4 + uVar10 * 8),plVar7,lVar9);
          if (puVar3 == (undefined8 *)0x0) goto LAB_140014b81;
          dVar6 = (double)(ulonglong)*(uint *)((longlong)param_1 + 0x1c);
          uVar5 = *(uint *)((longlong)param_1 + 0x1c) + 1;
          plVar7 = (longlong *)(ulonglong)uVar5;
          *(uint *)((longlong)param_1 + 0x1c) = uVar5;
          *(undefined8 **)(*param_1 + (longlong)dVar6 * 8) = puVar3;
          uVar10 = uVar10 + 1;
        } while (param_2 != uVar10);
      }
    }
    else if (*(uint *)(param_1 + 3) != param_2) {
      lVar2 = param_1[1];
      if (lVar2 != 0) {
        if (DAT_14011ca28 != 0) {
          iVar1 = (*DAT_14011ca60)(lVar2);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(lVar2);
      }
      puVar3 = FUN_140005e30((undefined1 (*) [16])
                             "sqlite3_get_table() called with two or more incompatible queries",
                             dVar6,plVar7,lVar9);
      param_1[1] = (longlong)puVar3;
      *(undefined4 *)(param_1 + 4) = 1;
      goto LAB_140014b88;
    }
    uVar11 = 0;
    if (param_3 != 0) {
      if (0 < (int)param_2) {
        uVar10 = 0;
        do {
          lVar2 = *(longlong *)(param_3 + uVar10 * 8);
          if (lVar2 == 0) {
            puVar3 = (undefined8 *)0x0;
          }
          else {
            uVar5 = FUN_1400d1d60(lVar2);
            uVar4 = FUN_1400020d0(lVar2,dVar6,plVar7,lVar9);
            if ((int)uVar4 != 0) goto LAB_140014b81;
            plVar7 = (longlong *)((ulonglong)(uVar5 & 0x3fffffff) + 1);
            puVar3 = (undefined8 *)FUN_140002c10((longlong)plVar7);
            if (puVar3 == (undefined8 *)0x0) goto LAB_140014b81;
            FUN_1400d2d90(puVar3,*(undefined8 **)(param_3 + uVar10 * 8),(ulonglong)plVar7);
          }
          uVar5 = *(uint *)((longlong)param_1 + 0x1c);
          uVar8 = uVar5 + 1;
          dVar6 = (double)(ulonglong)uVar8;
          *(uint *)((longlong)param_1 + 0x1c) = uVar8;
          *(undefined8 **)(*param_1 + (ulonglong)uVar5 * 8) = puVar3;
          uVar10 = uVar10 + 1;
        } while (param_2 != uVar10);
      }
      *(int *)((longlong)param_1 + 0x14) = *(int *)((longlong)param_1 + 0x14) + 1;
    }
  }
  return uVar11;
}

