
void FUN_1400444b0(longlong *param_1,int param_2)

{
  longlong lVar1;
  undefined8 *puVar2;
  short *psVar3;
  short sVar4;
  ushort uVar5;
  uint uVar6;
  int iVar7;
  longlong lVar8;
  double *pdVar9;
  short sVar10;
  ulonglong uVar11;
  longlong *plVar12;
  ushort uVar13;
  longlong *local_58;
  longlong local_50;
  uint local_44;
  
  lVar8 = param_1[4];
  lVar1 = *(longlong *)(lVar8 + 0x18 + (longlong)param_2 * 0x20);
  for (puVar2 = *(undefined8 **)(lVar1 + 0x10); puVar2 != (undefined8 *)0x0;
      puVar2 = (undefined8 *)*puVar2) {
    *(uint *)(puVar2[2] + 0x30) = *(uint *)(puVar2[2] + 0x30) & 0xffffffef;
  }
  plVar12 = *(longlong **)(lVar1 + 0x28);
  if (plVar12 != (longlong *)0x0) {
    do {
      *(uint *)(plVar12[2] + 100) = *(uint *)(plVar12[2] + 100) & 0xffffff7f;
      plVar12 = (longlong *)*plVar12;
    } while (plVar12 != (longlong *)0x0);
    lVar8 = param_1[4];
  }
  local_50 = *(longlong *)(lVar8 + (longlong)param_2 * 0x20);
  local_58 = param_1;
  lVar8 = FUN_14001a970((longlong)param_1,(byte *)"sqlite_stat1",local_50);
  uVar6 = 0;
  if ((lVar8 != 0) && (*(char *)(lVar8 + 0x3f) == '\0')) {
    pdVar9 = (double *)FUN_140011980();
    if (pdVar9 == (double *)0x0) {
      uVar6 = 7;
    }
    else {
      uVar6 = FUN_1400134a0(param_1,pdVar9,(double *)FUN_14004f2b0,(double *)&local_58,
                            (undefined8 *)0x0);
      if (param_1[0x60] == 0) {
        if (pdVar9 < (double *)param_1[0x3e]) {
          if ((double *)param_1[0x3c] <= pdVar9) {
            *pdVar9 = (double)param_1[0x3b];
            param_1[0x3b] = (longlong)pdVar9;
            goto LAB_140044556;
          }
          if ((double *)param_1[0x3d] <= pdVar9) {
            *pdVar9 = (double)param_1[0x39];
            param_1[0x39] = (longlong)pdVar9;
            goto LAB_140044556;
          }
        }
        if (DAT_14011ca28 != 0) {
          iVar7 = (*DAT_14011ca60)(pdVar9);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar7;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(pdVar9);
      }
      else {
        FUN_14001cf80((longlong)param_1,(ulonglong)pdVar9);
      }
    }
  }
LAB_140044556:
  local_44 = uVar6;
  for (puVar2 = *(undefined8 **)(lVar1 + 0x28); puVar2 != (undefined8 *)0x0;
      puVar2 = (undefined8 *)*puVar2) {
    lVar8 = puVar2[2];
    if ((*(byte *)(lVar8 + 100) & 0x80) == 0) {
      psVar3 = *(short **)(lVar8 + 0x10);
      uVar13 = *(ushort *)(lVar8 + 0x5e);
      if (4 < *(ushort *)(lVar8 + 0x5e)) {
        uVar13 = 5;
      }
      sVar4 = *(short *)(*(longlong *)(lVar8 + 0x18) + 0x3a);
      if (sVar4 < 99) {
        *(undefined2 *)(*(longlong *)(lVar8 + 0x18) + 0x3a) = 99;
        sVar4 = 99;
      }
      sVar10 = sVar4 + -10;
      if (*(longlong *)(lVar8 + 0x48) == 0) {
        sVar10 = sVar4;
      }
      *psVar3 = sVar10;
      FUN_1400d2d90((undefined8 *)(psVar3 + 1),(undefined8 *)&DAT_1400ff896,
                    (ulonglong)(ushort)(uVar13 * 2));
      uVar5 = *(ushort *)(lVar8 + 0x5e);
      if (uVar13 < uVar5) {
        uVar11 = (ulonglong)uVar13;
        do {
          psVar3[uVar11 + 1] = 0x17;
          uVar11 = uVar11 + 1;
          uVar5 = *(ushort *)(lVar8 + 0x5e);
        } while (uVar11 < uVar5);
      }
      if (*(char *)(lVar8 + 0x62) != '\0') {
        psVar3[uVar5] = 0;
      }
    }
  }
  if (((local_44 == 7) && (*(char *)((longlong)param_1 + 99) == '\0')) &&
     (*(char *)((longlong)param_1 + 100) == '\0')) {
    *(undefined1 *)((longlong)param_1 + 99) = 1;
    if (0 < *(int *)((longlong)param_1 + 0xe4)) {
      *(undefined4 *)(param_1 + 0x33) = 1;
    }
    *(int *)(param_1 + 0x34) = (int)param_1[0x34] + 1;
    *(undefined2 *)((longlong)param_1 + 0x1a4) = 0;
    if (param_1[0x2c] != 0) {
      *(undefined4 *)(param_1[0x2c] + 0x18) = 7;
    }
  }
  return;
}

