
undefined8
FUN_1400cb5f0(longlong *param_1,longlong *param_2,undefined8 *param_3,undefined8 *param_4,
             int param_5)

{
  longlong lVar1;
  longlong lVar2;
  byte *pbVar3;
  longlong *plVar4;
  byte bVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  uint uVar10;
  undefined1 (*pauVar11) [16];
  int iVar12;
  byte *pbVar13;
  undefined8 uVar14;
  longlong *plVar15;
  undefined8 *puVar16;
  byte bVar17;
  ulonglong uVar18;
  undefined8 *puVar19;
  undefined8 *local_78;
  ulonglong local_50;
  undefined8 *local_48;
  
  if (param_4 == (undefined8 *)0x0) {
    uVar6 = 0;
  }
  else {
    uVar6 = FUN_1400d1d60((longlong)param_4);
    uVar6 = uVar6 & 0x3fffffff;
  }
  uVar7 = FUN_1400d1d60((longlong)param_3);
  local_50 = (ulonglong)(uVar7 & 0x3fffffff);
  lVar2 = *(longlong *)(*param_1 + 0x28);
  if (param_4 == (undefined8 *)0x0) {
    lVar1 = local_50 * 2 + 1;
    uVar18 = lVar1 * 3;
    if (lVar2 == 0) {
      pauVar11 = (undefined1 (*) [16])FUN_140002c10(uVar18);
    }
    else {
      pauVar11 = (undefined1 (*) [16])FUN_14001cfd0(lVar2,uVar18);
    }
    if (pauVar11 == (undefined1 (*) [16])0x0) {
      return 7;
    }
    local_48 = (undefined8 *)0x0;
    FUN_1400d1de0(pauVar11,0,uVar18);
    pbVar13 = *pauVar11 + lVar1;
    local_78 = (undefined8 *)(*pauVar11 + local_50 * 4 + 2);
    iVar9 = 0;
  }
  else {
    local_48 = (undefined8 *)FUN_140011980();
    if (local_48 == (undefined8 *)0x0) {
      return 7;
    }
    uVar8 = FUN_1400d1d60((longlong)local_48);
    iVar9 = (uVar8 & 0x3fffffff) - 1;
    uVar18 = local_50 + (longlong)(int)param_2[1] * (longlong)iVar9 + 1;
    if (lVar2 == 0) {
      pauVar11 = (undefined1 (*) [16])FUN_140002c10(uVar18);
    }
    else {
      pauVar11 = (undefined1 (*) [16])FUN_14001cfd0(lVar2,uVar18);
    }
    if (pauVar11 == (undefined1 (*) [16])0x0) {
      uVar14 = 7;
      goto LAB_1400cbaab;
    }
    pbVar13 = (byte *)0x0;
    FUN_1400d1de0(pauVar11,0,uVar18);
    local_78 = (undefined8 *)0x0;
  }
  FUN_1400d2d90((undefined8 *)pauVar11,param_3,local_50);
  puVar19 = (undefined8 *)*param_2;
  if (puVar19 != (undefined8 *)0x0) {
LAB_1400cb7a7:
    for (puVar16 = (undefined8 *)puVar19[3]; plVar4 = param_2, puVar16 != (undefined8 *)0x0;
        puVar16 = (undefined8 *)puVar16[3]) {
      if ((ulonglong)puVar19[1] < (ulonglong)puVar16[1]) {
        puVar19 = puVar16;
      }
    }
    do {
      plVar15 = plVar4;
      puVar16 = (undefined8 *)*plVar15;
      plVar4 = puVar16 + 3;
    } while (puVar16 != puVar19);
    *plVar15 = puVar19[3];
    pbVar3 = (byte *)puVar19[1];
    if (param_4 == (undefined8 *)0x0) {
      FUN_1400d2d90((undefined8 *)pbVar13,(undefined8 *)pbVar3,(ulonglong)*(uint *)(puVar19 + 2));
      pbVar13[*(uint *)(puVar19 + 2)] = 0;
      bVar5 = *pbVar13;
      if ((char)(&DAT_1400fd560)[bVar5] < '\0') {
        if (bVar5 == 0x5b) {
          bVar5 = 0x5d;
        }
        iVar12 = 1;
        uVar18 = 0;
        do {
          bVar17 = pbVar13[iVar12];
          if (pbVar13[iVar12] == bVar5) {
            if (pbVar13[(longlong)iVar12 + 1] != bVar5) goto LAB_1400cb8ac;
            iVar12 = iVar12 + 1;
            bVar17 = bVar5;
          }
          pbVar13[uVar18] = bVar17;
          uVar18 = uVar18 + 1;
          iVar12 = iVar12 + 1;
        } while( true );
      }
      goto LAB_1400cb8b2;
    }
    if ((param_5 != 0) ||
       (puVar16 = param_4, uVar8 = uVar6, ((&DAT_1400fd560)[*pbVar3] & 0x46) == 0)) {
      puVar16 = local_48;
      uVar8 = (uint)(pbVar3[*(uint *)(puVar19 + 2)] == 0x22) + iVar9;
    }
    goto LAB_1400cb910;
  }
LAB_1400cba0d:
  FUN_14000d700(param_1,(undefined8 *)pauVar11,-1,'\x01',(undefined *)0xffffffffffffffff);
  if (lVar2 == 0) {
LAB_1400cba78:
    if (DAT_14011ca28 != 0) {
      iVar9 = (*DAT_14011ca60)(pauVar11);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar9;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(pauVar11);
  }
  else if (*(longlong *)(lVar2 + 0x300) == 0) {
    if (*(undefined1 (**) [16])(lVar2 + 0x1f0) <= pauVar11) goto LAB_1400cba78;
    if (pauVar11 < *(undefined1 (**) [16])(lVar2 + 0x1e0)) {
      if (pauVar11 < *(undefined1 (**) [16])(lVar2 + 0x1e8)) goto LAB_1400cba78;
      *(undefined8 *)*pauVar11 = *(undefined8 *)(lVar2 + 0x1c8);
      *(undefined1 (**) [16])(lVar2 + 0x1c8) = pauVar11;
    }
    else {
      *(undefined8 *)*pauVar11 = *(undefined8 *)(lVar2 + 0x1d8);
      *(undefined1 (**) [16])(lVar2 + 0x1d8) = pauVar11;
    }
  }
  else {
    FUN_14001cf80(lVar2,(ulonglong)pauVar11);
  }
  uVar14 = 0;
  if (local_48 == (undefined8 *)0x0) {
    return 0;
  }
LAB_1400cbaab:
  if (DAT_14011ca28 != 0) {
    iVar9 = (*DAT_14011ca60)(local_48);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar9;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(local_48);
  return uVar14;
LAB_1400cb8ac:
  pbVar13[uVar18 & 0xffffffff] = 0;
LAB_1400cb8b2:
  FUN_140005f30((uVar7 & 0x3fffffff) * 2,(longlong)local_78,(undefined1 (*) [16])&DAT_1401080f3,
                (double)pbVar13);
  if (local_78 == (undefined8 *)0x0) {
    uVar8 = 0;
    puVar16 = (undefined8 *)0x0;
  }
  else {
    uVar8 = FUN_1400d1d60((longlong)local_78);
    uVar8 = uVar8 & 0x3fffffff;
    puVar16 = local_78;
  }
LAB_1400cb910:
  iVar12 = (int)puVar19[1] - (int)param_3;
  if (*(uint *)(puVar19 + 2) != uVar8) {
    uVar10 = *(uint *)(puVar19 + 2) + iVar12;
    FUN_1400d2ad0((undefined8 *)(*pauVar11 + (uVar8 + iVar12)),(undefined8 *)(*pauVar11 + uVar10),
                  (ulonglong)((int)local_50 - uVar10));
    uVar10 = (int)local_50 + (uVar8 - *(int *)(puVar19 + 2));
    local_50 = (ulonglong)uVar10;
    (*pauVar11)[(int)uVar10] = 0;
  }
  FUN_1400d2d90((undefined8 *)(*pauVar11 + iVar12),puVar16,(ulonglong)uVar8);
  if (lVar2 != 0) {
    if (*(longlong *)(lVar2 + 0x300) != 0) {
      FUN_14001cf80(lVar2,(ulonglong)puVar19);
      goto LAB_1400cb79b;
    }
    if (puVar19 < *(undefined8 **)(lVar2 + 0x1f0)) {
      if (*(undefined8 **)(lVar2 + 0x1e0) <= puVar19) {
        *puVar19 = *(undefined8 *)(lVar2 + 0x1d8);
        *(undefined8 **)(lVar2 + 0x1d8) = puVar19;
        goto LAB_1400cb79b;
      }
      if (*(undefined8 **)(lVar2 + 0x1e8) <= puVar19) {
        *puVar19 = *(undefined8 *)(lVar2 + 0x1c8);
        *(undefined8 **)(lVar2 + 0x1c8) = puVar19;
        goto LAB_1400cb79b;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar12 = (*DAT_14011ca60)(puVar19);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar12;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(puVar19);
LAB_1400cb79b:
  puVar19 = (undefined8 *)*param_2;
  if (puVar19 == (undefined8 *)0x0) goto LAB_1400cba0d;
  goto LAB_1400cb7a7;
}

