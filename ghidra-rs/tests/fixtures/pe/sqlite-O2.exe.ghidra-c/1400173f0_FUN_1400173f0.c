
undefined8 FUN_1400173f0(longlong param_1,longlong *param_2,uint param_3,int param_4)

{
  undefined8 *puVar1;
  int iVar2;
  ulonglong uVar3;
  int iVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  longlong *plVar7;
  longlong *plVar8;
  uint uVar9;
  longlong *plVar10;
  uint uVar11;
  int iVar12;
  longlong *plVar13;
  longlong lVar14;
  int iVar15;
  longlong *plVar16;
  longlong lVar17;
  uint uVar18;
  
  iVar4 = 2;
  for (puVar1 = *(undefined8 **)(param_1 + 0x1c0); puVar1 != (undefined8 *)0x0;
      puVar1 = (undefined8 *)*puVar1) {
    iVar4 = iVar4 + 1;
  }
  iVar12 = -1;
  iVar2 = -1;
  for (puVar1 = *(undefined8 **)(param_1 + 0x1c8); puVar1 != (undefined8 *)0x0;
      puVar1 = (undefined8 *)*puVar1) {
    iVar2 = iVar2 + 1;
  }
  plVar16 = *(longlong **)(param_1 + 0x1d0);
  if (plVar16 != (longlong *)0x0) {
    iVar12 = -1;
    do {
      plVar16 = (longlong *)*plVar16;
      iVar12 = iVar12 + 1;
    } while (plVar16 != (longlong *)0x0);
  }
  iVar15 = -1;
  for (puVar1 = *(undefined8 **)(param_1 + 0x1d8); puVar1 != (undefined8 *)0x0;
      puVar1 = (undefined8 *)*puVar1) {
    iVar15 = iVar15 + 1;
  }
  if ((iVar4 + iVar12 + iVar2 + iVar15) - *(int *)(param_1 + 0x1ac) < -1) {
    return 5;
  }
  if ((*(char *)(param_1 + 0x1a8) != '\0') && (lVar14 = *(longlong *)(param_1 + 0x1e8), lVar14 != 0)
     ) {
    if (DAT_14011ca28 != 0) {
      iVar4 = (*DAT_14011ca60)(lVar14);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar14);
  }
  puVar1 = (undefined8 *)(param_1 + 0x1c0);
  plVar16 = (longlong *)(param_1 + 0x1d0);
  uVar18 = param_3 & 0xfffffff8;
  uVar11 = 0;
  if (8 < (int)uVar18) {
    uVar11 = uVar18;
  }
  if ((int)uVar18 < 9 || param_4 < 1) {
    *(undefined2 *)(param_1 + 0x1a6) = 0;
    *puVar1 = 0;
    *(undefined8 *)(param_1 + 0x1c8) = 0;
  }
  else {
    uVar6 = (longlong)param_4 * (longlong)(int)param_3;
    if (param_2 == (longlong *)0x0) {
      if (DAT_14011ea70 != (code *)0x0) {
        (*DAT_14011ea70)();
      }
      plVar8 = (longlong *)FUN_140002c10(uVar6);
      if (DAT_14011ea78 != (code *)0x0) {
        (*DAT_14011ea78)();
      }
      if (plVar8 == (longlong *)0x0) {
        plVar8 = (longlong *)0x0;
      }
      else {
        iVar4 = (*DAT_14011ca60)(plVar8);
        uVar6 = (ulonglong)iVar4;
      }
      if (0x17f < param_3) goto LAB_14001756c;
LAB_140017619:
      if (param_3 < 0x100) {
        if (uVar6 >> 0x20 == 0) {
          uVar3 = (uVar6 & 0xffffffff) / (ulonglong)uVar18;
        }
        else {
          uVar3 = (longlong)uVar6 / (longlong)(ulonglong)uVar18;
        }
        uVar5 = 0;
      }
      else {
        if (uVar6 >> 0x20 == 0) {
          uVar3 = (uVar6 & 0xffffffff) / (ulonglong)(uVar18 + 0x80);
        }
        else {
          uVar3 = (longlong)uVar6 / (longlong)(ulonglong)(uVar18 + 0x80);
        }
        uVar6 = uVar6 - (longlong)(int)(uVar18 * (int)uVar3);
        uVar5 = uVar6 + 0x7f;
        if (-1 < (longlong)uVar6) {
          uVar5 = uVar6;
        }
        uVar5 = uVar5 >> 7;
      }
    }
    else {
      plVar8 = param_2;
      if (param_3 < 0x180) goto LAB_140017619;
LAB_14001756c:
      if (uVar6 >> 0x20 == 0) {
        uVar3 = (uVar6 & 0xffffffff) / (ulonglong)(uVar18 + 0x180);
      }
      else {
        uVar3 = (longlong)uVar6 / (longlong)(ulonglong)(uVar18 + 0x180);
      }
      uVar6 = uVar6 - (longlong)(int)(uVar18 * (int)uVar3);
      uVar5 = uVar6 + 0x7f;
      if (-1 < (longlong)uVar6) {
        uVar5 = uVar6;
      }
      uVar5 = uVar5 >> 7;
      uVar11 = uVar18;
    }
    *(longlong **)(param_1 + 0x1e8) = plVar8;
    *puVar1 = 0;
    *(undefined8 *)(param_1 + 0x1c8) = 0;
    *(short *)(param_1 + 0x1a4) = (short)uVar11;
    *(short *)(param_1 + 0x1a6) = (short)uVar11;
    if (plVar8 != (longlong *)0x0) {
      uVar18 = (uint)uVar3;
      if (0 < (int)uVar18) {
        uVar6 = (ulonglong)uVar11;
        uVar11 = uVar18 & 7;
        if (uVar18 < 8) {
          plVar13 = (longlong *)0x0;
LAB_140017760:
          do {
            plVar10 = plVar8;
            *plVar10 = (longlong)plVar13;
            plVar8 = (longlong *)((longlong)plVar10 + uVar6);
            uVar11 = uVar11 - 1;
            plVar13 = plVar10;
          } while (uVar11 != 0);
          plVar13 = (longlong *)((longlong)plVar8 - uVar6);
        }
        else {
          uVar9 = uVar18 & 0x7ffffff8;
          lVar14 = 0;
          do {
            *plVar8 = lVar14;
            *(longlong **)((longlong)plVar8 + uVar6) = plVar8;
            lVar14 = (longlong)plVar8 + uVar6;
            *(longlong *)(uVar6 + lVar14) = lVar14;
            lVar14 = lVar14 + uVar6;
            *(longlong *)(uVar6 + lVar14) = lVar14;
            lVar14 = lVar14 + uVar6;
            *(longlong *)(uVar6 + lVar14) = lVar14;
            lVar14 = lVar14 + uVar6;
            *(longlong *)(uVar6 + lVar14) = lVar14;
            lVar14 = lVar14 + uVar6;
            *(longlong *)(uVar6 + lVar14) = lVar14;
            lVar14 = lVar14 + uVar6;
            *(longlong *)(uVar6 + lVar14) = lVar14;
            lVar14 = lVar14 + uVar6;
            plVar8 = (longlong *)(lVar14 + uVar6);
            uVar9 = uVar9 - 8;
          } while (uVar9 != 0);
          plVar13 = (longlong *)((longlong)plVar8 - uVar6);
          if ((uVar3 & 7) != 0) goto LAB_140017760;
        }
        *puVar1 = plVar13;
      }
      *plVar16 = 0;
      *(undefined8 *)(param_1 + 0x1d8) = 0;
      *(longlong **)(param_1 + 0x1e0) = plVar8;
      uVar11 = (uint)uVar5;
      if (0 < (int)uVar11) {
        if (uVar11 < 8) {
          plVar10 = (longlong *)0x0;
LAB_14001782b:
          lVar14 = 0;
          lVar17 = 0;
          plVar13 = plVar8;
          do {
            plVar7 = plVar13;
            *(longlong **)((longlong)plVar8 + lVar14) = plVar10;
            lVar17 = lVar17 + -0x80;
            lVar14 = lVar14 + 0x80;
            plVar13 = plVar7 + 0x10;
            plVar10 = plVar7;
          } while ((uVar11 & 7) * 0x80 != (int)lVar14);
          plVar8 = (longlong *)((longlong)plVar8 - lVar17);
          plVar10 = plVar8 + -0x10;
        }
        else {
          uVar9 = uVar11 & 0x7ffffff8;
          plVar13 = (longlong *)0x0;
          do {
            plVar10 = plVar8;
            *plVar10 = (longlong)plVar13;
            plVar10[0x10] = (longlong)plVar10;
            plVar10[0x20] = (longlong)(plVar10 + 0x10);
            plVar10[0x30] = (longlong)(plVar10 + 0x20);
            plVar10[0x40] = (longlong)(plVar10 + 0x30);
            plVar10[0x50] = (longlong)(plVar10 + 0x40);
            plVar10[0x60] = (longlong)(plVar10 + 0x50);
            plVar13 = plVar10 + 0x70;
            plVar10[0x70] = (longlong)(plVar10 + 0x60);
            plVar8 = plVar10 + 0x80;
            uVar9 = uVar9 - 8;
          } while (uVar9 != 0);
          plVar10 = plVar10 + 0x70;
          if ((uVar5 & 7) != 0) goto LAB_14001782b;
        }
        *plVar16 = (longlong)plVar10;
      }
      *(longlong **)(param_1 + 0x1f0) = plVar8;
      *(undefined4 *)(param_1 + 0x1a0) = 0;
      *(bool *)(param_1 + 0x1a8) = param_2 == (longlong *)0x0;
      iVar4 = uVar11 + uVar18;
      goto LAB_140017882;
    }
  }
  *(longlong *)(param_1 + 0x1e8) = param_1;
  *plVar16 = 0;
  *(undefined8 *)(param_1 + 0x1d8) = 0;
  *(longlong *)(param_1 + 0x1e0) = param_1;
  *(longlong *)(param_1 + 0x1f0) = param_1;
  *(undefined4 *)(param_1 + 0x1a0) = 1;
  *(undefined2 *)(param_1 + 0x1a4) = 0;
  *(undefined1 *)(param_1 + 0x1a8) = 0;
  iVar4 = 0;
LAB_140017882:
  *(int *)(param_1 + 0x1ac) = iVar4;
  return 0;
}

