
longlong FUN_14004e370(uint *param_1,byte *param_2,longlong param_3)

{
  undefined1 (*pauVar1) [16];
  longlong lVar2;
  longlong lVar3;
  longlong *plVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  uint *puVar10;
  uint *puVar11;
  longlong *plVar12;
  undefined1 (*pauVar13) [16];
  longlong *plVar14;
  int *piVar15;
  byte *pbVar16;
  ulonglong uVar17;
  longlong *plVar18;
  byte bVar19;
  longlong lVar20;
  uint uVar21;
  
  lVar2 = *(longlong *)(param_1 + 4);
  if (lVar2 == 0) {
    puVar10 = param_1 + 1;
    uVar17 = 0;
    puVar11 = param_1;
  }
  else {
    bVar19 = *param_2;
    if (bVar19 == 0) {
      uVar7 = 0;
    }
    else {
      uVar7 = 0;
      pbVar16 = param_2;
      do {
        pbVar16 = pbVar16 + 1;
        uVar7 = ((byte)(&DAT_1400fd2b0)[bVar19] + uVar7) * -0x61c8864f;
        bVar19 = *pbVar16;
      } while (bVar19 != 0);
    }
    uVar17 = (ulonglong)uVar7 % (ulonglong)*param_1;
    puVar10 = (uint *)(uVar17 * 0x10 + lVar2);
    puVar11 = puVar10;
  }
  uVar7 = *puVar10;
  puVar10 = (uint *)&DAT_14011eb38;
  if (uVar7 != 0) {
    puVar11 = puVar11 + 2;
LAB_14004e40a:
    puVar11 = *(uint **)puVar11;
    uVar7 = uVar7 - 1;
    lVar20 = 0;
    do {
      bVar19 = *(byte *)(*(longlong *)(puVar11 + 6) + lVar20);
      if (bVar19 == param_2[lVar20]) {
        if ((ulonglong)bVar19 == 0) {
          puVar10 = puVar11;
          break;
        }
      }
      else if ((&DAT_1400fd2b0)[bVar19] != (&DAT_1400fd2b0)[param_2[lVar20]]) goto LAB_14004e450;
      lVar20 = lVar20 + 1;
    } while( true );
  }
LAB_14004e45a:
  lVar20 = *(longlong *)(puVar10 + 4);
  if (lVar20 != 0) {
    if (param_3 != 0) {
      *(longlong *)(puVar10 + 4) = param_3;
      *(byte **)(puVar10 + 6) = param_2;
      return lVar20;
    }
    lVar3 = *(longlong *)puVar10;
    plVar12 = *(longlong **)(puVar10 + 2);
    if (plVar12 == (longlong *)0x0) {
      *(longlong *)(param_1 + 2) = lVar3;
    }
    else {
      *plVar12 = lVar3;
    }
    if (lVar3 != 0) {
      *(longlong **)(lVar3 + 8) = plVar12;
    }
    if (lVar2 != 0) {
      piVar15 = (int *)(lVar2 + uVar17 * 0x10);
      if (*(uint **)(lVar2 + 8 + uVar17 * 0x10) == puVar10) {
        *(longlong *)(piVar15 + 2) = lVar3;
      }
      *piVar15 = *piVar15 + -1;
    }
    if (DAT_14011ca28 != 0) {
      iVar8 = (*DAT_14011ca60)(puVar10);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(puVar10);
    puVar10 = param_1 + 1;
    *puVar10 = *puVar10 - 1;
    if (*puVar10 != 0) {
      return lVar20;
    }
    puVar5 = *(undefined8 **)(param_1 + 2);
    lVar2 = *(longlong *)(param_1 + 4);
    param_1[2] = 0;
    param_1[3] = 0;
    if (lVar2 != 0) {
      if (DAT_14011ca28 != 0) {
        iVar8 = (*DAT_14011ca60)(lVar2);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(lVar2);
    }
    param_1[4] = 0;
    param_1[5] = 0;
    *param_1 = 0;
    while (puVar5 != (undefined8 *)0x0) {
      puVar6 = (undefined8 *)*puVar5;
      if (DAT_14011ca28 != 0) {
        iVar8 = (*DAT_14011ca60)(puVar5);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar5);
      puVar5 = puVar6;
    }
    param_1[1] = 0;
    return lVar20;
  }
  if (param_3 != 0) {
    plVar12 = (longlong *)FUN_140002c10(0x20);
    if (plVar12 == (longlong *)0x0) {
      return param_3;
    }
    plVar12[3] = (longlong)param_2;
    plVar12[2] = param_3;
    uVar7 = param_1[1] + 1;
    param_1[1] = uVar7;
    if ((9 < uVar7) && (*param_1 * 2 < uVar7)) {
      uVar21 = 0x40;
      if (uVar7 * 2 < 0x40) {
        uVar21 = uVar7 * 2;
      }
      if (uVar21 != *param_1) {
        if (DAT_14011ea70 != (code *)0x0) {
          (*DAT_14011ea70)();
        }
        pauVar13 = (undefined1 (*) [16])FUN_140002c10((ulonglong)(uVar21 << 4));
        if (DAT_14011ea78 != (code *)0x0) {
          (*DAT_14011ea78)();
        }
        if (pauVar13 != (undefined1 (*) [16])0x0) {
          lVar2 = *(longlong *)(param_1 + 4);
          if (lVar2 != 0) {
            if (DAT_14011ca28 != 0) {
              iVar8 = (*DAT_14011ca60)(lVar2);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(lVar2);
          }
          *(undefined1 (**) [16])(param_1 + 4) = pauVar13;
          iVar8 = (*DAT_14011ca60)(pauVar13);
          uVar21 = iVar8 >> 4;
          *param_1 = uVar21;
          uVar7 = 0;
          FUN_1400d1de0(pauVar13,0,(ulonglong)uVar21 << 4);
          plVar14 = *(longlong **)(param_1 + 2);
          param_1[2] = 0;
          param_1[3] = 0;
          if (plVar14 != (longlong *)0x0) {
            plVar18 = (longlong *)0x0;
            do {
              pbVar16 = (byte *)plVar14[3];
              bVar19 = *pbVar16;
              uVar9 = 0;
              if (bVar19 != 0) {
                uVar9 = 0;
                do {
                  pbVar16 = pbVar16 + 1;
                  uVar9 = ((byte)(&DAT_1400fd2b0)[bVar19] + uVar9) * -0x61c8864f;
                  bVar19 = *pbVar16;
                } while (bVar19 != 0);
              }
              plVar4 = (longlong *)*plVar14;
              pauVar1 = pauVar13 + (ulonglong)uVar9 % (ulonglong)uVar21;
              if (*(int *)pauVar13[(ulonglong)uVar9 % (ulonglong)uVar21] == 0) {
                *(undefined4 *)*pauVar1 = 1;
                *(longlong **)(*pauVar1 + 8) = plVar14;
LAB_14004e6c7:
                *plVar14 = (longlong)plVar18;
                if (plVar18 != (longlong *)0x0) {
                  plVar18[1] = (longlong)plVar14;
                }
                plVar14[1] = 0;
                *(longlong **)(param_1 + 2) = plVar14;
                plVar18 = plVar14;
              }
              else {
                lVar2 = *(longlong *)(*pauVar1 + 8);
                *(int *)*pauVar1 = *(int *)pauVar13[(ulonglong)uVar9 % (ulonglong)uVar21] + 1;
                *(longlong **)(*pauVar1 + 8) = plVar14;
                if (lVar2 == 0) goto LAB_14004e6c7;
                *plVar14 = lVar2;
                puVar5 = *(undefined8 **)(lVar2 + 8);
                plVar14[1] = (longlong)puVar5;
                if (puVar5 == (undefined8 *)0x0) {
                  *(longlong **)(param_1 + 2) = plVar14;
                  *(longlong **)(lVar2 + 8) = plVar14;
                  plVar18 = plVar14;
                }
                else {
                  *puVar5 = plVar14;
                  *(longlong **)(lVar2 + 8) = plVar14;
                }
              }
              plVar14 = plVar4;
            } while (plVar4 != (longlong *)0x0);
          }
          bVar19 = *param_2;
          if (bVar19 != 0) {
            uVar7 = 0;
            do {
              param_2 = param_2 + 1;
              uVar7 = ((byte)(&DAT_1400fd2b0)[bVar19] + uVar7) * -0x61c8864f;
              bVar19 = *param_2;
            } while (bVar19 != 0);
          }
          uVar17 = (ulonglong)uVar7 % (ulonglong)*param_1;
        }
      }
    }
    if (*(longlong *)(param_1 + 4) != 0) {
      piVar15 = (int *)(*(longlong *)(param_1 + 4) + uVar17 * 0x10);
      if (*piVar15 == 0) {
        *piVar15 = 1;
        *(longlong **)(piVar15 + 2) = plVar12;
      }
      else {
        lVar2 = *(longlong *)(piVar15 + 2);
        *piVar15 = *piVar15 + 1;
        *(longlong **)(piVar15 + 2) = plVar12;
        if (lVar2 != 0) {
          *plVar12 = lVar2;
          puVar5 = *(undefined8 **)(lVar2 + 8);
          plVar12[1] = (longlong)puVar5;
          if (puVar5 == (undefined8 *)0x0) {
            *(longlong **)(param_1 + 2) = plVar12;
          }
          else {
            *puVar5 = plVar12;
          }
          *(longlong **)(lVar2 + 8) = plVar12;
          return 0;
        }
      }
    }
    lVar2 = *(longlong *)(param_1 + 2);
    *plVar12 = lVar2;
    if (lVar2 != 0) {
      *(longlong **)(lVar2 + 8) = plVar12;
    }
    plVar12[1] = 0;
    *(longlong **)(param_1 + 2) = plVar12;
  }
  return 0;
LAB_14004e450:
  if (uVar7 == 0) goto LAB_14004e45a;
  goto LAB_14004e40a;
}

