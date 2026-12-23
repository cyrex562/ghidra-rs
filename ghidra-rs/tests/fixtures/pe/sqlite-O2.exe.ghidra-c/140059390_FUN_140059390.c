
void FUN_140059390(ulonglong *param_1)

{
  undefined8 *puVar1;
  undefined4 uVar2;
  int iVar3;
  undefined4 uVar4;
  ulonglong uVar5;
  undefined4 *puVar6;
  int *piVar7;
  byte *pbVar8;
  int iVar9;
  int iVar10;
  uint uVar11;
  int iVar12;
  uint uVar13;
  longlong *plVar14;
  ulonglong uVar15;
  longlong lVar16;
  undefined1 *puVar17;
  longlong lVar18;
  undefined1 uVar19;
  longlong lVar20;
  ulonglong *puVar21;
  int *piVar22;
  longlong lVar23;
  int iVar24;
  
  if (*(char *)((longlong)param_1 + 0x1e) != '\0') {
    return;
  }
  uVar5 = *param_1;
  if ((*(char *)(uVar5 + 99) == '\0') && ((int)param_1[6] == 0)) {
    plVar14 = (longlong *)param_1[2];
    if (plVar14 == (longlong *)0x0) {
      if (*(char *)(uVar5 + 0xc5) == '\0') {
        plVar14 = (longlong *)FUN_140073ba0((longlong *)param_1);
        if (plVar14 == (longlong *)0x0) goto LAB_1400593c9;
        goto LAB_1400593f2;
      }
    }
    else {
LAB_1400593f2:
      if ((*(char *)((longlong)param_1 + 0xc5) != '\0') &&
         (uVar15 = param_1[0x16], *(int *)(uVar15 + 0xbc) != 0)) {
        iVar9 = FUN_140073be0((longlong)plVar14,0x26,*(undefined4 *)(uVar15 + 0xb8));
        iVar12 = *(int *)(uVar15 + 0xc0);
        if (*(int *)(uVar15 + 0xbc) < 1) {
          iVar24 = 0;
        }
        else {
          iVar24 = 0;
          do {
            uVar2 = *(undefined4 *)(uVar15 + 0xb8);
            iVar10 = iVar12 + iVar24;
            iVar3 = (int)plVar14[0x13];
            lVar16 = (longlong)iVar3;
            if (iVar3 < *(int *)((longlong)plVar14 + 0x9c)) {
              *(int *)(plVar14 + 0x13) = iVar3 + 1;
              lVar23 = plVar14[0x12];
              *(undefined4 *)(lVar23 + lVar16 * 0x18) = 0x5c;
              *(undefined4 *)(lVar23 + 4 + lVar16 * 0x18) = uVar2;
              *(int *)(lVar23 + 8 + lVar16 * 0x18) = iVar24;
              *(int *)(lVar23 + 0xc + lVar16 * 0x18) = iVar10;
              *(undefined8 *)(lVar23 + 0x10 + lVar16 * 0x18) = 0;
            }
            else {
              FUN_1400535b0((longlong)plVar14,0x5c,uVar2,iVar24,iVar10);
            }
            iVar24 = iVar24 + 1;
          } while (iVar24 < *(int *)(uVar15 + 0xbc));
        }
        FUN_1400534d0((longlong)plVar14,0x52,iVar12,iVar24);
        FUN_1400534d0((longlong)plVar14,5,*(undefined4 *)(uVar15 + 0xb8),iVar9 + 1);
        if (*(char *)(*plVar14 + 99) == '\0') {
          iVar12 = (int)plVar14[0x13] + -1;
          if (-1 < iVar9) {
            iVar12 = iVar9;
          }
          puVar17 = (undefined1 *)((longlong)iVar12 * 0x18 + plVar14[0x12]);
        }
        else {
          puVar17 = &DAT_14011eb68;
        }
        *(int *)(puVar17 + 8) = (int)plVar14[0x13];
      }
      iVar12 = (int)plVar14[0x13];
      lVar16 = (longlong)iVar12;
      if (iVar12 < *(int *)((longlong)plVar14 + 0x9c)) {
        *(int *)(plVar14 + 0x13) = iVar12 + 1;
        lVar23 = plVar14[0x12];
        *(undefined1 *)(lVar23 + lVar16 * 0x18) = 0x45;
        puVar1 = (undefined8 *)(lVar23 + 1 + lVar16 * 0x18);
        *puVar1 = 0;
        puVar1[1] = 0;
        *(undefined8 *)(lVar23 + 0x10 + lVar16 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar14,0x45,0,0,0);
      }
      if ((*(char *)(uVar5 + 99) == '\0') &&
         ((*(int *)((longlong)param_1 + 0x74) != 0 || (param_1[0xb] != 0)))) {
        if (*(char *)(*plVar14 + 99) == '\0') {
          puVar17 = (undefined1 *)plVar14[0x12];
        }
        else {
          puVar17 = &DAT_14011eb68;
        }
        *(int *)(puVar17 + 8) = (int)plVar14[0x13];
        if (0 < *(int *)(uVar5 + 0x28)) {
          lVar16 = 0;
          lVar23 = 0;
          do {
            uVar13 = (uint)lVar16;
            uVar11 = 1 << ((byte)lVar16 & 0x1f);
            if ((*(uint *)((longlong)param_1 + 0x74) >> (uVar13 & 0x1f) & 1) != 0) {
              *(uint *)((longlong)plVar14 + 0xd4) = *(uint *)((longlong)plVar14 + 0xd4) | uVar11;
              if ((lVar16 != 1) &&
                 (*(char *)(*(longlong *)(*(longlong *)(*plVar14 + 0x20) + 8 + lVar23) + 0x11) !=
                  '\0')) {
                *(uint *)(plVar14 + 0x1b) = *(uint *)(plVar14 + 0x1b) | uVar11;
              }
              puVar6 = *(undefined4 **)(*(longlong *)(uVar5 + 0x20) + 0x18 + lVar23);
              uVar2 = *puVar6;
              uVar4 = puVar6[1];
              iVar12 = (int)plVar14[0x13];
              uVar11 = (uint)(((uint)param_1[0xe] >> (uVar13 & 0x1f) & 1) != 0);
              if (iVar12 < *(int *)((longlong)plVar14 + 0x9c)) {
                lVar20 = (longlong)iVar12;
                *(int *)(plVar14 + 0x13) = iVar12 + 1;
                lVar18 = plVar14[0x12];
                *(undefined4 *)(lVar18 + lVar20 * 0x18) = 2;
                *(uint *)(lVar18 + 4 + lVar20 * 0x18) = uVar13;
                *(uint *)(lVar18 + 8 + lVar20 * 0x18) = uVar11;
                *(undefined4 *)(lVar18 + 0xc + lVar20 * 0x18) = uVar2;
                *(undefined8 *)(lVar18 + 0x10 + lVar20 * 0x18) = 0;
              }
              else {
                iVar12 = FUN_1400535b0((longlong)plVar14,2,uVar13,uVar11,uVar2);
              }
              if (*(char *)(*plVar14 + 99) == '\0') {
                lVar18 = plVar14[0x12];
                *(undefined1 *)(lVar18 + 1 + (longlong)iVar12 * 0x18) = 0xfd;
                *(undefined4 *)(lVar18 + 0x10 + (longlong)iVar12 * 0x18) = uVar4;
              }
              if ((*(char *)(uVar5 + 0xc5) == '\0') && (0 < (longlong)(int)plVar14[0x13])) {
                *(undefined2 *)(plVar14[0x12] + -0x16 + (longlong)(int)plVar14[0x13] * 0x18) = 1;
              }
            }
            lVar16 = lVar16 + 1;
            lVar23 = lVar23 + 0x20;
          } while (lVar16 < *(int *)(uVar5 + 0x28));
        }
        if (0 < (int)param_1[0x22]) {
          lVar16 = 0;
          do {
            for (puVar21 = *(ulonglong **)(*(longlong *)(param_1[0x2d] + lVar16 * 8) + 0x50);
                puVar21 != (ulonglong *)0x0; puVar21 = (ulonglong *)puVar21[5]) {
              if (*puVar21 == uVar5) goto LAB_140059770;
            }
            puVar21 = (ulonglong *)0x0;
LAB_140059770:
            iVar12 = (int)plVar14[0x13];
            if (iVar12 < *(int *)((longlong)plVar14 + 0x9c)) {
              lVar18 = (longlong)iVar12;
              *(int *)(plVar14 + 0x13) = iVar12 + 1;
              lVar23 = plVar14[0x12];
              *(undefined1 *)(lVar23 + lVar18 * 0x18) = 0xa8;
              puVar1 = (undefined8 *)(lVar23 + 1 + lVar18 * 0x18);
              *puVar1 = 0;
              puVar1[1] = 0;
              *(undefined8 *)(lVar23 + 0x10 + lVar18 * 0x18) = 0;
            }
            else {
              iVar12 = FUN_1400535b0((longlong)plVar14,0xa8,0,0,0);
            }
            if (*(char *)(*plVar14 + 99) == '\0') {
              if (iVar12 < 0) {
                iVar12 = (int)plVar14[0x13] + -1;
              }
              lVar23 = plVar14[0x12] + (longlong)iVar12 * 0x18;
              if (*(char *)(plVar14[0x12] + 1 + (longlong)iVar12 * 0x18) == '\0') {
                if (puVar21 != (ulonglong *)0x0) {
                  *(ulonglong **)(lVar23 + 0x10) = puVar21;
                  *(undefined1 *)(lVar23 + 1) = 0xf4;
                  *(int *)(puVar21 + 3) = (int)puVar21[3] + 1;
                }
              }
              else {
                FUN_1400537b0(plVar14,lVar23,(longlong *)puVar21,0xfffffff4);
              }
            }
            lVar16 = lVar16 + 1;
          } while (lVar16 < (int)param_1[0x22]);
        }
        *(undefined4 *)(param_1 + 0x22) = 0;
        FUN_140073dc0((longlong)param_1);
        FUN_140073e50(param_1);
        piVar7 = (int *)param_1[0xb];
        if ((piVar7 != (int *)0x0) && (*(undefined1 *)((longlong)param_1 + 0x23) = 0, 0 < *piVar7))
        {
          piVar22 = piVar7 + 2;
          lVar16 = 0;
          do {
            uVar11 = piVar22[6];
            if ((0 < (int)uVar11) && (param_1[2] != 0)) {
              pbVar8 = *(byte **)piVar22;
              uVar15 = FUN_140074a40(param_1,pbVar8,(ulonglong)uVar11);
              uVar13 = (uint)uVar15;
              if (uVar13 != uVar11) {
                if ((pbVar8 == (byte *)0x0) || (uVar19 = 0x4e, (pbVar8[6] & 0x20) == 0)) {
                  uVar19 = 0x4f;
                }
                uVar15 = param_1[2];
                iVar12 = *(int *)(uVar15 + 0x98);
                lVar23 = (longlong)iVar12;
                if (iVar12 < *(int *)(uVar15 + 0x9c)) {
                  *(int *)(uVar15 + 0x98) = iVar12 + 1;
                  lVar18 = *(longlong *)(uVar15 + 0x90);
                  *(undefined1 *)(lVar18 + lVar23 * 0x18) = uVar19;
                  *(undefined2 *)(lVar18 + 2 + lVar23 * 0x18) = 0;
                  *(uint *)(lVar18 + 4 + lVar23 * 0x18) = uVar13;
                  *(uint *)(lVar18 + 8 + lVar23 * 0x18) = uVar11;
                  *(undefined4 *)(lVar18 + 0xc + lVar23 * 0x18) = 0;
                  *(undefined8 *)(lVar18 + 0x10 + lVar23 * 0x18) = 0;
                  *(undefined1 *)(lVar18 + 1 + lVar23 * 0x18) = 0;
                }
                else {
                  FUN_1400535b0(uVar15,uVar19,uVar13,uVar11,0);
                }
              }
            }
            lVar16 = lVar16 + 1;
            piVar22 = piVar22 + 8;
          } while (lVar16 < *piVar7);
        }
        if (*(char *)((longlong)param_1 + 0xc5) != '\0') {
          iVar12 = *(int *)(param_1[0x16] + 0xbc);
          if (iVar12 != 0) {
            FUN_1400534d0((longlong)plVar14,0x73,*(undefined4 *)(param_1[0x16] + 0xb8),iVar12);
          }
        }
        FUN_140074180((longlong)plVar14,1);
      }
      if (((int)param_1[6] != 0) || (*(char *)(uVar5 + 99) != '\0')) goto LAB_1400593c9;
      FUN_140011d30(plVar14,(longlong)param_1);
    }
    *(undefined4 *)(param_1 + 3) = 0x65;
  }
  else {
    if ((int)param_1[3] != 0) {
      return;
    }
LAB_1400593c9:
    *(undefined4 *)(param_1 + 3) = 1;
  }
  return;
}

