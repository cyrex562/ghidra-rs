
void FUN_140096800(undefined8 *param_1)

{
  int *piVar1;
  char *pcVar2;
  byte bVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  ulonglong *puVar6;
  longlong lVar7;
  ulonglong uVar8;
  longlong *plVar9;
  bool bVar10;
  longlong lVar11;
  int iVar12;
  longlong lVar13;
  longlong lVar14;
  int *piVar15;
  int iVar16;
  undefined1 *puVar17;
  undefined8 *puVar18;
  char cVar19;
  undefined1 uVar20;
  uint uVar21;
  int iVar22;
  int iVar23;
  longlong *plVar24;
  char *pcVar25;
  ushort *puVar26;
  ulonglong uVar27;
  longlong lVar28;
  ushort uVar29;
  uint uVar30;
  ulonglong uVar31;
  
  puVar6 = (ulonglong *)*param_1;
  lVar7 = param_1[1];
  uVar8 = *puVar6;
  plVar9 = (longlong *)puVar6[2];
  lVar11 = plVar9[0x13];
  if ((ulonglong)*(byte *)(param_1 + 8) != 0) {
    uVar31 = (ulonglong)*(byte *)(param_1 + 8);
    do {
      uVar27 = uVar31 - 1;
      piVar1 = (int *)(param_1 + uVar27 * 0xc + 0x6c);
      lVar14 = param_1[uVar27 * 0xc + 0x76];
      if (*(char *)((longlong)param_1 + uVar27 * 0x60 + 0x395) == -0x4d) {
        plVar24 = (longlong *)plVar9[3];
        if (*(int *)((longlong)plVar24 + 0x44) + (int)plVar24[9] < 0) {
          FUN_14007fcb0(plVar24,(longlong)plVar9,~piVar1[6]);
          bVar3 = *(byte *)(lVar14 + 0x29);
        }
        else {
          *(int *)(plVar24[10] + (longlong)~piVar1[6] * 4) = (int)plVar9[0x13];
          bVar3 = *(byte *)(lVar14 + 0x29);
        }
      }
      else {
        iVar12 = 0;
        if ((((*(char *)((longlong)param_1 + 0x43) == '\x02') && (uVar31 == *(byte *)(param_1 + 8)))
            && ((*(byte *)(lVar14 + 0x29) & 2) != 0)) &&
           ((*(byte *)(*(longlong *)(lVar14 + 0x20) + 100) & 0x80) != 0)) {
          uVar29 = *(ushort *)(lVar14 + 0x1e);
          if ((uVar29 != 0) &&
             (uVar21 = (uint)uVar29,
             0x23 < *(short *)(*(longlong *)(*(longlong *)(lVar14 + 0x20) + 0x10) +
                              (ulonglong)uVar29 * 2))) {
            iVar23 = (int)puVar6[7] + 1;
            uVar30 = 0;
            do {
              iVar12 = piVar1[2];
              iVar22 = (int)plVar9[0x13];
              lVar13 = (longlong)iVar22;
              if (iVar22 < *(int *)((longlong)plVar9 + 0x9c)) {
                *(int *)(plVar9 + 0x13) = iVar22 + 1;
                lVar28 = plVar9[0x12];
                *(undefined4 *)(lVar28 + lVar13 * 0x18) = 0x5c;
                *(int *)(lVar28 + 4 + lVar13 * 0x18) = iVar12;
                *(uint *)(lVar28 + 8 + lVar13 * 0x18) = uVar30;
                *(uint *)(lVar28 + 0xc + lVar13 * 0x18) = uVar30 + iVar23;
                *(undefined8 *)(lVar28 + 0x10 + lVar13 * 0x18) = 0;
              }
              else {
                FUN_1400535b0((longlong)plVar9,0x5c,iVar12,uVar30,uVar30 + iVar23);
              }
              uVar30 = uVar30 + 1;
            } while (uVar21 != uVar30);
            *(uint *)(puVar6 + 7) = (int)puVar6[7] + uVar21 + 1;
            cVar19 = (*(char *)((longlong)piVar1 + 0x35) != '\x04') * '\x03' + '\x17';
            iVar22 = piVar1[2];
            iVar12 = (int)plVar9[0x13];
            if (iVar12 < *(int *)((longlong)plVar9 + 0x9c)) {
              lVar28 = (longlong)iVar12;
              *(int *)(plVar9 + 0x13) = iVar12 + 1;
              lVar13 = plVar9[0x12];
              *(char *)(lVar13 + lVar28 * 0x18) = cVar19;
              *(undefined2 *)(lVar13 + 2 + lVar28 * 0x18) = 0;
              *(int *)(lVar13 + 4 + lVar28 * 0x18) = iVar22;
              *(undefined4 *)(lVar13 + 8 + lVar28 * 0x18) = 0;
              *(int *)(lVar13 + 0xc + lVar28 * 0x18) = iVar23;
              *(undefined8 *)(lVar13 + 0x10 + lVar28 * 0x18) = 0;
              *(undefined1 *)(lVar13 + 1 + lVar28 * 0x18) = 0;
            }
            else {
              iVar12 = FUN_1400535b0((longlong)plVar9,cVar19,iVar22,0,iVar23);
            }
            if (*(char *)(*plVar9 + 99) == '\0') {
              lVar13 = plVar9[0x12];
              *(undefined1 *)(lVar13 + 1 + (longlong)iVar12 * 0x18) = 0xfd;
              *(uint *)(lVar13 + 0x10 + (longlong)iVar12 * 0x18) = uVar21;
            }
            iVar23 = piVar1[0xf];
            iVar22 = (int)plVar9[0x13];
            lVar13 = (longlong)iVar22;
            if (iVar22 < *(int *)((longlong)plVar9 + 0x9c)) {
              *(int *)(plVar9 + 0x13) = iVar22 + 1;
              lVar28 = plVar9[0x12];
              *(undefined8 *)(lVar28 + lVar13 * 0x18) = 0x10000000b;
              *(int *)(lVar28 + 8 + lVar13 * 0x18) = iVar23;
              *(undefined4 *)(lVar28 + 0xc + lVar13 * 0x18) = 0;
              *(undefined8 *)(lVar28 + 0x10 + lVar13 * 0x18) = 0;
            }
            else {
              FUN_1400535b0((longlong)plVar9,0xb,1,iVar23,0);
            }
          }
        }
        plVar24 = (longlong *)plVar9[3];
        if (*(int *)((longlong)plVar24 + 0x44) + (int)plVar24[9] < 0) {
          FUN_14007fcb0(plVar24,(longlong)plVar9,~piVar1[6]);
          iVar23 = (int)plVar9[0x13];
        }
        else {
          iVar23 = (int)plVar9[0x13];
          *(int *)(plVar24[10] + (longlong)~piVar1[6] * 4) = iVar23;
        }
        uVar20 = *(undefined1 *)((longlong)piVar1 + 0x35);
        iVar22 = piVar1[0xe];
        iVar16 = piVar1[0xf];
        bVar3 = *(byte *)((longlong)piVar1 + 0x36);
        if (iVar23 < *(int *)((longlong)plVar9 + 0x9c)) {
          *(int *)(plVar9 + 0x13) = iVar23 + 1;
          lVar13 = plVar9[0x12];
          lVar28 = (longlong)iVar23;
          *(undefined1 *)(lVar13 + lVar28 * 0x18) = uVar20;
          *(undefined2 *)(lVar13 + 2 + lVar28 * 0x18) = 0;
          *(int *)(lVar13 + 4 + lVar28 * 0x18) = iVar22;
          *(int *)(lVar13 + 8 + lVar28 * 0x18) = iVar16;
          *(uint *)(lVar13 + 0xc + lVar28 * 0x18) = (uint)bVar3;
          *(undefined8 *)(lVar13 + 0x10 + lVar28 * 0x18) = 0;
          *(undefined1 *)(lVar13 + 1 + lVar28 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar9,uVar20,iVar22,iVar16,(uint)bVar3);
        }
        iVar23 = (int)plVar9[0x13];
        if (0 < (longlong)iVar23) {
          *(ushort *)(plVar9[0x12] + -0x16 + (longlong)iVar23 * 0x18) =
               (ushort)*(byte *)((longlong)piVar1 + 0x37);
        }
        if (piVar1[9] != 0) {
          plVar24 = (longlong *)plVar9[3];
          if (*(int *)((longlong)plVar24 + 0x44) + (int)plVar24[9] < 0) {
            FUN_14007fcb0(plVar24,(longlong)plVar9,~piVar1[10]);
          }
          else {
            *(int *)(plVar24[10] + (longlong)~piVar1[10] * 4) = iVar23;
          }
          iVar23 = piVar1[9];
          iVar22 = piVar1[0xf];
          iVar16 = (int)plVar9[0x13];
          lVar13 = (longlong)iVar16;
          if (iVar16 < *(int *)((longlong)plVar9 + 0x9c)) {
            *(int *)(plVar9 + 0x13) = iVar16 + 1;
            lVar28 = plVar9[0x12];
            *(undefined4 *)(lVar28 + lVar13 * 0x18) = 0x3c;
            *(int *)(lVar28 + 4 + lVar13 * 0x18) = iVar23;
            *(int *)(lVar28 + 8 + lVar13 * 0x18) = iVar22 + -1;
            *(undefined4 *)(lVar28 + 0xc + lVar13 * 0x18) = 0;
            *(undefined8 *)(lVar28 + 0x10 + lVar13 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar9,0x3c,iVar23,iVar22 + -1,0);
          }
        }
        if (iVar12 == 0) {
          bVar3 = *(byte *)(lVar14 + 0x29);
        }
        else {
          puVar17 = &DAT_14011eb68;
          if (*(char *)(*plVar9 + 99) == '\0') {
            iVar23 = (int)plVar9[0x13] + -1;
            if (-1 < iVar12) {
              iVar23 = iVar12;
            }
            puVar17 = (undefined1 *)((longlong)iVar23 * 0x18 + plVar9[0x12]);
          }
          *(int *)(puVar17 + 8) = (int)plVar9[0x13];
          bVar3 = *(byte *)(lVar14 + 0x29);
        }
      }
      if (((bVar3 & 8) != 0) && (0 < piVar1[0x10])) {
        plVar24 = (longlong *)plVar9[3];
        if (*(int *)((longlong)plVar24 + 0x44) + (int)plVar24[9] < 0) {
          FUN_14007fcb0(plVar24,(longlong)plVar9,~piVar1[4]);
        }
        else {
          *(int *)(plVar24[10] + (longlong)~piVar1[4] * 4) = (int)plVar9[0x13];
        }
        iVar12 = piVar1[0x10];
        if (0 < (longlong)iVar12) {
          iVar23 = (int)plVar9[0x13];
          cVar19 = *(char *)(*plVar9 + 99);
          pcVar25 = (char *)(*(longlong *)(piVar1 + 0x12) + (longlong)iVar12 * 0x14 + -4);
          iVar12 = iVar12 + 1;
          do {
            puVar17 = &DAT_14011eb68;
            if (cVar19 == '\0') {
              iVar22 = *(int *)(pcVar25 + -0xc) + 1;
              if (*(int *)(pcVar25 + -0xc) < -1) {
                iVar22 = iVar23 + -1;
              }
              puVar17 = (undefined1 *)((longlong)iVar22 * 0x18 + plVar9[0x12]);
            }
            *(int *)(puVar17 + 8) = iVar23;
            if (*pcVar25 != -0x4d) {
              if (*(int *)(pcVar25 + -4) != 0) {
                uVar21 = *(uint *)(lVar14 + 0x28) & 0x40400;
                if (*piVar1 != 0) {
                  uVar5 = *(undefined4 *)(pcVar25 + -0x10);
                  iVar22 = iVar23 + (uint)(uVar21 == 0x40000) + 2;
                  if (iVar23 < *(int *)((longlong)plVar9 + 0x9c)) {
                    *(int *)(plVar9 + 0x13) = iVar23 + 1;
                    lVar13 = plVar9[0x12];
                    lVar28 = (longlong)iVar23;
                    *(undefined4 *)(lVar13 + lVar28 * 0x18) = 0x1b;
                    *(undefined4 *)(lVar13 + 4 + lVar28 * 0x18) = uVar5;
                    *(int *)(lVar13 + 8 + lVar28 * 0x18) = iVar22;
                    *(undefined4 *)(lVar13 + 0xc + lVar28 * 0x18) = 0;
                    *(undefined8 *)(lVar13 + 0x10 + lVar28 * 0x18) = 0;
                  }
                  else {
                    FUN_1400535b0((longlong)plVar9,0x1b,uVar5,iVar22,0);
                  }
                }
                iVar23 = (int)plVar9[0x13];
                if (uVar21 == 0x40000) {
                  iVar22 = piVar1[2];
                  uVar5 = *(undefined4 *)(pcVar25 + -8);
                  uVar4 = *(undefined4 *)(pcVar25 + -4);
                  if (iVar23 < *(int *)((longlong)plVar9 + 0x9c)) {
                    lVar28 = (longlong)iVar23;
                    *(int *)(plVar9 + 0x13) = iVar23 + 1;
                    lVar13 = plVar9[0x12];
                    *(undefined4 *)(lVar13 + lVar28 * 0x18) = 0x1c;
                    *(int *)(lVar13 + 4 + lVar28 * 0x18) = iVar22;
                    *(int *)(lVar13 + 8 + lVar28 * 0x18) = iVar23 + 2;
                    *(undefined4 *)(lVar13 + 0xc + lVar28 * 0x18) = uVar5;
                    *(undefined8 *)(lVar13 + 0x10 + lVar28 * 0x18) = 0;
                  }
                  else {
                    iVar23 = FUN_1400535b0((longlong)plVar9,0x1c,iVar22,iVar23 + 2,uVar5);
                  }
                  if (*(char *)(*plVar9 + 99) == '\0') {
                    lVar13 = plVar9[0x12];
                    *(undefined1 *)(lVar13 + 1 + (longlong)iVar23 * 0x18) = 0xfd;
                    *(undefined4 *)(lVar13 + 0x10 + (longlong)iVar23 * 0x18) = uVar4;
                    iVar23 = (int)plVar9[0x13];
                    if (*(char *)(*plVar9 + 99) == '\0') {
                      iVar22 = *(int *)(pcVar25 + -0xc) + 1;
                      if (*(int *)(pcVar25 + -0xc) < -1) {
                        iVar22 = iVar23 + -1;
                      }
                      puVar17 = (undefined1 *)((longlong)iVar22 * 0x18 + plVar9[0x12]);
                    }
                    else {
                      puVar17 = &DAT_14011eb68;
                    }
                  }
                  else {
                    iVar23 = (int)plVar9[0x13];
                    puVar17 = &DAT_14011eb68;
                  }
                  *(int *)(puVar17 + 8) = iVar23;
                }
              }
              cVar19 = *pcVar25;
              uVar5 = *(undefined4 *)(pcVar25 + -0x10);
              uVar4 = *(undefined4 *)(pcVar25 + -0xc);
              if (iVar23 < *(int *)((longlong)plVar9 + 0x9c)) {
                *(int *)(plVar9 + 0x13) = iVar23 + 1;
                lVar13 = plVar9[0x12];
                lVar28 = (longlong)iVar23;
                *(char *)(lVar13 + lVar28 * 0x18) = cVar19;
                *(undefined2 *)(lVar13 + 2 + lVar28 * 0x18) = 0;
                *(undefined4 *)(lVar13 + 4 + lVar28 * 0x18) = uVar5;
                *(undefined4 *)(lVar13 + 8 + lVar28 * 0x18) = uVar4;
                *(undefined4 *)(lVar13 + 0xc + lVar28 * 0x18) = 0;
                *(undefined8 *)(lVar13 + 0x10 + lVar28 * 0x18) = 0;
                *(undefined1 *)(lVar13 + 1 + lVar28 * 0x18) = 0;
              }
              else {
                FUN_1400535b0((longlong)plVar9,cVar19,uVar5,uVar4,0);
              }
            }
            iVar23 = (int)plVar9[0x13];
            cVar19 = *(char *)(*plVar9 + 99);
            puVar17 = &DAT_14011eb68;
            if (cVar19 == '\0') {
              iVar22 = *(int *)(pcVar25 + -0xc);
              if (*(int *)(pcVar25 + -0xc) < 1) {
                iVar22 = iVar23;
              }
              puVar17 = (undefined1 *)(plVar9[0x12] + (longlong)iVar22 * 0x18 + -0x18);
            }
            *(int *)(puVar17 + 8) = iVar23;
            pcVar25 = pcVar25 + -0x14;
            iVar12 = iVar12 + -1;
          } while (1 < iVar12);
        }
      }
      plVar24 = (longlong *)plVar9[3];
      if (*(int *)((longlong)plVar24 + 0x44) + (int)plVar24[9] < 0) {
        FUN_14007fcb0(plVar24,(longlong)plVar9,~piVar1[3]);
      }
      else {
        *(int *)(plVar24[10] + (longlong)~piVar1[3] * 4) = (int)plVar9[0x13];
      }
      iVar12 = piVar1[5];
      if (iVar12 != 0) {
        iVar23 = (int)plVar9[0x13];
        lVar13 = (longlong)iVar23;
        if (iVar23 < *(int *)((longlong)plVar9 + 0x9c)) {
          *(int *)(plVar9 + 0x13) = iVar23 + 1;
          lVar28 = plVar9[0x12];
          *(undefined8 *)(lVar28 + lVar13 * 0x18) = 0xb;
          *(int *)(lVar28 + 8 + lVar13 * 0x18) = iVar12;
          *(undefined4 *)(lVar28 + 0xc + lVar13 * 0x18) = 0;
          *(undefined8 *)(lVar28 + 0x10 + lVar13 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar9,0xb,0,iVar12,0);
        }
        iVar12 = (int)plVar9[0x13];
        if (*(char *)(*plVar9 + 99) == '\0') {
          iVar23 = piVar1[5];
          iVar22 = iVar23;
          if (iVar23 < 0) {
            iVar22 = iVar12 + -1;
          }
          lVar13 = plVar9[0x12];
          iVar16 = iVar23 + -2;
          if (iVar23 < 2) {
            iVar16 = iVar12 + -1;
          }
          *(int *)(lVar13 + 8 + (longlong)iVar22 * 0x18) = iVar12;
          puVar17 = (undefined1 *)(lVar13 + (longlong)iVar16 * 0x18);
        }
        else {
          puVar17 = &DAT_14011eb68;
          DAT_14011eb70 = iVar12;
        }
        *(int *)(puVar17 + 8) = iVar12;
      }
      iVar12 = piVar1[0xc];
      if (iVar12 != 0) {
        uVar21 = piVar1[0xb];
        iVar23 = (int)plVar9[0x13];
        lVar13 = (longlong)iVar23;
        if (iVar23 < *(int *)((longlong)plVar9 + 0x9c)) {
          *(int *)(plVar9 + 0x13) = iVar23 + 1;
          lVar28 = plVar9[0x12];
          *(undefined4 *)(lVar28 + lVar13 * 0x18) = 0x3c;
          *(uint *)(lVar28 + 4 + lVar13 * 0x18) = uVar21 >> 1;
          *(int *)(lVar28 + 8 + lVar13 * 0x18) = iVar12;
          *(undefined4 *)(lVar28 + 0xc + lVar13 * 0x18) = 0;
          *(undefined8 *)(lVar28 + 0x10 + lVar13 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar9,0x3c,uVar21 >> 1,iVar12,0);
        }
      }
      iVar12 = *piVar1;
      if (iVar12 != 0) {
        uVar21 = *(uint *)(lVar14 + 0x28);
        iVar23 = (int)plVar9[0x13];
        if (iVar23 < *(int *)((longlong)plVar9 + 0x9c)) {
          lVar13 = (longlong)iVar23;
          *(int *)(plVar9 + 0x13) = iVar23 + 1;
          lVar14 = plVar9[0x12];
          *(undefined4 *)(lVar14 + lVar13 * 0x18) = 0x31;
          *(int *)(lVar14 + 4 + lVar13 * 0x18) = iVar12;
          puVar18 = (undefined8 *)(lVar14 + 8 + lVar13 * 0x18);
          *puVar18 = 0;
          puVar18[1] = 0;
          if ((uVar21 & 0x40) != 0) goto joined_r0x000140097246;
LAB_140097205:
          iVar12 = piVar1[1];
          iVar22 = (int)plVar9[0x13];
          lVar14 = (longlong)iVar22;
          if (iVar22 < *(int *)((longlong)plVar9 + 0x9c)) {
            *(int *)(plVar9 + 0x13) = iVar22 + 1;
            lVar13 = plVar9[0x12];
            *(undefined4 *)(lVar13 + lVar14 * 0x18) = 0x86;
            *(int *)(lVar13 + 4 + lVar14 * 0x18) = iVar12;
            puVar18 = (undefined8 *)(lVar13 + 8 + lVar14 * 0x18);
            *puVar18 = 0;
            puVar18[1] = 0;
            goto joined_r0x000140097246;
          }
          FUN_1400535b0((longlong)plVar9,0x86,iVar12,0,0);
          if ((uVar21 & 0x200) == 0) goto LAB_14009717a;
LAB_140097287:
          if ((uVar21 & 0x2000) != 0) {
LAB_140097294:
            lVar14 = *(longlong *)(piVar1 + 0x10);
            if (*(longlong *)(lVar14 + 0x30) == 0) {
              iVar12 = -0x8000;
            }
            else {
              plVar24 = (longlong *)(*(longlong *)(uVar8 + 0x20) + 0x18);
              iVar12 = -1;
              do {
                iVar12 = iVar12 + 1;
                lVar13 = *plVar24;
                plVar24 = plVar24 + 4;
              } while (lVar13 != *(longlong *)(lVar14 + 0x30));
            }
            iVar22 = piVar1[2];
            uVar5 = *(undefined4 *)(lVar14 + 0x58);
            iVar16 = (int)plVar9[0x13];
            lVar13 = (longlong)iVar16;
            if (iVar16 < *(int *)((longlong)plVar9 + 0x9c)) {
              *(int *)(plVar9 + 0x13) = iVar16 + 1;
              lVar28 = plVar9[0x12];
              *(undefined4 *)(lVar28 + lVar13 * 0x18) = 99;
              *(int *)(lVar28 + 4 + lVar13 * 0x18) = iVar22;
              *(undefined4 *)(lVar28 + 8 + lVar13 * 0x18) = uVar5;
              *(int *)(lVar28 + 0xc + lVar13 * 0x18) = iVar12;
              *(undefined8 *)(lVar28 + 0x10 + lVar13 * 0x18) = 0;
            }
            else {
              FUN_1400535b0((longlong)plVar9,99,iVar22,uVar5,iVar12);
            }
            plVar24 = (longlong *)puVar6[2];
            piVar15 = FUN_140074710(puVar6,lVar14);
            if (piVar15 != (int *)0x0) {
              if (*(char *)(*plVar24 + 99) == '\0') {
                lVar14 = plVar24[0x12];
                lVar13 = plVar24[0x13];
                *(undefined1 *)(lVar14 + -0x17 + (longlong)(int)lVar13 * 0x18) = 0xf7;
                *(int **)(lVar14 + -8 + (longlong)(int)lVar13 * 0x18) = piVar15;
              }
              else if ((*(longlong *)(*plVar24 + 0x300) == 0) &&
                      (*piVar15 = *piVar15 + -1, *piVar15 == 0)) {
                lVar14 = *(longlong *)(piVar15 + 4);
                if (lVar14 == 0) {
LAB_1400974c6:
                  if (DAT_14011ca28 != 0) {
                    iVar12 = (*DAT_14011ca60)(piVar15);
                    DAT_14011e7a0 = DAT_14011e7a0 - iVar12;
                    DAT_14011e7e8 = DAT_14011e7e8 + -1;
                  }
                  (*DAT_14011ca50)(piVar15);
                }
                else if (*(longlong *)(lVar14 + 0x300) == 0) {
                  if (*(int **)(lVar14 + 0x1f0) <= piVar15) goto LAB_1400974c6;
                  if (piVar15 < *(int **)(lVar14 + 0x1e0)) {
                    if (piVar15 < *(int **)(lVar14 + 0x1e8)) goto LAB_1400974c6;
                    *(undefined8 *)piVar15 = *(undefined8 *)(lVar14 + 0x1c8);
                    *(int **)(lVar14 + 0x1c8) = piVar15;
                  }
                  else {
                    *(undefined8 *)piVar15 = *(undefined8 *)(lVar14 + 0x1d8);
                    *(int **)(lVar14 + 0x1d8) = piVar15;
                  }
                }
                else {
                  FUN_14001cf80(lVar14,(ulonglong)piVar15);
                }
              }
            }
          }
          iVar12 = piVar1[2];
          iVar22 = (int)plVar9[0x13];
          lVar14 = (longlong)iVar22;
          if (*(int *)((longlong)plVar9 + 0x9c) <= iVar22) {
            FUN_1400535b0((longlong)plVar9,0x86,iVar12,0,0);
            cVar19 = *(char *)((longlong)piVar1 + 0x35);
            goto joined_r0x00014009740c;
          }
          *(int *)(plVar9 + 0x13) = iVar22 + 1;
          lVar13 = plVar9[0x12];
          *(undefined4 *)(lVar13 + lVar14 * 0x18) = 0x86;
          *(int *)(lVar13 + 4 + lVar14 * 0x18) = iVar12;
          puVar18 = (undefined8 *)(lVar13 + 8 + lVar14 * 0x18);
          *puVar18 = 0;
          puVar18[1] = 0;
          if (*(char *)((longlong)piVar1 + 0x35) != 'B') goto LAB_140097412;
LAB_14009719a:
          iVar12 = piVar1[7];
          iVar22 = piVar1[0xe];
          iVar16 = (int)plVar9[0x13];
          lVar14 = (longlong)iVar16;
          if (iVar16 < *(int *)((longlong)plVar9 + 0x9c)) {
            *(int *)(plVar9 + 0x13) = iVar16 + 1;
            lVar13 = plVar9[0x12];
            *(undefined4 *)(lVar13 + lVar14 * 0x18) = 0xc;
            *(int *)(lVar13 + 4 + lVar14 * 0x18) = iVar22;
            goto LAB_140097443;
          }
          uVar20 = 0xc;
LAB_14009746e:
          FUN_1400535b0((longlong)plVar9,uVar20,iVar22,iVar12,0);
        }
        else {
          iVar23 = FUN_1400535b0((longlong)plVar9,0x31,iVar12,0,0);
          if ((uVar21 & 0x40) == 0) goto LAB_140097205;
joined_r0x000140097246:
          if ((uVar21 & 0x200) != 0) goto LAB_140097287;
LAB_14009717a:
          if (((uVar21 & 0x2000) != 0) && (*(longlong *)(piVar1 + 0x10) != 0)) goto LAB_140097294;
          cVar19 = *(char *)((longlong)piVar1 + 0x35);
joined_r0x00014009740c:
          if (cVar19 == 'B') goto LAB_14009719a;
LAB_140097412:
          iVar12 = piVar1[7];
          iVar22 = (int)plVar9[0x13];
          lVar14 = (longlong)iVar22;
          if (*(int *)((longlong)plVar9 + 0x9c) <= iVar22) {
            uVar20 = 0xb;
            iVar22 = 0;
            goto LAB_14009746e;
          }
          *(int *)(plVar9 + 0x13) = iVar22 + 1;
          lVar13 = plVar9[0x12];
          *(undefined8 *)(lVar13 + lVar14 * 0x18) = 0xb;
LAB_140097443:
          *(int *)(lVar13 + 8 + lVar14 * 0x18) = iVar12;
          *(undefined4 *)(lVar13 + 0xc + lVar14 * 0x18) = 0;
          *(undefined8 *)(lVar13 + 0x10 + lVar14 * 0x18) = 0;
        }
        puVar17 = &DAT_14011eb68;
        if (*(char *)(*plVar9 + 99) == '\0') {
          iVar12 = (int)plVar9[0x13] + -1;
          if (-1 < iVar23) {
            iVar12 = iVar23;
          }
          puVar17 = (undefined1 *)((longlong)iVar12 * 0x18 + plVar9[0x12]);
        }
        *(int *)(puVar17 + 8) = (int)plVar9[0x13];
      }
      bVar10 = 1 < (longlong)uVar31;
      uVar31 = uVar27;
    } while (bVar10);
  }
  plVar24 = (longlong *)plVar9[3];
  if (*(int *)((longlong)plVar24 + 0x44) + (int)plVar24[9] < 0) {
    FUN_14007fcb0(plVar24,(longlong)plVar9,~*(uint *)((longlong)param_1 + 0x34));
  }
  else {
    *(int *)(plVar24[10] + (longlong)(int)~*(uint *)((longlong)param_1 + 0x34) * 4) =
         (int)plVar9[0x13];
  }
  bVar3 = *(byte *)(param_1 + 8);
  if (bVar3 != 0) {
    puVar18 = param_1 + 0x6c;
    uVar21 = 0;
    do {
      lVar14 = (ulonglong)*(byte *)((longlong)puVar18 + 0x34) * 0x70;
      if ((*(byte *)(lVar7 + 0x48 + lVar14) & 0x10) == 0) {
        lVar14 = *(longlong *)(lVar7 + 0x28 + lVar14);
        uVar30 = *(uint *)(puVar18[10] + 0x28);
        if ((uVar30 & 0x240) == 0) {
          if ((uVar30 & 0x2000) == 0) goto LAB_140097590;
          plVar24 = puVar18 + 8;
        }
        else {
          plVar24 = (longlong *)(puVar18[10] + 0x20);
        }
        lVar13 = *plVar24;
        if ((lVar13 != 0) && (*(char *)(uVar8 + 99) == '\0')) {
          iVar12 = (int)lVar11;
          if ((*(char *)((longlong)param_1 + 0x42) != '\0') &&
             ((*(byte *)(*(longlong *)(lVar13 + 0x18) + 0x30) & 0x80) == 0)) {
            iVar12 = *(int *)(param_1 + 10);
          }
          iVar23 = *(int *)(puVar18 + 4) + 1;
          iVar22 = iVar23;
          if (*(int *)(puVar18 + 4) < -1) {
            iVar22 = (int)plVar9[0x13] + -1;
          }
          pcVar25 = &DAT_14011eb68;
          if (*(char *)(*plVar9 + 99) == '\0') {
            pcVar25 = (char *)((longlong)iVar22 * 0x18 + plVar9[0x12]);
          }
          pcVar2 = pcVar25 + (longlong)(iVar12 - iVar23) * 0x18;
          iVar12 = *(int *)((longlong)puVar18 + 4);
          do {
            if (*(int *)(pcVar25 + 4) == iVar12) {
              cVar19 = *pcVar25;
              if (cVar19 == '\x16') {
LAB_140097745:
                *(undefined4 *)(pcVar25 + 4) = *(undefined4 *)(puVar18 + 1);
              }
              else if (cVar19 == -0x7b) {
                *(undefined4 *)(pcVar25 + 4) = *(undefined4 *)(puVar18 + 1);
                *pcVar25 = -0x74;
              }
              else if (cVar19 == '\\') {
                uVar31 = (ulonglong)*(int *)(pcVar25 + 8);
                if ((char)*(uint *)(lVar14 + 0x30) < '\0') {
                  plVar24 = (longlong *)(lVar14 + 0x10);
                  do {
                    lVar28 = *plVar24;
                    plVar24 = (longlong *)(lVar28 + 0x28);
                  } while ((*(uint *)(lVar28 + 100) & 3) != 2);
                  uVar31 = (ulonglong)*(ushort *)(*(longlong *)(lVar28 + 8) + uVar31 * 2);
                }
                else if ((-1 < (short)*(int *)(pcVar25 + 8)) &&
                        ((*(uint *)(lVar14 + 0x30) & 0x20) != 0)) {
                  puVar26 = (ushort *)(*(longlong *)(lVar14 + 8) + 0x12);
                  lVar28 = -1;
                  do {
                    uVar29 = (short)uVar31 + (ushort)((*puVar26 >> 5 & 1) != 0);
                    uVar31 = (ulonglong)uVar29;
                    lVar28 = lVar28 + 1;
                    puVar26 = puVar26 + 0xc;
                  } while (lVar28 < (short)uVar29);
                }
                if ((ulonglong)*(ushort *)(lVar13 + 0x60) != 0) {
                  uVar27 = 0;
                  do {
                    if ((short)uVar31 == *(short *)(*(longlong *)(lVar13 + 8) + uVar27 * 2)) {
                      if (-1 < (short)uVar27) {
                        *(uint *)(pcVar25 + 8) = (uint)uVar27 & 0x7fff;
                        goto LAB_140097745;
                      }
                      break;
                    }
                    uVar27 = uVar27 + 1;
                  } while (*(ushort *)(lVar13 + 0x60) != uVar27);
                }
              }
            }
            pcVar25 = pcVar25 + 0x18;
          } while (pcVar25 < pcVar2);
        }
      }
      else {
        iVar12 = *(int *)(puVar18 + 4);
        plVar24 = (longlong *)puVar6[2];
        iVar23 = iVar12;
        if (iVar12 < 0) {
          iVar23 = (int)plVar24[0x13] + -1;
        }
        pcVar25 = &DAT_14011eb68;
        if (*(char *)(*plVar24 + 99) == '\0') {
          pcVar25 = (char *)((longlong)iVar23 * 0x18 + plVar24[0x12]);
        }
        iVar23 = (int)plVar24[0x13] - iVar12;
        if ((iVar23 != 0 && iVar12 <= (int)plVar24[0x13]) && *(char *)(*puVar6 + 99) == '\0') {
          iVar12 = *(int *)((longlong)puVar18 + 4);
          iVar22 = *(int *)(lVar14 + lVar7 + 0x40);
          do {
            if (*(int *)(pcVar25 + 4) == iVar12) {
              if (*pcVar25 == -0x7b) {
                *pcVar25 = '|';
                pcVar25[4] = '\0';
                pcVar25[5] = '\0';
                pcVar25[6] = '\0';
                pcVar25[7] = '\0';
              }
              else if (*pcVar25 == '\\') {
                *pcVar25 = 'N';
                *(int *)(pcVar25 + 4) = *(int *)(pcVar25 + 8) + iVar22;
                *(undefined4 *)(pcVar25 + 8) = *(undefined4 *)(pcVar25 + 0xc);
                pcVar25[0xc] = '\0';
                pcVar25[0xd] = '\0';
                pcVar25[0xe] = '\0';
                pcVar25[0xf] = '\0';
              }
            }
            pcVar25 = pcVar25 + 0x18;
            iVar23 = iVar23 + -1;
          } while (iVar23 != 0);
        }
      }
LAB_140097590:
      uVar21 = uVar21 + 1;
      puVar18 = puVar18 + 0xc;
    } while (uVar21 != bVar3);
  }
  if (param_1[0xc] != 0) {
    FUN_1400a1240(param_1);
  }
  *(undefined4 *)(puVar6 + 0x17) = *(undefined4 *)(param_1 + 7);
  FUN_1400a1350(uVar8,param_1);
  return;
}

