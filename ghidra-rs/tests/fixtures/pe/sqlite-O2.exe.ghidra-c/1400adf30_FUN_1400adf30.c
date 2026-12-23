
void FUN_1400adf30(undefined8 *param_1,longlong param_2,undefined4 param_3,uint param_4,int param_5)

{
  char cVar1;
  int iVar2;
  ulonglong *puVar3;
  undefined8 *puVar4;
  ulonglong uVar5;
  char cVar6;
  byte bVar7;
  int iVar8;
  uint uVar9;
  longlong *plVar10;
  longlong lVar11;
  longlong lVar12;
  ulonglong uVar13;
  longlong *plVar14;
  undefined1 *puVar15;
  uint uVar16;
  char cVar17;
  int iVar18;
  undefined4 uVar19;
  char *pcVar20;
  int iVar21;
  longlong lVar22;
  int *piVar23;
  int iVar24;
  int iVar25;
  int local_64;
  
  puVar3 = (ulonglong *)*param_1;
  plVar10 = (longlong *)puVar3[2];
  if (plVar10 == (longlong *)0x0) {
    if ((puVar3[0x14] == 0) && ((*(byte *)(*puVar3 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)puVar3 + 0x23) = 1;
    }
    plVar10 = FUN_1400119b0((longlong *)puVar3);
  }
  if (param_2 != 0) {
    cVar17 = (param_4 == 0) + -0x61;
    lVar22 = param_2;
    do {
      puVar4 = *(undefined8 **)(lVar22 + 0x50);
      iVar8 = 0;
      if (*(char *)(lVar22 + 0x8c) == '\0') {
        piVar23 = *(int **)(*(longlong *)(lVar22 + 0x70) + 0x20);
        iVar8 = 0;
        if ((piVar23 != (int *)0x0) && (iVar8 = *piVar23, 0 < iVar8)) {
          iVar18 = 0;
          do {
            if (iVar18 == 1) {
              iVar24 = (int)plVar10[0x13];
              if ((char *)puVar4[7] != "nth_value") goto LAB_1400ae187;
              uVar19 = *(undefined4 *)(param_2 + 0x58);
              iVar25 = *(int *)(lVar22 + 0x7c) + 1;
              if (*(int *)((longlong)plVar10 + 0x9c) <= iVar24) {
                iVar21 = param_5 + 1;
                goto LAB_1400ae1ae;
              }
              lVar12 = (longlong)iVar24;
              *(int *)(plVar10 + 0x13) = iVar24 + 1;
              lVar11 = plVar10[0x12];
              *(undefined4 *)(lVar11 + lVar12 * 0x18) = 0x5c;
              *(undefined4 *)(lVar11 + 4 + lVar12 * 0x18) = uVar19;
              *(int *)(lVar11 + 8 + lVar12 * 0x18) = iVar25;
              *(int *)(lVar11 + 0xc + lVar12 * 0x18) = param_5 + 1;
              *(undefined8 *)(lVar11 + 0x10 + lVar12 * 0x18) = 0;
            }
            else {
              iVar24 = (int)plVar10[0x13];
LAB_1400ae187:
              iVar25 = *(int *)(lVar22 + 0x7c) + iVar18;
              iVar21 = iVar18 + param_5;
              if (iVar24 < *(int *)((longlong)plVar10 + 0x9c)) {
                *(int *)(plVar10 + 0x13) = iVar24 + 1;
                lVar11 = plVar10[0x12];
                lVar12 = (longlong)iVar24;
                *(undefined4 *)(lVar11 + lVar12 * 0x18) = 0x5c;
                *(undefined4 *)(lVar11 + 4 + lVar12 * 0x18) = param_3;
                *(int *)(lVar11 + 8 + lVar12 * 0x18) = iVar25;
                *(int *)(lVar11 + 0xc + lVar12 * 0x18) = iVar21;
                *(undefined8 *)(lVar11 + 0x10 + lVar12 * 0x18) = 0;
              }
              else {
                uVar19 = param_3;
LAB_1400ae1ae:
                FUN_1400535b0((longlong)plVar10,0x5c,uVar19,iVar25,iVar21);
              }
            }
            iVar18 = iVar18 + 1;
          } while (iVar8 != iVar18);
        }
      }
      if (((*(int *)(param_2 + 0x84) == 0) && ((*(byte *)((longlong)puVar4 + 5) & 0x10) != 0)) &&
         (*(char *)(lVar22 + 0x21) != 'Z')) {
        iVar24 = (int)plVar10[0x13];
        if (iVar24 < *(int *)((longlong)plVar10 + 0x9c)) {
          lVar12 = (longlong)iVar24;
          *(int *)(plVar10 + 0x13) = iVar24 + 1;
          lVar11 = plVar10[0x12];
          *(undefined4 *)(lVar11 + lVar12 * 0x18) = 0x32;
          *(int *)(lVar11 + 4 + lVar12 * 0x18) = param_5;
          puVar4 = (undefined8 *)(lVar11 + 8 + lVar12 * 0x18);
          *puVar4 = 0;
          puVar4[1] = 0;
          if (param_4 != 0) goto LAB_1400ae260;
LAB_1400ae478:
          iVar18 = *(int *)(lVar22 + 0x68) + 1;
          iVar8 = (int)plVar10[0x13];
          lVar11 = (longlong)iVar8;
          if (iVar8 < *(int *)((longlong)plVar10 + 0x9c)) {
            *(int *)(plVar10 + 0x13) = iVar8 + 1;
            lVar12 = plVar10[0x12];
            *(undefined4 *)(lVar12 + lVar11 * 0x18) = 0x54;
            *(int *)(lVar12 + 4 + lVar11 * 0x18) = iVar18;
            *(undefined8 *)(lVar12 + 8 + lVar11 * 0x18) = 1;
            *(undefined8 *)(lVar12 + 0x10 + lVar11 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar10,0x54,iVar18,1,0);
          }
          uVar19 = *(undefined4 *)(lVar22 + 0x68);
          iVar8 = (int)plVar10[0x13];
          lVar11 = (longlong)iVar8;
          if (iVar8 < *(int *)((longlong)plVar10 + 0x9c)) {
            *(int *)(plVar10 + 0x13) = iVar8 + 1;
            lVar12 = plVar10[0x12];
            *(undefined4 *)(lVar12 + lVar11 * 0x18) = 0x4f;
            *(int *)(lVar12 + 4 + lVar11 * 0x18) = param_5;
            *(undefined4 *)(lVar12 + 8 + lVar11 * 0x18) = uVar19;
            *(undefined4 *)(lVar12 + 0xc + lVar11 * 0x18) = 0;
            *(undefined8 *)(lVar12 + 0x10 + lVar11 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar10,0x4f,param_5,uVar19,0);
          }
          iVar8 = *(int *)(lVar22 + 0x68);
          iVar18 = (int)plVar10[0x13];
          lVar11 = (longlong)iVar18;
          if (iVar18 < *(int *)((longlong)plVar10 + 0x9c)) {
            *(int *)(plVar10 + 0x13) = iVar18 + 1;
            lVar12 = plVar10[0x12];
            *(undefined4 *)(lVar12 + lVar11 * 0x18) = 0x5f;
            *(int *)(lVar12 + 4 + lVar11 * 0x18) = iVar8;
            *(undefined4 *)(lVar12 + 8 + lVar11 * 0x18) = 2;
            *(int *)(lVar12 + 0xc + lVar11 * 0x18) = iVar8 + 2;
            *(undefined8 *)(lVar12 + 0x10 + lVar11 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar10,0x5f,iVar8,2,iVar8 + 2);
          }
          uVar19 = *(undefined4 *)(lVar22 + 100);
          iVar18 = *(int *)(lVar22 + 0x68) + 2;
          iVar8 = (int)plVar10[0x13];
          lVar11 = (longlong)iVar8;
          if (iVar8 < *(int *)((longlong)plVar10 + 0x9c)) {
            *(int *)(plVar10 + 0x13) = iVar8 + 1;
            lVar12 = plVar10[0x12];
            *(undefined4 *)(lVar12 + lVar11 * 0x18) = 0x88;
            *(undefined4 *)(lVar12 + 4 + lVar11 * 0x18) = uVar19;
            *(int *)(lVar12 + 8 + lVar11 * 0x18) = iVar18;
            *(undefined4 *)(lVar12 + 0xc + lVar11 * 0x18) = 0;
            *(undefined8 *)(lVar12 + 0x10 + lVar11 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar10,0x88,uVar19,iVar18,0);
          }
        }
        else {
          iVar24 = FUN_1400535b0((longlong)plVar10,0x32,param_5,0,0);
          if (param_4 == 0) goto LAB_1400ae478;
LAB_1400ae260:
          uVar19 = *(undefined4 *)(lVar22 + 100);
          iVar8 = (int)plVar10[0x13];
          if (iVar8 < *(int *)((longlong)plVar10 + 0x9c)) {
            lVar12 = (longlong)iVar8;
            *(int *)(plVar10 + 0x13) = iVar8 + 1;
            lVar11 = plVar10[0x12];
            *(undefined4 *)(lVar11 + lVar12 * 0x18) = 0x19;
            *(undefined4 *)(lVar11 + 4 + lVar12 * 0x18) = uVar19;
            *(undefined4 *)(lVar11 + 8 + lVar12 * 0x18) = 0;
            *(int *)(lVar11 + 0xc + lVar12 * 0x18) = param_5;
            *(undefined8 *)(lVar11 + 0x10 + lVar12 * 0x18) = 0;
          }
          else {
            iVar8 = FUN_1400535b0((longlong)plVar10,0x19,uVar19,0,param_5);
          }
          if (*(char *)(*plVar10 + 99) == '\0') {
            lVar11 = plVar10[0x12];
            *(undefined1 *)(lVar11 + 1 + (longlong)iVar8 * 0x18) = 0xfd;
            *(undefined4 *)(lVar11 + 0x10 + (longlong)iVar8 * 0x18) = 1;
          }
          uVar19 = *(undefined4 *)(lVar22 + 100);
          iVar8 = (int)plVar10[0x13];
          lVar11 = (longlong)iVar8;
          if (iVar8 < *(int *)((longlong)plVar10 + 0x9c)) {
            *(int *)(plVar10 + 0x13) = iVar8 + 1;
            lVar12 = plVar10[0x12];
            *(undefined4 *)(lVar12 + lVar11 * 0x18) = 0x80;
            *(undefined4 *)(lVar12 + 4 + lVar11 * 0x18) = uVar19;
            puVar4 = (undefined8 *)(lVar12 + 8 + lVar11 * 0x18);
            *puVar4 = 0;
            puVar4[1] = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar10,0x80,uVar19,0,0);
          }
          iVar8 = (int)plVar10[0x13];
          puVar15 = &DAT_14011eb68;
          if (*(char *)(*plVar10 + 99) == '\0') {
            puVar15 = (undefined1 *)
                      ((longlong)(int)((iVar8 < 2 | 0xfffffffe) + iVar8) * 0x18 + plVar10[0x12]);
          }
          *(int *)(puVar15 + 8) = iVar8;
        }
        iVar8 = (int)plVar10[0x13];
        puVar15 = &DAT_14011eb68;
        if (*(char *)(*plVar10 + 99) == '\0') {
          iVar18 = iVar8 + -1;
          if (-1 < iVar24) {
            iVar18 = iVar24;
          }
LAB_1400aeae8:
          puVar15 = (undefined1 *)((longlong)iVar18 * 0x18 + plVar10[0x12]);
        }
LAB_1400aeafa:
        *(int *)(puVar15 + 8) = iVar8;
      }
      else if (*(int *)(lVar22 + 0x68) == 0) {
        if ((code *)puVar4[3] != FUN_1400aeb50) {
          if (*(longlong *)(lVar22 + 0x48) == 0) {
            local_64 = 0;
          }
          else {
            if (*(char *)((longlong)puVar3 + 0x1f) == '\0') {
              iVar18 = (int)puVar3[7] + 1;
              *(int *)(puVar3 + 7) = iVar18;
            }
            else {
              bVar7 = *(char *)((longlong)puVar3 + 0x1f) - 1;
              *(byte *)((longlong)puVar3 + 0x1f) = bVar7;
              iVar18 = *(int *)((longlong)puVar3 + (ulonglong)bVar7 * 4 + 200);
            }
            iVar21 = *(int *)(lVar22 + 0x7c) + iVar8;
            iVar24 = (int)plVar10[0x13];
            lVar11 = (longlong)iVar24;
            if (iVar24 < *(int *)((longlong)plVar10 + 0x9c)) {
              *(int *)(plVar10 + 0x13) = iVar24 + 1;
              lVar12 = plVar10[0x12];
              *(undefined4 *)(lVar12 + lVar11 * 0x18) = 0x5c;
              *(undefined4 *)(lVar12 + 4 + lVar11 * 0x18) = param_3;
              *(int *)(lVar12 + 8 + lVar11 * 0x18) = iVar21;
              *(int *)(lVar12 + 0xc + lVar11 * 0x18) = iVar18;
              *(undefined8 *)(lVar12 + 0x10 + lVar11 * 0x18) = 0;
            }
            else {
              FUN_1400535b0((longlong)plVar10,0x5c,param_3,iVar21,iVar18);
            }
            local_64 = (int)plVar10[0x13];
            if (local_64 < *(int *)((longlong)plVar10 + 0x9c)) {
              lVar12 = (longlong)local_64;
              *(int *)(plVar10 + 0x13) = local_64 + 1;
              lVar11 = plVar10[0x12];
              *(undefined4 *)(lVar11 + lVar12 * 0x18) = 0x14;
              *(int *)(lVar11 + 4 + lVar12 * 0x18) = iVar18;
              *(undefined8 *)(lVar11 + 8 + lVar12 * 0x18) = 0x100000000;
              *(undefined8 *)(lVar11 + 0x10 + lVar12 * 0x18) = 0;
            }
            else {
              local_64 = FUN_1400535b0((longlong)plVar10,0x14,iVar18,0,1);
            }
            if (iVar18 != 0) {
              bVar7 = *(byte *)((longlong)puVar3 + 0x1f);
              if ((ulonglong)bVar7 < 8) {
                *(byte *)((longlong)puVar3 + 0x1f) = bVar7 + 1;
                *(int *)((longlong)puVar3 + (ulonglong)bVar7 * 4 + 200) = iVar18;
              }
            }
          }
          iVar18 = param_5;
          if (*(char *)(lVar22 + 0x8c) != '\0') {
            iVar24 = (int)plVar10[0x13];
            lVar11 = *(longlong *)(lVar22 + 0x70);
            iVar8 = **(int **)(lVar11 + 0x20);
            if (iVar8 == 1) {
              if (*(char *)((longlong)puVar3 + 0x1f) == '\0') {
                iVar21 = (int)puVar3[7] + 1;
                iVar18 = iVar21;
                goto LAB_1400ae5bd;
              }
              bVar7 = *(char *)((longlong)puVar3 + 0x1f) - 1;
              *(byte *)((longlong)puVar3 + 0x1f) = bVar7;
              iVar18 = *(int *)((longlong)puVar3 + (ulonglong)bVar7 * 4 + 200);
            }
            else if ((int)puVar3[5] < iVar8) {
              iVar18 = (int)puVar3[7] + 1;
              iVar21 = (int)puVar3[7] + iVar8;
LAB_1400ae5bd:
              *(int *)(puVar3 + 7) = iVar21;
            }
            else {
              iVar18 = *(int *)((longlong)puVar3 + 0x2c);
              *(int *)((longlong)puVar3 + 0x2c) = iVar18 + iVar8;
              *(int *)(puVar3 + 5) = (int)puVar3[5] - iVar8;
            }
            piVar23 = *(int **)(lVar11 + 0x20);
            iVar21 = *piVar23;
            if (0 < iVar21) {
              uVar5 = puVar3[2];
              piVar23 = piVar23 + 2;
              iVar25 = 0;
              do {
                uVar16 = iVar18 + iVar25;
                uVar13 = FUN_140074a40(puVar3,*(byte **)piVar23,(ulonglong)uVar16);
                uVar9 = (uint)uVar13;
                if (uVar16 != uVar9) {
                  iVar2 = *(int *)(uVar5 + 0x98);
                  lVar11 = (longlong)iVar2;
                  if (iVar2 < *(int *)(uVar5 + 0x9c)) {
                    *(int *)(uVar5 + 0x98) = iVar2 + 1;
                    lVar12 = *(longlong *)(uVar5 + 0x90);
                    *(undefined4 *)(lVar12 + lVar11 * 0x18) = 0x4f;
                    *(uint *)(lVar12 + 4 + lVar11 * 0x18) = uVar9;
                    *(uint *)(lVar12 + 8 + lVar11 * 0x18) = uVar16;
                    *(undefined4 *)(lVar12 + 0xc + lVar11 * 0x18) = 0;
                    *(undefined8 *)(lVar12 + 0x10 + lVar11 * 0x18) = 0;
                  }
                  else {
                    FUN_1400535b0(uVar5,0x4f,uVar9,uVar16,0);
                  }
                }
                iVar25 = iVar25 + 1;
                piVar23 = piVar23 + 8;
              } while (iVar21 != iVar25);
              iVar21 = (int)plVar10[0x13];
              if (iVar24 < iVar21) {
                cVar1 = *(char *)(*plVar10 + 99);
                do {
                  pcVar20 = &DAT_14011eb68;
                  cVar6 = DAT_14011eb68;
                  if (cVar1 == '\0') {
                    iVar25 = iVar24;
                    if (iVar24 < 0) {
                      iVar25 = iVar21 + -1;
                    }
                    pcVar20 = (char *)((longlong)iVar25 * 0x18 + plVar10[0x12]);
                    cVar6 = *pcVar20;
                  }
                  if ((cVar6 == '\\') && (*(int *)(pcVar20 + 4) == *(int *)(lVar22 + 0x58))) {
                    *(undefined4 *)(pcVar20 + 4) = param_3;
                  }
                  iVar24 = iVar24 + 1;
                } while (iVar21 != iVar24);
              }
            }
          }
          if ((*(byte *)((longlong)puVar4 + 4) & 0x20) != 0) {
            plVar14 = FUN_140055ee0(puVar3,*(byte **)(*(longlong *)
                                                       (*(longlong *)(lVar22 + 0x70) + 0x20) + 8));
            if (plVar14 == (longlong *)0x0) {
              plVar14 = *(longlong **)(*puVar3 + 0x10);
            }
            FUN_140073cc0(plVar10,0x53,0,0,0,plVar14,0xfffffffe);
          }
          uVar19 = *(undefined4 *)(lVar22 + 0x5c);
          iVar24 = (int)plVar10[0x13];
          lVar11 = (longlong)iVar24;
          if (iVar24 < *(int *)((longlong)plVar10 + 0x9c)) {
            *(int *)(plVar10 + 0x13) = iVar24 + 1;
            lVar12 = plVar10[0x12];
            *(char *)(lVar12 + lVar11 * 0x18) = cVar17;
            *(undefined2 *)(lVar12 + 2 + lVar11 * 0x18) = 0;
            *(uint *)(lVar12 + 4 + lVar11 * 0x18) = param_4;
            *(int *)(lVar12 + 8 + lVar11 * 0x18) = iVar18;
            *(undefined4 *)(lVar12 + 0xc + lVar11 * 0x18) = uVar19;
            *(undefined8 *)(lVar12 + 0x10 + lVar11 * 0x18) = 0;
            *(undefined1 *)(lVar12 + 1 + lVar11 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar10,cVar17,param_4,iVar18,uVar19);
          }
          lVar11 = *plVar10;
          if (*(char *)(lVar11 + 99) == '\0') {
            lVar11 = plVar10[0x12];
            lVar12 = plVar10[0x13];
            *(undefined1 *)(lVar11 + -0x17 + (longlong)(int)lVar12 * 0x18) = 0xf8;
            *(undefined8 **)(lVar11 + -8 + (longlong)(int)lVar12 * 0x18) = puVar4;
          }
          else if ((*(byte *)((longlong)puVar4 + 4) & 0x10) != 0) {
            if (*(longlong *)(lVar11 + 0x300) == 0) {
              if (puVar4 < *(undefined8 **)(lVar11 + 0x1f0)) {
                if (puVar4 < *(undefined8 **)(lVar11 + 0x1e0)) {
                  if (puVar4 < *(undefined8 **)(lVar11 + 0x1e8)) goto LAB_1400ae92a;
                  *puVar4 = *(undefined8 *)(lVar11 + 0x1c8);
                  *(undefined8 **)(lVar11 + 0x1c8) = puVar4;
                }
                else {
                  *puVar4 = *(undefined8 *)(lVar11 + 0x1d8);
                  *(undefined8 **)(lVar11 + 0x1d8) = puVar4;
                }
              }
              else {
LAB_1400ae92a:
                if (DAT_14011ca28 != 0) {
                  iVar24 = (*DAT_14011ca60)(puVar4);
                  DAT_14011e7a0 = DAT_14011e7a0 - iVar24;
                  DAT_14011e7e8 = DAT_14011e7e8 + -1;
                }
                (*DAT_14011ca50)(puVar4);
              }
            }
            else {
              FUN_14001cf80(lVar11,(ulonglong)puVar4);
            }
          }
          if (0 < (longlong)(int)plVar10[0x13]) {
            *(ushort *)(plVar10[0x12] + -0x16 + (longlong)(int)plVar10[0x13] * 0x18) =
                 (ushort)iVar8 & 0xff;
          }
          if (*(char *)(lVar22 + 0x8c) != '\0') {
            if (iVar8 == 1) {
              if (iVar18 != 0) {
                bVar7 = *(byte *)((longlong)puVar3 + 0x1f);
                if ((ulonglong)bVar7 < 8) {
                  *(byte *)((longlong)puVar3 + 0x1f) = bVar7 + 1;
                  *(int *)((longlong)puVar3 + (ulonglong)bVar7 * 4 + 200) = iVar18;
                }
              }
            }
            else if ((int)puVar3[5] < iVar8) {
              *(int *)(puVar3 + 5) = iVar8;
              *(int *)((longlong)puVar3 + 0x2c) = iVar18;
            }
          }
          if (local_64 == 0) goto LAB_1400adfef;
          iVar8 = (int)plVar10[0x13];
          puVar15 = &DAT_14011eb68;
          if (*(char *)(*plVar10 + 99) == '\0') {
            iVar18 = iVar8 + -1;
            if (-1 < local_64) {
              iVar18 = local_64;
            }
            goto LAB_1400aeae8;
          }
          goto LAB_1400aeafa;
        }
      }
      else {
        iVar18 = *(int *)(lVar22 + 0x68) + (param_4 ^ 1);
        iVar8 = (int)plVar10[0x13];
        lVar11 = (longlong)iVar8;
        if (iVar8 < *(int *)((longlong)plVar10 + 0x9c)) {
          *(int *)(plVar10 + 0x13) = iVar8 + 1;
          lVar12 = plVar10[0x12];
          *(undefined4 *)(lVar12 + lVar11 * 0x18) = 0x54;
          *(int *)(lVar12 + 4 + lVar11 * 0x18) = iVar18;
          *(undefined8 *)(lVar12 + 8 + lVar11 * 0x18) = 1;
          *(undefined8 *)(lVar12 + 0x10 + lVar11 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar10,0x54,iVar18,1,0);
        }
      }
LAB_1400adfef:
      lVar22 = *(longlong *)(lVar22 + 0x40);
    } while (lVar22 != 0);
  }
  return;
}

