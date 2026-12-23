
void FUN_1400abae0(undefined8 *param_1)

{
  byte bVar1;
  char cVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  ulonglong *puVar5;
  longlong *plVar6;
  char *pcVar7;
  longlong lVar8;
  undefined *puVar9;
  longlong *plVar10;
  byte bVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  longlong lVar17;
  longlong lVar18;
  longlong lVar19;
  int *piVar20;
  longlong lVar21;
  undefined1 *puVar22;
  undefined1 uVar23;
  undefined4 uVar24;
  int iVar25;
  int iVar26;
  int iVar27;
  int iVar28;
  int iVar29;
  int iVar30;
  undefined4 uVar31;
  
  puVar5 = (ulonglong *)*param_1;
  lVar21 = param_1[1];
  plVar6 = (longlong *)param_1[2];
  if (*(int *)(lVar21 + 0x84) == 0) {
    lVar18 = lVar21;
    do {
      lVar19 = *(longlong *)(lVar18 + 0x50);
      pcVar7 = *(char **)(lVar19 + 0x38);
      if ((pcVar7 == "nth_value") || (pcVar7 == "first_value")) {
        uVar3 = *(undefined4 *)(lVar18 + 100);
        iVar15 = *(int *)((longlong)puVar5 + 0x44);
        iVar28 = iVar15 + -1;
        *(int *)((longlong)puVar5 + 0x44) = iVar28;
        if (*(char *)((longlong)puVar5 + 0x1f) == '\0') {
          iVar30 = (int)puVar5[7] + 1;
          *(int *)(puVar5 + 7) = iVar30;
        }
        else {
          bVar11 = *(char *)((longlong)puVar5 + 0x1f) - 1;
          *(byte *)((longlong)puVar5 + 0x1f) = bVar11;
          iVar30 = *(int *)((longlong)puVar5 + (ulonglong)bVar11 * 4 + 200);
        }
        uVar4 = *(undefined4 *)(lVar18 + 0x60);
        iVar27 = (int)plVar6[0x13];
        lVar17 = (longlong)iVar27;
        if (iVar27 < *(int *)((longlong)plVar6 + 0x9c)) {
          *(int *)(plVar6 + 0x13) = iVar27 + 1;
          lVar8 = plVar6[0x12];
          *(undefined8 *)(lVar8 + lVar17 * 0x18) = 0x49;
          *(undefined4 *)(lVar8 + 8 + lVar17 * 0x18) = uVar4;
          *(undefined4 *)(lVar8 + 0xc + lVar17 * 0x18) = 0;
          *(undefined8 *)(lVar8 + 0x10 + lVar17 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar6,0x49,0,uVar4,0);
        }
        if (*(char **)(lVar19 + 0x38) == "nth_value") {
          uVar4 = *(undefined4 *)(lVar21 + 0x58);
          iVar29 = *(int *)(lVar18 + 0x7c) + 1;
          iVar27 = (int)plVar6[0x13];
          lVar19 = (longlong)iVar27;
          if (iVar27 < *(int *)((longlong)plVar6 + 0x9c)) {
            *(int *)(plVar6 + 0x13) = iVar27 + 1;
            lVar17 = plVar6[0x12];
            *(undefined4 *)(lVar17 + lVar19 * 0x18) = 0x5c;
            *(undefined4 *)(lVar17 + 4 + lVar19 * 0x18) = uVar4;
            *(int *)(lVar17 + 8 + lVar19 * 0x18) = iVar29;
            *(int *)(lVar17 + 0xc + lVar19 * 0x18) = iVar30;
            *(undefined8 *)(lVar17 + 0x10 + lVar19 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar6,0x5c,uVar4,iVar29,iVar30);
          }
          FUN_1400ab230((longlong *)puVar5,iVar30,2);
        }
        else {
          iVar27 = (int)plVar6[0x13];
          lVar19 = (longlong)iVar27;
          if (iVar27 < *(int *)((longlong)plVar6 + 0x9c)) {
            *(int *)(plVar6 + 0x13) = iVar27 + 1;
            lVar17 = plVar6[0x12];
            *(undefined8 *)(lVar17 + lVar19 * 0x18) = 0x100000046;
            *(int *)(lVar17 + 8 + lVar19 * 0x18) = iVar30;
            *(undefined4 *)(lVar17 + 0xc + lVar19 * 0x18) = 0;
            *(undefined8 *)(lVar17 + 0x10 + lVar19 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar6,0x46,1,iVar30,0);
          }
        }
        uVar4 = *(undefined4 *)(lVar18 + 0x68);
        iVar27 = (int)plVar6[0x13];
        lVar19 = (longlong)iVar27;
        if (iVar27 < *(int *)((longlong)plVar6 + 0x9c)) {
          *(int *)(plVar6 + 0x13) = iVar27 + 1;
          lVar17 = plVar6[0x12];
          *(undefined4 *)(lVar17 + lVar19 * 0x18) = 0x6a;
          *(int *)(lVar17 + 4 + lVar19 * 0x18) = iVar30;
          *(undefined4 *)(lVar17 + 8 + lVar19 * 0x18) = uVar4;
          *(int *)(lVar17 + 0xc + lVar19 * 0x18) = iVar30;
          *(undefined8 *)(lVar17 + 0x10 + lVar19 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar6,0x6a,iVar30,uVar4,iVar30);
        }
        iVar29 = *(int *)(lVar18 + 0x68) + 1;
        iVar27 = (int)plVar6[0x13];
        lVar19 = (longlong)iVar27;
        if (iVar27 < *(int *)((longlong)plVar6 + 0x9c)) {
          *(int *)(plVar6 + 0x13) = iVar27 + 1;
          lVar17 = plVar6[0x12];
          *(undefined4 *)(lVar17 + lVar19 * 0x18) = 0x36;
          *(int *)(lVar17 + 4 + lVar19 * 0x18) = iVar29;
          *(int *)(lVar17 + 8 + lVar19 * 0x18) = iVar28;
          *(int *)(lVar17 + 0xc + lVar19 * 0x18) = iVar30;
          *(undefined8 *)(lVar17 + 0x10 + lVar19 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar6,0x36,iVar29,iVar28,iVar30);
        }
        iVar28 = (int)plVar6[0x13];
        lVar19 = (longlong)iVar28;
        if (iVar28 < *(int *)((longlong)plVar6 + 0x9c)) {
          *(int *)(plVar6 + 0x13) = iVar28 + 1;
          lVar17 = plVar6[0x12];
          *(undefined4 *)(lVar17 + lVar19 * 0x18) = 0x20;
          *(undefined4 *)(lVar17 + 4 + lVar19 * 0x18) = uVar3;
          *(undefined4 *)(lVar17 + 8 + lVar19 * 0x18) = 0;
          *(int *)(lVar17 + 0xc + lVar19 * 0x18) = iVar30;
          *(undefined8 *)(lVar17 + 0x10 + lVar19 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar6,0x20,uVar3,0,iVar30);
        }
        uVar4 = *(undefined4 *)(lVar18 + 0x60);
        uVar31 = *(undefined4 *)(lVar18 + 0x7c);
        iVar28 = (int)plVar6[0x13];
        lVar19 = (longlong)iVar28;
        if (iVar28 < *(int *)((longlong)plVar6 + 0x9c)) {
          *(int *)(plVar6 + 0x13) = iVar28 + 1;
          lVar17 = plVar6[0x12];
          *(undefined4 *)(lVar17 + lVar19 * 0x18) = 0x5c;
          *(undefined4 *)(lVar17 + 4 + lVar19 * 0x18) = uVar3;
          *(undefined4 *)(lVar17 + 8 + lVar19 * 0x18) = uVar31;
          *(undefined4 *)(lVar17 + 0xc + lVar19 * 0x18) = uVar4;
          *(undefined8 *)(lVar17 + 0x10 + lVar19 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar6,0x5c,uVar3,uVar31,uVar4);
        }
        plVar10 = (longlong *)plVar6[3];
        iVar15 = -iVar15;
        if (*(int *)((longlong)plVar10 + 0x44) + (int)plVar10[9] < 0) {
          FUN_14007fcb0(plVar10,(longlong)plVar6,iVar15);
        }
        else {
          *(int *)(plVar10[10] + (longlong)iVar15 * 4) = (int)plVar6[0x13];
        }
        if (iVar30 != 0) {
          bVar11 = *(byte *)((longlong)puVar5 + 0x1f);
joined_r0x0001400abf42:
          if (bVar11 < 8) {
            *(byte *)((longlong)puVar5 + 0x1f) = bVar11 + 1;
            *(int *)((longlong)puVar5 + (ulonglong)bVar11 * 4 + 200) = iVar30;
          }
        }
      }
      else if ((pcVar7 == "lead") || (pcVar7 == "lag")) {
        iVar28 = **(int **)(*(longlong *)(lVar18 + 0x70) + 0x20);
        uVar3 = *(undefined4 *)(lVar18 + 100);
        iVar15 = *(int *)((longlong)puVar5 + 0x44);
        iVar27 = iVar15 + -1;
        *(int *)((longlong)puVar5 + 0x44) = iVar27;
        if (*(char *)((longlong)puVar5 + 0x1f) == '\0') {
          iVar30 = (int)puVar5[7] + 1;
          *(int *)(puVar5 + 7) = iVar30;
        }
        else {
          bVar11 = *(char *)((longlong)puVar5 + 0x1f) - 1;
          *(byte *)((longlong)puVar5 + 0x1f) = bVar11;
          iVar30 = *(int *)((longlong)puVar5 + (ulonglong)bVar11 * 4 + 200);
        }
        uVar4 = *(undefined4 *)(lVar21 + 0x58);
        if (iVar28 < 3) {
          iVar29 = *(int *)(lVar18 + 0x60);
          iVar26 = (int)plVar6[0x13];
          lVar17 = (longlong)iVar26;
          if (iVar26 < *(int *)((longlong)plVar6 + 0x9c)) {
            *(int *)(plVar6 + 0x13) = iVar26 + 1;
            lVar8 = plVar6[0x12];
            *(undefined8 *)(lVar8 + lVar17 * 0x18) = 0x49;
            *(int *)(lVar8 + 8 + lVar17 * 0x18) = iVar29;
            *(undefined4 *)(lVar8 + 0xc + lVar17 * 0x18) = 0;
            *(undefined8 *)(lVar8 + 0x10 + lVar17 * 0x18) = 0;
          }
          else {
            uVar31 = 0;
            uVar23 = 0x49;
            uVar24 = 0;
LAB_1400ac02a:
            FUN_1400535b0((longlong)plVar6,uVar23,uVar24,iVar29,uVar31);
          }
        }
        else {
          uVar31 = *(undefined4 *)(lVar18 + 0x60);
          iVar29 = *(int *)(lVar18 + 0x7c) + 2;
          iVar26 = (int)plVar6[0x13];
          lVar17 = (longlong)iVar26;
          if (*(int *)((longlong)plVar6 + 0x9c) <= iVar26) {
            uVar23 = 0x5c;
            uVar24 = uVar4;
            goto LAB_1400ac02a;
          }
          *(int *)(plVar6 + 0x13) = iVar26 + 1;
          lVar8 = plVar6[0x12];
          *(undefined4 *)(lVar8 + lVar17 * 0x18) = 0x5c;
          *(undefined4 *)(lVar8 + 4 + lVar17 * 0x18) = uVar4;
          *(int *)(lVar8 + 8 + lVar17 * 0x18) = iVar29;
          *(undefined4 *)(lVar8 + 0xc + lVar17 * 0x18) = uVar31;
          *(undefined8 *)(lVar8 + 0x10 + lVar17 * 0x18) = 0;
        }
        iVar29 = (int)plVar6[0x13];
        lVar17 = (longlong)iVar29;
        if (iVar29 < *(int *)((longlong)plVar6 + 0x9c)) {
          *(int *)(plVar6 + 0x13) = iVar29 + 1;
          lVar8 = plVar6[0x12];
          *(undefined4 *)(lVar8 + lVar17 * 0x18) = 0x85;
          *(undefined4 *)(lVar8 + 4 + lVar17 * 0x18) = uVar4;
          *(int *)(lVar8 + 8 + lVar17 * 0x18) = iVar30;
          *(undefined4 *)(lVar8 + 0xc + lVar17 * 0x18) = 0;
          *(undefined8 *)(lVar8 + 0x10 + lVar17 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar6,0x85,uVar4,iVar30,0);
        }
        puVar9 = *(undefined **)(lVar19 + 0x38);
        if (iVar28 < 2) {
          iVar29 = (uint)(puVar9 == &DAT_140104d0e) * 2 + -1;
          iVar28 = (int)plVar6[0x13];
          lVar19 = (longlong)iVar28;
          if (iVar28 < *(int *)((longlong)plVar6 + 0x9c)) {
            *(int *)(plVar6 + 0x13) = iVar28 + 1;
            lVar17 = plVar6[0x12];
            *(undefined4 *)(lVar17 + lVar19 * 0x18) = 0x54;
            *(int *)(lVar17 + 4 + lVar19 * 0x18) = iVar30;
            *(int *)(lVar17 + 8 + lVar19 * 0x18) = iVar29;
            *(undefined4 *)(lVar17 + 0xc + lVar19 * 0x18) = 0;
            *(undefined8 *)(lVar17 + 0x10 + lVar19 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar6,0x54,iVar30,iVar29,0);
          }
        }
        else {
          if (*(char *)((longlong)puVar5 + 0x1f) == '\0') {
            iVar28 = (int)puVar5[7] + 1;
            *(int *)(puVar5 + 7) = iVar28;
          }
          else {
            bVar11 = *(char *)((longlong)puVar5 + 0x1f) - 1;
            *(byte *)((longlong)puVar5 + 0x1f) = bVar11;
            iVar28 = *(int *)((longlong)puVar5 + (ulonglong)bVar11 * 4 + 200);
          }
          iVar26 = *(int *)(lVar18 + 0x7c) + 1;
          iVar29 = (int)plVar6[0x13];
          lVar19 = (longlong)iVar29;
          if (iVar29 < *(int *)((longlong)plVar6 + 0x9c)) {
            *(int *)(plVar6 + 0x13) = iVar29 + 1;
            lVar17 = plVar6[0x12];
            *(undefined4 *)(lVar17 + lVar19 * 0x18) = 0x5c;
            *(undefined4 *)(lVar17 + 4 + lVar19 * 0x18) = uVar4;
            *(int *)(lVar17 + 8 + lVar19 * 0x18) = iVar26;
            *(int *)(lVar17 + 0xc + lVar19 * 0x18) = iVar28;
            *(undefined8 *)(lVar17 + 0x10 + lVar19 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar6,0x5c,uVar4,iVar26,iVar28);
          }
          bVar11 = puVar9 == &DAT_140104d0e ^ 0x6b;
          iVar29 = (int)plVar6[0x13];
          lVar19 = (longlong)iVar29;
          if (iVar29 < *(int *)((longlong)plVar6 + 0x9c)) {
            *(int *)(plVar6 + 0x13) = iVar29 + 1;
            lVar17 = plVar6[0x12];
            *(byte *)(lVar17 + lVar19 * 0x18) = bVar11;
            *(undefined2 *)(lVar17 + 2 + lVar19 * 0x18) = 0;
            *(int *)(lVar17 + 4 + lVar19 * 0x18) = iVar28;
            *(int *)(lVar17 + 8 + lVar19 * 0x18) = iVar30;
            *(int *)(lVar17 + 0xc + lVar19 * 0x18) = iVar30;
            *(undefined8 *)(lVar17 + 0x10 + lVar19 * 0x18) = 0;
            *(undefined1 *)(lVar17 + 1 + lVar19 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar6,bVar11,iVar28,iVar30,iVar30);
          }
          if (iVar28 != 0) {
            bVar11 = *(byte *)((longlong)puVar5 + 0x1f);
            if ((ulonglong)bVar11 < 8) {
              *(byte *)((longlong)puVar5 + 0x1f) = bVar11 + 1;
              *(int *)((longlong)puVar5 + (ulonglong)bVar11 * 4 + 200) = iVar28;
            }
          }
        }
        iVar28 = (int)plVar6[0x13];
        lVar19 = (longlong)iVar28;
        if (iVar28 < *(int *)((longlong)plVar6 + 0x9c)) {
          *(int *)(plVar6 + 0x13) = iVar28 + 1;
          lVar17 = plVar6[0x12];
          *(undefined4 *)(lVar17 + lVar19 * 0x18) = 0x20;
          *(undefined4 *)(lVar17 + 4 + lVar19 * 0x18) = uVar3;
          *(int *)(lVar17 + 8 + lVar19 * 0x18) = iVar27;
          *(int *)(lVar17 + 0xc + lVar19 * 0x18) = iVar30;
          *(undefined8 *)(lVar17 + 0x10 + lVar19 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar6,0x20,uVar3,iVar27,iVar30);
        }
        uVar4 = *(undefined4 *)(lVar18 + 0x60);
        uVar31 = *(undefined4 *)(lVar18 + 0x7c);
        iVar28 = (int)plVar6[0x13];
        lVar19 = (longlong)iVar28;
        if (iVar28 < *(int *)((longlong)plVar6 + 0x9c)) {
          *(int *)(plVar6 + 0x13) = iVar28 + 1;
          lVar17 = plVar6[0x12];
          *(undefined4 *)(lVar17 + lVar19 * 0x18) = 0x5c;
          *(undefined4 *)(lVar17 + 4 + lVar19 * 0x18) = uVar3;
          *(undefined4 *)(lVar17 + 8 + lVar19 * 0x18) = uVar31;
          *(undefined4 *)(lVar17 + 0xc + lVar19 * 0x18) = uVar4;
          *(undefined8 *)(lVar17 + 0x10 + lVar19 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar6,0x5c,uVar3,uVar31,uVar4);
        }
        plVar10 = (longlong *)plVar6[3];
        iVar15 = -iVar15;
        if (*(int *)((longlong)plVar10 + 0x44) + (int)plVar10[9] < 0) {
          FUN_14007fcb0(plVar10,(longlong)plVar6,iVar15);
        }
        else {
          *(int *)(plVar10[10] + (longlong)iVar15 * 4) = (int)plVar6[0x13];
        }
        if (iVar30 != 0) {
          bVar11 = *(byte *)((longlong)puVar5 + 0x1f);
          goto joined_r0x0001400abf42;
        }
      }
      lVar18 = *(longlong *)(lVar18 + 0x40);
    } while (lVar18 != 0);
    goto LAB_1400acb95;
  }
  if (*(int **)(lVar21 + 0x18) == (int *)0x0) {
    iVar28 = 0;
  }
  else {
    iVar28 = **(int **)(lVar21 + 0x18);
  }
  uVar3 = *(undefined4 *)(lVar21 + 100);
  iVar30 = *(int *)((longlong)puVar5 + 0x44);
  iVar15 = iVar30 + -2;
  *(int *)((longlong)puVar5 + 0x44) = iVar15;
  cVar2 = *(char *)((longlong)puVar5 + 0x1f);
  if (cVar2 == '\0') {
    iVar27 = (int)puVar5[7] + 1;
    *(int *)(puVar5 + 7) = iVar27;
LAB_1400ac3b7:
    iVar29 = (int)puVar5[7] + 1;
    *(int *)(puVar5 + 7) = iVar29;
    bVar11 = 0;
    if (iVar28 == 0) goto LAB_1400ac396;
LAB_1400ac3ca:
    if (iVar28 == 1) {
      if (bVar11 == 0) {
        iVar13 = (int)puVar5[7] + 1;
        *(int *)(puVar5 + 7) = iVar13;
      }
      else {
        bVar1 = bVar11 - 1;
        *(byte *)((longlong)puVar5 + 0x1f) = bVar1;
        iVar13 = *(int *)((longlong)puVar5 + (ulonglong)bVar1 * 4 + 200);
        if (bVar1 != 0) {
          *(byte *)((longlong)puVar5 + 0x1f) = bVar11 - 2;
          iVar26 = *(int *)((longlong)puVar5 + (ulonglong)(byte)(bVar11 - 2) * 4 + 200);
          goto LAB_1400ac478;
        }
      }
      iVar14 = (int)puVar5[7] + 1;
      iVar26 = iVar14;
LAB_1400ac475:
      *(int *)(puVar5 + 7) = iVar14;
    }
    else {
      iVar26 = (int)puVar5[5];
      iVar14 = iVar26 - iVar28;
      if (iVar26 < iVar28) {
        iVar13 = (int)puVar5[7] + 1;
        *(int *)(puVar5 + 7) = (int)puVar5[7] + iVar28;
        iVar12 = iVar26 - iVar28;
        if (iVar28 <= iVar26) goto LAB_1400ac428;
LAB_1400ac44f:
        iVar26 = (int)puVar5[7] + 1;
        iVar14 = (int)puVar5[7] + iVar28;
        goto LAB_1400ac475;
      }
      iVar13 = *(int *)((longlong)puVar5 + 0x2c);
      *(int *)((longlong)puVar5 + 0x2c) = iVar13 + iVar28;
      *(int *)(puVar5 + 5) = iVar14;
      iVar12 = iVar14 - iVar28;
      if (iVar14 < iVar28) goto LAB_1400ac44f;
LAB_1400ac428:
      iVar26 = *(int *)((longlong)puVar5 + 0x2c);
      *(int *)((longlong)puVar5 + 0x2c) = iVar26 + iVar28;
      *(int *)(puVar5 + 5) = iVar12;
    }
  }
  else {
    bVar11 = cVar2 - 1;
    *(byte *)((longlong)puVar5 + 0x1f) = bVar11;
    iVar27 = *(int *)((longlong)puVar5 + (ulonglong)bVar11 * 4 + 200);
    if (bVar11 == 0) goto LAB_1400ac3b7;
    bVar11 = cVar2 - 2;
    *(byte *)((longlong)puVar5 + 0x1f) = bVar11;
    iVar29 = *(int *)((longlong)puVar5 + (ulonglong)bVar11 * 4 + 200);
    if (iVar28 != 0) goto LAB_1400ac3ca;
LAB_1400ac396:
    iVar26 = 0;
    iVar13 = 0;
  }
LAB_1400ac478:
  uVar4 = *(undefined4 *)(lVar21 + 0x58);
  iVar14 = (int)plVar6[0x13];
  lVar18 = (longlong)iVar14;
  if (iVar14 < *(int *)((longlong)plVar6 + 0x9c)) {
    *(int *)(plVar6 + 0x13) = iVar14 + 1;
    lVar19 = plVar6[0x12];
    *(undefined4 *)(lVar19 + lVar18 * 0x18) = 0x85;
    *(undefined4 *)(lVar19 + 4 + lVar18 * 0x18) = uVar4;
    *(int *)(lVar19 + 8 + lVar18 * 0x18) = iVar27;
    *(undefined4 *)(lVar19 + 0xc + lVar18 * 0x18) = 0;
    *(undefined8 *)(lVar19 + 0x10 + lVar18 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar6,0x85,uVar4,iVar27,0);
  }
  iVar14 = iVar30 + -1;
  FUN_1400ade30(param_1,*(undefined4 *)(lVar21 + 0x58),iVar13);
  lVar18 = lVar21;
  do {
    uVar4 = *(undefined4 *)(lVar18 + 0x5c);
    iVar12 = (int)plVar6[0x13];
    lVar19 = (longlong)iVar12;
    if (iVar12 < *(int *)((longlong)plVar6 + 0x9c)) {
      *(int *)(plVar6 + 0x13) = iVar12 + 1;
      lVar17 = plVar6[0x12];
      *(undefined8 *)(lVar17 + lVar19 * 0x18) = 0x49;
      *(undefined4 *)(lVar17 + 8 + lVar19 * 0x18) = uVar4;
      *(undefined4 *)(lVar17 + 0xc + lVar19 * 0x18) = 0;
      *(undefined8 *)(lVar17 + 0x10 + lVar19 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar6,0x49,0,uVar4,0);
    }
    lVar18 = *(longlong *)(lVar18 + 0x40);
  } while (lVar18 != 0);
  uVar4 = *(undefined4 *)(lVar21 + 0x84);
  iVar12 = (int)plVar6[0x13];
  lVar18 = (longlong)iVar12;
  if (iVar12 < *(int *)((longlong)plVar6 + 0x9c)) {
    *(int *)(plVar6 + 0x13) = iVar12 + 1;
    lVar19 = plVar6[0x12];
    *(undefined4 *)(lVar19 + lVar18 * 0x18) = 0x19;
    *(undefined4 *)(lVar19 + 4 + lVar18 * 0x18) = uVar3;
    *(int *)(lVar19 + 8 + lVar18 * 0x18) = iVar15;
    *(undefined4 *)(lVar19 + 0xc + lVar18 * 0x18) = uVar4;
    *(undefined8 *)(lVar19 + 0x10 + lVar18 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar6,0x19,uVar3,iVar15,uVar4);
  }
  iVar12 = (int)plVar6[0x13];
  if (iVar12 < *(int *)((longlong)plVar6 + 0x9c)) {
    lVar19 = (longlong)iVar12;
    *(int *)(plVar6 + 0x13) = iVar12 + 1;
    lVar18 = plVar6[0x12];
    *(undefined4 *)(lVar18 + lVar19 * 0x18) = 0x85;
    *(undefined4 *)(lVar18 + 4 + lVar19 * 0x18) = uVar3;
    *(int *)(lVar18 + 8 + lVar19 * 0x18) = iVar29;
    *(undefined4 *)(lVar18 + 0xc + lVar19 * 0x18) = 0;
    *(undefined8 *)(lVar18 + 0x10 + lVar19 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar6,0x85,uVar3,iVar29,0);
  }
  uVar4 = *(undefined4 *)(lVar21 + 0x88);
  iVar16 = (int)plVar6[0x13];
  lVar18 = (longlong)iVar16;
  if (iVar16 < *(int *)((longlong)plVar6 + 0x9c)) {
    *(int *)(plVar6 + 0x13) = iVar16 + 1;
    lVar19 = plVar6[0x12];
    *(undefined4 *)(lVar19 + lVar18 * 0x18) = 0x36;
    *(undefined4 *)(lVar19 + 4 + lVar18 * 0x18) = uVar4;
    *(int *)(lVar19 + 8 + lVar18 * 0x18) = iVar15;
    *(int *)(lVar19 + 0xc + lVar18 * 0x18) = iVar29;
    *(undefined8 *)(lVar19 + 0x10 + lVar18 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar6,0x36,uVar4,iVar15,iVar29);
  }
  cVar2 = *(char *)(lVar21 + 0x24);
  if (cVar2 != 'B') {
    if (cVar2 == 'U') {
      iVar15 = (int)plVar6[0x13];
      lVar18 = (longlong)iVar15;
      if (iVar15 < *(int *)((longlong)plVar6 + 0x9c)) {
        *(int *)(plVar6 + 0x13) = iVar15 + 1;
        lVar19 = plVar6[0x12];
        *(undefined4 *)(lVar19 + lVar18 * 0x18) = 0x35;
        *(int *)(lVar19 + 4 + lVar18 * 0x18) = iVar27;
        *(int *)(lVar19 + 8 + lVar18 * 0x18) = iVar14;
        *(int *)(lVar19 + 0xc + lVar18 * 0x18) = iVar29;
        *(undefined8 *)(lVar19 + 0x10 + lVar18 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar6,0x35,iVar27,iVar14,iVar29);
      }
    }
    else {
      iVar15 = 0;
      if (*(uint **)(lVar21 + 0x18) == (uint *)0x0) {
        piVar20 = (int *)0x0;
        if (cVar2 == '^') goto LAB_1400ac7e2;
joined_r0x0001400ac8cc:
        if (piVar20 == (int *)0x0) goto LAB_1400ac8d2;
LAB_1400ac755:
        FUN_1400ade30(param_1,uVar3,iVar26);
        iVar16 = (int)plVar6[0x13];
        lVar18 = (longlong)iVar16;
        if (iVar16 < *(int *)((longlong)plVar6 + 0x9c)) {
          *(int *)(plVar6 + 0x13) = iVar16 + 1;
          lVar19 = plVar6[0x12];
          *(undefined4 *)(lVar19 + lVar18 * 0x18) = 0x58;
          *(int *)(lVar19 + 4 + lVar18 * 0x18) = iVar26;
          *(int *)(lVar19 + 8 + lVar18 * 0x18) = iVar13;
          *(int *)(lVar19 + 0xc + lVar18 * 0x18) = iVar28;
          *(undefined8 *)(lVar19 + 0x10 + lVar18 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar6,0x58,iVar26,iVar13,iVar28);
        }
        if (*(char *)(*plVar6 + 99) == '\0') {
          lVar18 = plVar6[0x12];
          lVar19 = plVar6[0x13];
          *(undefined1 *)(lVar18 + -0x17 + (longlong)(int)lVar19 * 0x18) = 0xf7;
          *(int **)(lVar18 + -8 + (longlong)(int)lVar19 * 0x18) = piVar20;
        }
        else if ((*(longlong *)(*plVar6 + 0x300) == 0) && (*piVar20 = *piVar20 + -1, *piVar20 == 0))
        {
          lVar18 = *(longlong *)(piVar20 + 4);
          if (lVar18 == 0) {
LAB_1400acc2a:
            if (DAT_14011ca28 != 0) {
              iVar16 = (*DAT_14011ca60)(piVar20);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar16;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(piVar20);
          }
          else if (*(longlong *)(lVar18 + 0x300) == 0) {
            if (*(int **)(lVar18 + 0x1f0) <= piVar20) goto LAB_1400acc2a;
            if (piVar20 < *(int **)(lVar18 + 0x1e0)) {
              if (piVar20 < *(int **)(lVar18 + 0x1e8)) goto LAB_1400acc2a;
              *(undefined8 *)piVar20 = *(undefined8 *)(lVar18 + 0x1c8);
              *(int **)(lVar18 + 0x1c8) = piVar20;
            }
            else {
              *(undefined8 *)piVar20 = *(undefined8 *)(lVar18 + 0x1d8);
              *(int **)(lVar18 + 0x1d8) = piVar20;
            }
          }
          else {
            FUN_14001cf80(lVar18,(ulonglong)piVar20);
          }
        }
        iVar16 = (int)plVar6[0x13];
        lVar18 = (longlong)iVar16;
        iVar25 = iVar16 + 1;
        if (iVar16 < *(int *)((longlong)plVar6 + 0x9c)) {
          *(int *)(plVar6 + 0x13) = iVar25;
          lVar19 = plVar6[0x12];
          *(undefined4 *)(lVar19 + lVar18 * 0x18) = 0x10;
          *(int *)(lVar19 + 4 + lVar18 * 0x18) = iVar25;
          *(int *)(lVar19 + 8 + lVar18 * 0x18) = iVar14;
          *(int *)(lVar19 + 0xc + lVar18 * 0x18) = iVar25;
          goto LAB_1400ac96b;
        }
        uVar23 = 0x10;
LAB_1400ac998:
        FUN_1400535b0((longlong)plVar6,uVar23,iVar25,iVar14,iVar25);
      }
      else {
        piVar20 = (int *)FUN_140091270(puVar5,*(uint **)(lVar21 + 0x18),0,0);
        if (*(char *)(lVar21 + 0x24) != '^') goto joined_r0x0001400ac8cc;
LAB_1400ac7e2:
        iVar15 = (int)plVar6[0x13];
        if (*(int *)((longlong)plVar6 + 0x9c) <= iVar15) {
          iVar15 = FUN_1400535b0((longlong)plVar6,0x35,iVar27,0,iVar29);
          goto joined_r0x0001400ac8cc;
        }
        lVar19 = (longlong)iVar15;
        *(int *)(plVar6 + 0x13) = iVar15 + 1;
        lVar18 = plVar6[0x12];
        *(undefined4 *)(lVar18 + lVar19 * 0x18) = 0x35;
        *(int *)(lVar18 + 4 + lVar19 * 0x18) = iVar27;
        *(undefined4 *)(lVar18 + 8 + lVar19 * 0x18) = 0;
        *(int *)(lVar18 + 0xc + lVar19 * 0x18) = iVar29;
        *(undefined8 *)(lVar18 + 0x10 + lVar19 * 0x18) = 0;
        if (piVar20 != (int *)0x0) goto LAB_1400ac755;
LAB_1400ac8d2:
        iVar16 = (int)plVar6[0x13];
        lVar18 = (longlong)iVar16;
        if (*(int *)((longlong)plVar6 + 0x9c) <= iVar16) {
          iVar25 = 0;
          uVar23 = 0xb;
          goto LAB_1400ac998;
        }
        *(int *)(plVar6 + 0x13) = iVar16 + 1;
        lVar19 = plVar6[0x12];
        *(undefined8 *)(lVar19 + lVar18 * 0x18) = 0xb;
        *(int *)(lVar19 + 8 + lVar18 * 0x18) = iVar14;
        *(undefined4 *)(lVar19 + 0xc + lVar18 * 0x18) = 0;
LAB_1400ac96b:
        *(undefined8 *)(lVar19 + 0x10 + lVar18 * 0x18) = 0;
      }
      if (iVar15 != 0) {
        if (*(char *)(*plVar6 + 99) == '\0') {
          iVar14 = (int)plVar6[0x13] + -1;
          if (-1 < iVar15) {
            iVar14 = iVar15;
          }
          puVar22 = (undefined1 *)((longlong)iVar14 * 0x18 + plVar6[0x12]);
        }
        else {
          puVar22 = &DAT_14011eb68;
        }
        *(int *)(puVar22 + 8) = (int)plVar6[0x13];
      }
    }
  }
  FUN_1400adf30(param_1,lVar21,uVar3,0,*(int *)(param_1 + 4));
  plVar10 = (longlong *)plVar6[3];
  if (*(int *)((longlong)plVar10 + 0x44) + (int)plVar10[9] < 0) {
    FUN_14007fcb0(plVar10,(longlong)plVar6,-iVar30);
    iVar15 = (int)plVar6[0x13];
    if (*(int *)((longlong)plVar6 + 0x9c) <= iVar15) goto LAB_1400aca74;
LAB_1400aca1f:
    *(int *)(plVar6 + 0x13) = iVar15 + 1;
    lVar21 = plVar6[0x12];
    lVar18 = (longlong)iVar15;
    *(undefined4 *)(lVar21 + lVar18 * 0x18) = 5;
    *(undefined4 *)(lVar21 + 4 + lVar18 * 0x18) = uVar3;
    *(int *)(lVar21 + 8 + lVar18 * 0x18) = iVar12;
    *(undefined4 *)(lVar21 + 0xc + lVar18 * 0x18) = 0;
    *(undefined8 *)(lVar21 + 0x10 + lVar18 * 0x18) = 0;
  }
  else {
    iVar15 = (int)plVar6[0x13];
    *(int *)(plVar10[10] + (longlong)-iVar30 * 4) = iVar15;
    if (iVar15 < *(int *)((longlong)plVar6 + 0x9c)) goto LAB_1400aca1f;
LAB_1400aca74:
    FUN_1400535b0((longlong)plVar6,5,uVar3,iVar12,0);
  }
  iVar15 = (int)plVar6[0x13];
  if (*(char *)(*plVar6 + 99) == '\0') {
    iVar30 = iVar12;
    if (iVar12 < 1) {
      iVar30 = iVar15;
    }
    iVar14 = iVar12 + 1;
    if (iVar12 < -1) {
      iVar14 = iVar15 + -1;
    }
    lVar21 = plVar6[0x12];
    *(int *)(lVar21 + -0x10 + (longlong)iVar30 * 0x18) = iVar15;
    puVar22 = (undefined1 *)(lVar21 + (longlong)iVar14 * 0x18);
  }
  else {
    puVar22 = &DAT_14011eb68;
    DAT_14011eb70 = iVar15;
  }
  *(int *)(puVar22 + 8) = iVar15;
  if (iVar29 != 0) {
    bVar11 = *(byte *)((longlong)puVar5 + 0x1f);
    if ((ulonglong)bVar11 < 8) {
      *(byte *)((longlong)puVar5 + 0x1f) = bVar11 + 1;
      *(int *)((longlong)puVar5 + (ulonglong)bVar11 * 4 + 200) = iVar29;
    }
  }
  if (iVar27 != 0) {
    bVar11 = *(byte *)((longlong)puVar5 + 0x1f);
    if ((ulonglong)bVar11 < 8) {
      *(byte *)((longlong)puVar5 + 0x1f) = bVar11 + 1;
      *(int *)((longlong)puVar5 + (ulonglong)bVar11 * 4 + 200) = iVar27;
    }
  }
  if (iVar28 != 0) {
    if (iVar28 == 1) {
      if (iVar26 != 0) {
        bVar11 = *(byte *)((longlong)puVar5 + 0x1f);
        if ((ulonglong)bVar11 < 8) {
          *(byte *)((longlong)puVar5 + 0x1f) = bVar11 + 1;
          *(int *)((longlong)puVar5 + (ulonglong)bVar11 * 4 + 200) = iVar26;
        }
      }
      if (iVar13 != 0) {
        bVar11 = *(byte *)((longlong)puVar5 + 0x1f);
        if ((ulonglong)bVar11 < 8) {
          *(byte *)((longlong)puVar5 + 0x1f) = bVar11 + 1;
          *(int *)((longlong)puVar5 + (ulonglong)bVar11 * 4 + 200) = iVar13;
        }
      }
    }
    else if ((int)puVar5[5] < iVar28) {
      *(int *)(puVar5 + 5) = iVar28;
      *(int *)((longlong)puVar5 + 0x2c) = iVar26;
    }
  }
  FUN_1400ab590(param_1,1);
LAB_1400acb95:
  uVar3 = *(undefined4 *)(param_1 + 3);
  uVar4 = *(undefined4 *)((longlong)param_1 + 0x1c);
  iVar28 = (int)plVar6[0x13];
  lVar21 = (longlong)iVar28;
  if (iVar28 < *(int *)((longlong)plVar6 + 0x9c)) {
    *(int *)(plVar6 + 0x13) = iVar28 + 1;
    lVar18 = plVar6[0x12];
    *(undefined4 *)(lVar18 + lVar21 * 0x18) = 0xc;
    *(undefined4 *)(lVar18 + 4 + lVar21 * 0x18) = uVar4;
    *(undefined4 *)(lVar18 + 8 + lVar21 * 0x18) = uVar3;
    *(undefined4 *)(lVar18 + 0xc + lVar21 * 0x18) = 0;
    *(undefined8 *)(lVar18 + 0x10 + lVar21 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar6,0xc,uVar4,uVar3,0);
  }
  return;
}

