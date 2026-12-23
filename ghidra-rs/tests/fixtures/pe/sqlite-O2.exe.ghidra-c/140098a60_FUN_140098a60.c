
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_140098a60(longlong param_1,longlong param_2,undefined8 *param_3,ulonglong param_4,
                  byte *param_5)

{
  byte bVar1;
  char cVar2;
  uint uVar3;
  int iVar4;
  undefined4 uVar5;
  uint uVar6;
  longlong *plVar7;
  int *piVar8;
  longlong *plVar9;
  bool bVar10;
  byte bVar11;
  int iVar12;
  int iVar13;
  longlong lVar14;
  longlong lVar15;
  undefined1 *puVar16;
  ulonglong uVar17;
  short *psVar18;
  longlong lVar19;
  undefined1 uVar20;
  undefined4 uVar21;
  int iVar22;
  int iVar23;
  uint uVar24;
  ushort *puVar25;
  ulonglong uVar26;
  int iVar27;
  int iVar28;
  int iVar29;
  int iVar30;
  int iVar31;
  int iVar32;
  int iVar33;
  int iVar34;
  short sVar38;
  short sVar39;
  ushort uVar40;
  undefined1 auVar36 [16];
  undefined1 auVar35 [16];
  undefined1 auVar37 [16];
  undefined1 auVar42 [16];
  undefined1 auVar41 [16];
  undefined1 auVar43 [16];
  int local_74;
  int local_60;
  ulonglong local_50;
  
  plVar7 = *(longlong **)(param_1 + 0x10);
  uVar3 = *(uint *)((longlong)param_3 + 0x1c);
  iVar23 = *(int *)(param_1 + 0x44);
  iVar12 = iVar23 + -1;
  *(int *)(param_1 + 0x44) = iVar12;
  piVar8 = (int *)*param_3;
  bVar1 = *param_5;
  uVar21 = *(undefined4 *)(param_5 + 4);
  lVar19 = *(longlong *)(param_2 + 0x20);
  iVar4 = *(int *)((longlong)param_3 + 0x14);
  if (iVar4 != 0) {
    uVar5 = *(undefined4 *)(param_3 + 2);
    iVar27 = (int)plVar7[0x13];
    lVar14 = (longlong)iVar27;
    if (iVar27 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar27 + 1;
      lVar15 = plVar7[0x12];
      *(undefined4 *)(lVar15 + lVar14 * 0x18) = 0xc;
      *(undefined4 *)(lVar15 + 4 + lVar14 * 0x18) = uVar5;
      *(int *)(lVar15 + 8 + lVar14 * 0x18) = iVar4;
      *(undefined4 *)(lVar15 + 0xc + lVar14 * 0x18) = 0;
      *(undefined8 *)(lVar15 + 0x10 + lVar14 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0xc,uVar5,iVar4,0);
    }
    iVar4 = (int)plVar7[0x13];
    lVar14 = (longlong)iVar4;
    if (iVar4 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar4 + 1;
      lVar15 = plVar7[0x12];
      *(undefined8 *)(lVar15 + lVar14 * 0x18) = 0xb;
      *(uint *)(lVar15 + 8 + lVar14 * 0x18) = uVar3;
      *(undefined4 *)(lVar15 + 0xc + lVar14 * 0x18) = 0;
      *(undefined8 *)(lVar15 + 0x10 + lVar14 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0xb,0,uVar3,0);
    }
    plVar9 = (longlong *)plVar7[3];
    if (*(int *)((longlong)plVar9 + 0x44) + (int)plVar9[9] < 0) {
      FUN_14007fcb0(plVar9,(longlong)plVar7,~*(uint *)((longlong)param_3 + 0x14));
    }
    else {
      *(int *)(plVar9[10] + (longlong)(int)~*(uint *)((longlong)param_3 + 0x14) * 4) =
           (int)plVar7[0x13];
    }
  }
  iVar4 = *(int *)((longlong)param_3 + 0xc);
  local_50 = param_4;
  if ((bVar1 < 0xe) && ((0x2600U >> (bVar1 & 0x1f) & 1) != 0)) {
    local_60 = *(int *)(param_5 + 0xc);
    local_74 = 0;
  }
  else {
    cVar2 = *(char *)(param_1 + 0x1f);
    local_50._0_4_ = (int)param_4;
    if (cVar2 == '\0') {
      local_74 = *(int *)(param_1 + 0x38) + 1;
      *(int *)(param_1 + 0x38) = local_74;
      if ((bVar1 & 0xfd) == 0xc) {
LAB_1400994b8:
        local_60 = *(int *)(param_1 + 0x38) + 1;
        *(int *)(param_1 + 0x38) = local_60;
        local_50 = 0;
      }
      else {
        if ((int)local_50 != 1) goto LAB_1400996f3;
LAB_14009968f:
        local_60 = *(int *)(param_1 + 0x38) + 1;
        *(int *)(param_1 + 0x38) = local_60;
LAB_14009969e:
        local_50 = 1;
      }
    }
    else {
      bVar11 = cVar2 - 1;
      *(byte *)(param_1 + 0x1f) = bVar11;
      local_74 = *(int *)(param_1 + 200 + (ulonglong)bVar11 * 4);
      if ((bVar1 & 0xfd) == 0xc) {
        if (bVar11 == 0) goto LAB_1400994b8;
        *(byte *)(param_1 + 0x1f) = cVar2 - 2U;
        local_60 = *(int *)(param_1 + 200 + (ulonglong)(byte)(cVar2 - 2U) * 4);
        local_50 = 0;
      }
      else {
        if ((int)local_50 == 1) {
          if (bVar11 == 0) goto LAB_14009968f;
          *(byte *)(param_1 + 0x1f) = cVar2 - 2U;
          local_60 = *(int *)(param_1 + 200 + (ulonglong)(byte)(cVar2 - 2U) * 4);
          goto LAB_14009969e;
        }
LAB_1400996f3:
        if (*(int *)(param_1 + 0x28) < (int)local_50) {
          local_60 = *(int *)(param_1 + 0x38) + 1;
          *(int *)(param_1 + 0x38) = *(int *)(param_1 + 0x38) + (int)local_50;
        }
        else {
          local_60 = *(int *)(param_1 + 0x2c);
          *(int *)(param_1 + 0x2c) = (int)local_50 + local_60;
          *(int *)(param_1 + 0x28) = *(int *)(param_1 + 0x28) - (int)local_50;
        }
      }
    }
  }
  iVar27 = *piVar8;
  iVar28 = *(int *)(param_3 + 1);
  uVar6 = (uint)local_50;
  if ((*(byte *)((longlong)param_3 + 0x24) & 1) == 0) {
    iVar13 = (int)plVar7[0x13];
    if (iVar13 < *(int *)((longlong)plVar7 + 0x9c)) {
      lVar15 = (longlong)iVar13;
      *(int *)(plVar7 + 0x13) = iVar13 + 1;
      lVar14 = plVar7[0x12];
      *(undefined4 *)(lVar14 + lVar15 * 0x18) = 0x25;
      *(int *)(lVar14 + 4 + lVar15 * 0x18) = iVar4;
      *(uint *)(lVar14 + 8 + lVar15 * 0x18) = uVar3;
      *(undefined4 *)(lVar14 + 0xc + lVar15 * 0x18) = 0;
      *(undefined8 *)(lVar14 + 0x10 + lVar15 * 0x18) = 0;
    }
    else {
      iVar13 = FUN_1400535b0((longlong)plVar7,0x25,iVar4,uVar3,0);
    }
    iVar22 = *(int *)(param_2 + 0xc);
    if (0 < iVar22) {
      iVar29 = (int)plVar7[0x13];
      lVar14 = (longlong)iVar29;
      if (iVar29 < *(int *)((longlong)plVar7 + 0x9c)) {
        *(int *)(plVar7 + 0x13) = iVar29 + 1;
        lVar15 = plVar7[0x12];
        *(undefined4 *)(lVar15 + lVar14 * 0x18) = 0x31;
        *(int *)(lVar15 + 4 + lVar14 * 0x18) = iVar22;
        *(int *)(lVar15 + 8 + lVar14 * 0x18) = iVar12;
        *(undefined4 *)(lVar15 + 0xc + lVar14 * 0x18) = 1;
        *(undefined8 *)(lVar15 + 0x10 + lVar14 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar7,0x31,iVar22,iVar12,1);
      }
    }
    iVar12 = 1;
    iVar22 = iVar4;
  }
  else {
    iVar22 = *(int *)(param_1 + 0x34);
    iVar29 = *(int *)(param_1 + 0x38) + 1;
    *(int *)(param_1 + 0x38) = iVar29;
    *(int *)(param_1 + 0x34) = iVar22 + 1;
    if (*(int *)((longlong)param_3 + 0x14) == 0) {
      iVar30 = 0;
    }
    else {
      iVar30 = (int)plVar7[0x13];
      if (iVar30 < *(int *)((longlong)plVar7 + 0x9c)) {
        lVar15 = (longlong)iVar30;
        *(int *)(plVar7 + 0x13) = iVar30 + 1;
        lVar14 = plVar7[0x12];
        *(undefined1 *)(lVar14 + lVar15 * 0x18) = 0x11;
        *(undefined1 (*) [16])(lVar14 + 1 + lVar15 * 0x18) = (undefined1  [16])0x0;
        *(undefined8 *)(lVar14 + 0x10 + lVar15 * 0x18) = 0;
      }
      else {
        iVar30 = FUN_1400535b0((longlong)plVar7,0x11,0,0,0);
      }
    }
    iVar31 = uVar6 + (iVar27 - iVar28) + 1;
    iVar13 = (int)plVar7[0x13];
    lVar14 = (longlong)iVar13;
    if (iVar13 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar13 + 1;
      lVar15 = plVar7[0x12];
      *(undefined4 *)(lVar15 + lVar14 * 0x18) = 0x77;
      *(int *)(lVar15 + 4 + lVar14 * 0x18) = iVar22;
      *(int *)(lVar15 + 8 + lVar14 * 0x18) = iVar29;
      *(int *)(lVar15 + 0xc + lVar14 * 0x18) = iVar31;
      *(undefined8 *)(lVar15 + 0x10 + lVar14 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x77,iVar22,iVar29,iVar31);
    }
    iVar13 = (int)plVar7[0x13];
    if (iVar30 != 0) {
      if (*(char *)(*plVar7 + 99) == '\0') {
        iVar31 = iVar13 + -1;
        if (-1 < iVar30) {
          iVar31 = iVar30;
        }
        puVar16 = (undefined1 *)((longlong)iVar31 * 0x18 + plVar7[0x12]);
      }
      else {
        puVar16 = &DAT_14011eb68;
      }
      *(int *)(puVar16 + 8) = iVar13;
    }
    if (iVar13 < *(int *)((longlong)plVar7 + 0x9c)) {
      lVar15 = (longlong)iVar13;
      *(int *)(plVar7 + 0x13) = iVar13 + 1;
      lVar14 = plVar7[0x12];
      *(undefined4 *)(lVar14 + lVar15 * 0x18) = 0x24;
      *(int *)(lVar14 + 4 + lVar15 * 0x18) = iVar4;
      *(uint *)(lVar14 + 8 + lVar15 * 0x18) = uVar3;
      *(undefined4 *)(lVar14 + 0xc + lVar15 * 0x18) = 0;
      *(undefined8 *)(lVar14 + 0x10 + lVar15 * 0x18) = 0;
    }
    else {
      iVar13 = FUN_1400535b0((longlong)plVar7,0x24,iVar4,uVar3,0);
    }
    iVar30 = *(int *)(param_2 + 0xc);
    if (0 < iVar30) {
      iVar31 = (int)plVar7[0x13];
      lVar14 = (longlong)iVar31;
      if (iVar31 < *(int *)((longlong)plVar7 + 0x9c)) {
        *(int *)(plVar7 + 0x13) = iVar31 + 1;
        lVar15 = plVar7[0x12];
        *(undefined4 *)(lVar15 + lVar14 * 0x18) = 0x31;
        *(int *)(lVar15 + 4 + lVar14 * 0x18) = iVar30;
        *(int *)(lVar15 + 8 + lVar14 * 0x18) = iVar12;
        *(undefined4 *)(lVar15 + 0xc + lVar14 * 0x18) = 1;
        *(undefined8 *)(lVar15 + 0x10 + lVar14 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar7,0x31,iVar30,iVar12,1);
      }
    }
    iVar12 = (int)plVar7[0x13];
    lVar14 = (longlong)iVar12;
    if (iVar12 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar12 + 1;
      lVar15 = plVar7[0x12];
      *(undefined4 *)(lVar15 + lVar14 * 0x18) = 0x83;
      *(int *)(lVar15 + 4 + lVar14 * 0x18) = iVar4;
      *(int *)(lVar15 + 8 + lVar14 * 0x18) = iVar29;
      *(int *)(lVar15 + 0xc + lVar14 * 0x18) = iVar22;
      *(undefined8 *)(lVar15 + 0x10 + lVar14 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x83,iVar4,iVar29,iVar22);
    }
    iVar12 = 0;
  }
  iVar12 = iVar12 + (iVar27 - iVar28);
  if (0 < (int)uVar6) {
    iVar27 = iVar12 + -1;
    uVar26 = local_50 & 0xffffffff;
    if (uVar6 < 8) {
      uVar17 = 0;
LAB_1400990fd:
      lVar14 = uVar26 - uVar17;
      psVar18 = (short *)(uVar17 * 0x20 + lVar19);
      do {
        psVar18 = psVar18 + 0x10;
        iVar27 = iVar27 + (uint)(*psVar18 == 0);
        lVar14 = lVar14 + -1;
      } while (lVar14 != 0);
    }
    else {
      uVar17 = (ulonglong)(uVar6 & 0x7ffffff8);
      iVar28 = 0;
      iVar29 = 0;
      iVar30 = 0;
      lVar14 = 0;
      iVar31 = 0;
      iVar32 = 0;
      iVar33 = 0;
      iVar34 = 0;
      do {
        auVar37._0_2_ = -(ushort)((short)*(undefined4 *)(lVar19 + 0x20 + lVar14) == 0);
        sVar38 = -(ushort)(*(short *)(lVar19 + 0x40 + lVar14) == 0);
        sVar39 = -(ushort)(*(short *)(lVar19 + 0x60 + lVar14) == 0);
        uVar40 = -(ushort)(*(short *)(lVar19 + 0x80 + lVar14) == 0);
        auVar35._0_10_ = CONCAT28(0xffff,(ulonglong)uVar40 << 0x30);
        auVar36._10_2_ = 0xffff;
        auVar36._0_10_ = auVar35._0_10_;
        auVar36._12_2_ = uVar40;
        auVar36._14_2_ = uVar40;
        auVar35._12_4_ = auVar36._12_4_;
        auVar35._10_2_ = sVar39;
        auVar37._8_8_ = (undefined8)(CONCAT64(auVar35._10_6_,CONCAT22(sVar39,uVar40)) >> 0x10);
        auVar37._6_2_ = sVar38;
        auVar37._4_2_ = sVar38;
        auVar37._2_2_ = auVar37._0_2_;
        auVar37 = auVar37 & _DAT_1400fc9c0;
        iVar27 = iVar27 + auVar37._0_4_;
        iVar28 = iVar28 + auVar37._4_4_;
        iVar29 = iVar29 + auVar37._8_4_;
        iVar30 = iVar30 + auVar37._12_4_;
        auVar43._0_2_ = -(ushort)((short)*(undefined4 *)(lVar19 + 0xa0 + lVar14) == 0);
        sVar38 = -(ushort)(*(short *)(lVar19 + 0xc0 + lVar14) == 0);
        sVar39 = -(ushort)(*(short *)(lVar19 + 0xe0 + lVar14) == 0);
        uVar40 = -(ushort)(*(short *)(lVar19 + 0x100 + lVar14) == 0);
        auVar41._0_10_ = CONCAT28(0xffff,(ulonglong)uVar40 << 0x30);
        auVar42._10_2_ = 0xffff;
        auVar42._0_10_ = auVar41._0_10_;
        auVar42._12_2_ = uVar40;
        auVar42._14_2_ = uVar40;
        auVar41._12_4_ = auVar42._12_4_;
        auVar41._10_2_ = sVar39;
        auVar43._8_8_ = (undefined8)(CONCAT64(auVar41._10_6_,CONCAT22(sVar39,uVar40)) >> 0x10);
        auVar43._6_2_ = sVar38;
        auVar43._4_2_ = sVar38;
        auVar43._2_2_ = auVar43._0_2_;
        auVar43 = auVar43 & _DAT_1400fc9c0;
        iVar31 = iVar31 + auVar43._0_4_;
        iVar32 = iVar32 + auVar43._4_4_;
        iVar33 = iVar33 + auVar43._8_4_;
        iVar34 = iVar34 + auVar43._12_4_;
        lVar14 = lVar14 + 0x100;
      } while ((ulonglong)((uint)(local_50 >> 3) & 0xfffffff) * 0x100 != lVar14);
      iVar27 = iVar34 + iVar30 + iVar32 + iVar28 + iVar33 + iVar29 + iVar31 + iVar27;
      if ((uVar6 & 0x7ffffff8) != uVar6) goto LAB_1400990fd;
    }
    puVar25 = (ushort *)(lVar19 + uVar26 * 0x20);
    do {
      uVar40 = *puVar25;
      iVar28 = uVar40 - 1;
      if (uVar40 == 0) {
        iVar28 = iVar27;
      }
      iVar29 = (int)plVar7[0x13];
      lVar19 = (longlong)iVar29;
      if (iVar29 < *(int *)((longlong)plVar7 + 0x9c)) {
        *(int *)(plVar7 + 0x13) = iVar29 + 1;
        lVar14 = plVar7[0x12];
        *(undefined4 *)(lVar14 + lVar19 * 0x18) = 0x5c;
        *(int *)(lVar14 + 4 + lVar19 * 0x18) = iVar22;
        *(int *)(lVar14 + 8 + lVar19 * 0x18) = iVar28;
        *(int *)(lVar14 + 0xc + lVar19 * 0x18) = local_60 + -1 + (int)uVar26;
        *(undefined8 *)(lVar14 + 0x10 + lVar19 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar7,0x5c,iVar22,iVar28,local_60 + -1 + (int)uVar26);
      }
      iVar27 = iVar27 - (uint)(uVar40 == 0);
      puVar25 = puVar25 + -0x10;
      bVar10 = 1 < uVar26;
      uVar26 = uVar26 - 1;
    } while (bVar10);
  }
  switch(bVar1) {
  case 9:
    uVar21 = *(undefined4 *)(param_5 + 0xc);
    iVar12 = (int)plVar7[0x13];
    lVar19 = (longlong)iVar12;
    if (iVar12 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar12 + 1;
      lVar14 = plVar7[0x12];
      *(undefined4 *)(lVar14 + lVar19 * 0x18) = 0x52;
      *(undefined4 *)(lVar14 + 4 + lVar19 * 0x18) = uVar21;
      *(uint *)(lVar14 + 8 + lVar19 * 0x18) = uVar6;
      *(undefined4 *)(lVar14 + 0xc + lVar19 * 0x18) = 0;
      *(undefined8 *)(lVar14 + 0x10 + lVar19 * 0x18) = 0;
    }
    else {
      uVar20 = 0x52;
      uVar24 = uVar6;
LAB_14009956d:
      FUN_1400535b0((longlong)plVar7,uVar20,uVar21,uVar24,0);
    }
    break;
  case 10:
    break;
  case 0xb:
    FUN_140073cc0(plVar7,0x5f,local_60,uVar6,local_74,*(longlong **)(param_5 + 0x18),uVar6);
    iVar12 = (int)plVar7[0x13];
    if (iVar12 < *(int *)((longlong)plVar7 + 0x9c)) {
      lVar14 = (longlong)iVar12;
      *(int *)(plVar7 + 0x13) = iVar12 + 1;
      lVar19 = plVar7[0x12];
      *(undefined4 *)(lVar19 + lVar14 * 0x18) = 0x88;
      *(undefined4 *)(lVar19 + 4 + lVar14 * 0x18) = uVar21;
      *(int *)(lVar19 + 8 + lVar14 * 0x18) = local_74;
      *(int *)(lVar19 + 0xc + lVar14 * 0x18) = local_60;
      *(undefined8 *)(lVar19 + 0x10 + lVar14 * 0x18) = 0;
    }
    else {
      iVar12 = FUN_1400535b0((longlong)plVar7,0x88,uVar21,local_74,local_60);
    }
    if (*(char *)(*plVar7 + 99) == '\0') {
      lVar19 = plVar7[0x12];
      *(undefined1 *)(lVar19 + 1 + (longlong)iVar12 * 0x18) = 0xfd;
      *(uint *)(lVar19 + 0x10 + (longlong)iVar12 * 0x18) = uVar6;
    }
    break;
  case 0xc:
  case 0xe:
    iVar27 = (int)plVar7[0x13];
    lVar19 = (longlong)iVar27;
    if (iVar27 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar27 + 1;
      lVar14 = plVar7[0x12];
      *(undefined4 *)(lVar14 + lVar19 * 0x18) = 0x5c;
      *(int *)(lVar14 + 4 + lVar19 * 0x18) = iVar22;
      *(int *)(lVar14 + 8 + lVar19 * 0x18) = iVar12;
      *(int *)(lVar14 + 0xc + lVar19 * 0x18) = local_60;
      *(undefined8 *)(lVar14 + 0x10 + lVar19 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x5c,iVar22,iVar12,local_60);
    }
    iVar12 = (int)plVar7[0x13];
    lVar19 = (longlong)iVar12;
    if (iVar12 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar12 + 1;
      lVar14 = plVar7[0x12];
      *(undefined4 *)(lVar14 + lVar19 * 0x18) = 0x7d;
      *(undefined4 *)(lVar14 + 4 + lVar19 * 0x18) = uVar21;
      *(int *)(lVar14 + 8 + lVar19 * 0x18) = local_74;
      *(undefined4 *)(lVar14 + 0xc + lVar19 * 0x18) = 0;
      *(undefined8 *)(lVar14 + 0x10 + lVar19 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x7d,uVar21,local_74,0);
    }
    iVar12 = (int)plVar7[0x13];
    lVar19 = (longlong)iVar12;
    if (iVar12 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar12 + 1;
      lVar14 = plVar7[0x12];
      *(undefined4 *)(lVar14 + lVar19 * 0x18) = 0x7e;
      *(undefined4 *)(lVar14 + 4 + lVar19 * 0x18) = uVar21;
      *(int *)(lVar14 + 8 + lVar19 * 0x18) = local_60;
      *(int *)(lVar14 + 0xc + lVar19 * 0x18) = local_74;
      *(undefined8 *)(lVar14 + 0x10 + lVar19 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x7e,uVar21,local_60,local_74);
    }
    if (0 < (longlong)(int)plVar7[0x13]) {
      *(undefined2 *)(plVar7[0x12] + -0x16 + (longlong)(int)plVar7[0x13] * 0x18) = 8;
    }
    break;
  default:
    uVar21 = *(undefined4 *)(param_5 + 4);
    iVar12 = (int)plVar7[0x13];
    lVar19 = (longlong)iVar12;
    if (*(int *)((longlong)plVar7 + 0x9c) <= iVar12) {
      uVar20 = 0xe;
      uVar24 = 0;
      goto LAB_14009956d;
    }
    *(int *)(plVar7 + 0x13) = iVar12 + 1;
    lVar14 = plVar7[0x12];
    *(undefined4 *)(lVar14 + lVar19 * 0x18) = 0xe;
    *(undefined4 *)(lVar14 + 4 + lVar19 * 0x18) = uVar21;
    *(undefined1 (*) [16])(lVar14 + 8 + lVar19 * 0x18) = (undefined1  [16])0x0;
    break;
  case 0xf:
    iVar12 = *(int *)(param_5 + 8);
    if (*(char *)(param_1 + 0x1f) == '\0') {
      iVar27 = *(int *)(param_1 + 0x38) + 1;
      *(int *)(param_1 + 0x38) = iVar27;
    }
    else {
      bVar11 = *(char *)(param_1 + 0x1f) - 1;
      *(byte *)(param_1 + 0x1f) = bVar11;
      iVar27 = *(int *)(param_1 + 200 + (ulonglong)bVar11 * 4);
    }
    iVar29 = uVar6 + (iVar12 >> 0x1f);
    iVar22 = local_60 - (iVar12 >> 0x1f);
    iVar28 = (int)plVar7[0x13];
    lVar19 = (longlong)iVar28;
    if (iVar28 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar28 + 1;
      lVar14 = plVar7[0x12];
      *(undefined4 *)(lVar14 + lVar19 * 0x18) = 0x5f;
      *(int *)(lVar14 + 4 + lVar19 * 0x18) = iVar22;
      *(int *)(lVar14 + 8 + lVar19 * 0x18) = iVar29;
      *(int *)(lVar14 + 0xc + lVar19 * 0x18) = iVar27;
      *(undefined8 *)(lVar14 + 0x10 + lVar19 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x5f,iVar22,iVar29,iVar27);
    }
    iVar28 = (int)plVar7[0x13];
    lVar19 = (longlong)iVar28;
    if (iVar12 < 0) {
      if (iVar28 < *(int *)((longlong)plVar7 + 0x9c)) {
        *(int *)(plVar7 + 0x13) = iVar28 + 1;
        lVar14 = plVar7[0x12];
        *(undefined4 *)(lVar14 + lVar19 * 0x18) = 0x7e;
        *(undefined4 *)(lVar14 + 4 + lVar19 * 0x18) = uVar21;
        *(int *)(lVar14 + 8 + lVar19 * 0x18) = iVar27;
        *(int *)(lVar14 + 0xc + lVar19 * 0x18) = local_60;
        *(undefined8 *)(lVar14 + 0x10 + lVar19 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar7,0x7e,uVar21,iVar27,local_60);
      }
    }
    else {
      if (iVar28 < *(int *)((longlong)plVar7 + 0x9c)) {
        *(int *)(plVar7 + 0x13) = iVar28 + 1;
        lVar14 = plVar7[0x12];
        *(undefined4 *)(lVar14 + lVar19 * 0x18) = 0x88;
        *(undefined4 *)(lVar14 + 4 + lVar19 * 0x18) = uVar21;
        *(int *)(lVar14 + 8 + lVar19 * 0x18) = iVar27;
        *(int *)(lVar14 + 0xc + lVar19 * 0x18) = local_60;
        *(undefined8 *)(lVar14 + 0x10 + lVar19 * 0x18) = 0;
      }
      else {
        iVar28 = FUN_1400535b0((longlong)plVar7,0x88,uVar21,iVar27,local_60);
      }
      if (*(char *)(*plVar7 + 99) == '\0') {
        lVar19 = plVar7[0x12];
        *(undefined1 *)(lVar19 + 1 + (longlong)iVar28 * 0x18) = 0xfd;
        *(int *)(lVar19 + 0x10 + (longlong)iVar28 * 0x18) = iVar12;
      }
    }
  }
  if (local_74 != 0) {
    if ((bVar1 == 0xb) && (uVar6 != 1)) {
      if (*(int *)(param_1 + 0x28) < (int)uVar6) {
        *(uint *)(param_1 + 0x28) = uVar6;
        *(int *)(param_1 + 0x2c) = local_60;
      }
    }
    else if (local_60 != 0) {
      bVar1 = *(byte *)(param_1 + 0x1f);
      if ((ulonglong)bVar1 < 8) {
        *(byte *)(param_1 + 0x1f) = bVar1 + 1;
        *(int *)(param_1 + 200 + (ulonglong)bVar1 * 4) = local_60;
      }
    }
    bVar1 = *(byte *)(param_1 + 0x1f);
    if ((ulonglong)bVar1 < 8) {
      *(byte *)(param_1 + 0x1f) = bVar1 + 1;
      *(int *)(param_1 + 200 + (ulonglong)bVar1 * 4) = local_74;
    }
  }
  plVar9 = (longlong *)plVar7[3];
  iVar23 = -iVar23;
  if (*(int *)((longlong)plVar9 + 0x44) + (int)plVar9[9] < 0) {
    FUN_14007fcb0(plVar9,(longlong)plVar7,iVar23);
  }
  else {
    *(int *)(plVar9[10] + (longlong)iVar23 * 4) = (int)plVar7[0x13];
  }
  iVar23 = (int)plVar7[0x13];
  lVar19 = (longlong)iVar23;
  if ((*(byte *)((longlong)param_3 + 0x24) & 1) == 0) {
    if (*(int *)((longlong)plVar7 + 0x9c) <= iVar23) {
      uVar20 = 5;
LAB_14009986d:
      FUN_1400535b0((longlong)plVar7,uVar20,iVar4,iVar13 + 1,0);
      goto LAB_140099876;
    }
    *(int *)(plVar7 + 0x13) = iVar23 + 1;
    lVar14 = plVar7[0x12];
    *(undefined4 *)(lVar14 + lVar19 * 0x18) = 5;
  }
  else {
    if (*(int *)((longlong)plVar7 + 0x9c) <= iVar23) {
      uVar20 = 3;
      goto LAB_14009986d;
    }
    *(int *)(plVar7 + 0x13) = iVar23 + 1;
    lVar14 = plVar7[0x12];
    *(undefined4 *)(lVar14 + lVar19 * 0x18) = 3;
  }
  *(int *)(lVar14 + 4 + lVar19 * 0x18) = iVar4;
  *(int *)(lVar14 + 8 + lVar19 * 0x18) = iVar13 + 1;
  *(undefined4 *)(lVar14 + 0xc + lVar19 * 0x18) = 0;
  *(undefined8 *)(lVar14 + 0x10 + lVar19 * 0x18) = 0;
LAB_140099876:
  iVar23 = *(int *)(param_3 + 2);
  if (iVar23 != 0) {
    iVar4 = (int)plVar7[0x13];
    lVar19 = (longlong)iVar4;
    if (iVar4 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar4 + 1;
      lVar14 = plVar7[0x12];
      *(undefined4 *)(lVar14 + lVar19 * 0x18) = 0x42;
      *(int *)(lVar14 + 4 + lVar19 * 0x18) = iVar23;
      *(undefined1 (*) [16])(lVar14 + 8 + lVar19 * 0x18) = (undefined1  [16])0x0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x42,iVar23,0,0);
    }
  }
  plVar9 = (longlong *)plVar7[3];
  if (*(int *)((longlong)plVar9 + 0x44) + (int)plVar9[9] < 0) {
    FUN_14007fcb0(plVar9,(longlong)plVar7,~uVar3);
    return;
  }
  *(int *)(plVar9[10] + (longlong)(int)~uVar3 * 4) = (int)plVar7[0x13];
  return;
}

