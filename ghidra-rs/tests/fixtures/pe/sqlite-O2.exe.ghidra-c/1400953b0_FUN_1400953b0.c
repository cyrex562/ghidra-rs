
void FUN_1400953b0(ulonglong *param_1,longlong param_2,int param_3,longlong *param_4,
                  longlong param_5,byte *param_6,int param_7,undefined4 param_8)

{
  short sVar1;
  short sVar2;
  short sVar3;
  short sVar4;
  short sVar5;
  short sVar6;
  longlong *plVar7;
  longlong lVar8;
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  short sVar11;
  short sVar12;
  byte bVar13;
  int iVar14;
  uint uVar15;
  longlong lVar16;
  longlong lVar17;
  undefined1 *puVar18;
  undefined1 uVar19;
  uint *puVar20;
  char cVar21;
  ulonglong *puVar22;
  uint uVar23;
  ulonglong uVar24;
  uint uVar25;
  int *piVar26;
  undefined4 uVar27;
  longlong lVar28;
  uint *puVar29;
  uint uVar30;
  ulonglong uVar31;
  bool bVar32;
  int iVar33;
  int iVar34;
  undefined1 auVar35 [16];
  undefined1 auVar36 [16];
  int iVar37;
  int iVar38;
  int iVar39;
  int iVar40;
  undefined1 auVar41 [16];
  undefined1 auVar42 [16];
  uint local_c0;
  byte local_bc;
  ulonglong local_b8;
  ulonglong local_b0;
  longlong local_a8;
  ulonglong local_a0;
  undefined4 local_94;
  ulonglong *local_90;
  ulonglong local_88;
  ulonglong local_80;
  ulonglong local_78;
  ulonglong local_70;
  
  if (param_5 == 0) {
    cVar21 = '\0';
  }
  else {
    cVar21 = *(char *)(param_5 + 1);
  }
  if (param_4 == (longlong *)0x0) {
    param_4 = (longlong *)0x0;
  }
  else if (*param_4 == 0) {
    param_4 = (longlong *)0x0;
  }
  plVar7 = (longlong *)param_1[2];
  local_88 = (ulonglong)*param_6;
  local_70 = (ulonglong)*(uint *)(param_6 + 4);
  local_90 = param_1;
  if ((cVar21 == '\0' && param_4 == (longlong *)0x0) &&
     (iVar14 = *(int *)(param_2 + 0xc), 0 < iVar14)) {
    iVar33 = (int)plVar7[0x13];
    lVar16 = (longlong)iVar33;
    if (iVar33 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar33 + 1;
      lVar28 = plVar7[0x12];
      *(undefined4 *)(lVar28 + lVar16 * 0x18) = 0x31;
      *(int *)(lVar28 + 4 + lVar16 * 0x18) = iVar14;
      *(int *)(lVar28 + 8 + lVar16 * 0x18) = param_7;
      *(undefined4 *)(lVar28 + 0xc + lVar16 * 0x18) = 1;
      *(undefined8 *)(lVar28 + 0x10 + lVar16 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x31,iVar14,param_7,1);
    }
  }
  puVar20 = *(uint **)(param_2 + 0x20);
  uVar30 = *puVar20;
  uVar25 = *(uint *)(param_6 + 0xc);
  if (uVar25 == 0) {
    if (param_4 == (longlong *)0x0) {
      iVar14 = (int)local_90[7];
      local_80 = 0;
    }
    else {
      uVar25 = (~*(uint *)((longlong)param_4 + 0x24) & 1) + *(int *)*param_4;
      local_80 = (ulonglong)uVar25;
      iVar14 = (int)local_90[7] + uVar25;
    }
    uVar25 = iVar14 + 1;
    *(uint *)(param_6 + 0xc) = uVar25;
    *(uint *)(local_90 + 7) = iVar14 + uVar30;
  }
  else {
    local_80 = 0;
    if ((int)local_90[7] < (int)(uVar30 + uVar25)) {
      *(uint *)(local_90 + 7) = (int)local_90[7] + uVar30;
    }
  }
  local_78 = (ulonglong)uVar25;
  *(uint *)(param_6 + 0x10) = uVar30;
  uVar15 = uVar25;
  local_a8 = param_2;
  if (param_3 < 0) {
    bVar13 = 1;
    iVar14 = (int)local_88;
    if ((1 < iVar14 - 9U) && (iVar14 != 0xd)) {
      if (iVar14 == 3) goto LAB_140095804;
      bVar13 = 0;
    }
    if ((cVar21 == '\0' && param_4 != (longlong *)0x0) && ((byte)local_88 & 0xfd) != 0xc) {
      iVar14 = (int)param_4[1];
      lVar16 = (longlong)iVar14;
      piVar26 = (int *)*param_4;
      iVar33 = *piVar26;
      uVar23 = uVar30;
      if (iVar14 < iVar33) {
        lVar28 = lVar16 * 0x20;
        do {
          iVar14 = iVar14 + 1;
          lVar28 = lVar28 + 0x20;
          if (*(ushort *)((longlong)piVar26 + lVar28) != 0) {
            *(short *)(*(longlong *)(param_2 + 0x20) + 0x20 +
                      (ulonglong)(*(ushort *)((longlong)piVar26 + lVar28) - 1) * 0x20) =
                 (short)iVar14 - (short)param_4[1];
            piVar26 = (int *)*param_4;
            iVar33 = *piVar26;
          }
          lVar16 = lVar16 + 1;
        } while (lVar16 < iVar33);
        puVar20 = *(uint **)(param_2 + 0x20);
        uVar23 = *puVar20;
      }
      bVar13 = bVar13 | 0xc;
      if (0 < (int)uVar23) {
        if (uVar23 < 8) {
          uVar24 = 0;
          uVar31 = local_78;
        }
        else {
          uVar24 = (ulonglong)(uVar23 & 0x7ffffff8);
          iVar14 = 0;
          iVar33 = 0;
          iVar34 = 0;
          lVar16 = (ulonglong)(uVar23 >> 3 & 0xfffffff) * 0x100;
          lVar28 = 0;
          iVar37 = 0;
          iVar38 = 0;
          iVar39 = 0;
          iVar40 = 0;
          auVar36 = (undefined1  [16])0x0;
          auVar35 = (undefined1  [16])0x0;
          do {
            sVar1 = *(short *)((longlong)puVar20 + lVar28 + 0x40);
            sVar11 = (short)*(undefined4 *)((longlong)puVar20 + lVar28 + 0x20);
            sVar2 = *(short *)((longlong)puVar20 + lVar28 + 0x60);
            sVar3 = *(short *)((longlong)puVar20 + lVar28 + 0x80);
            sVar4 = *(short *)((longlong)puVar20 + lVar28 + 0xc0);
            sVar12 = (short)*(undefined4 *)((longlong)puVar20 + lVar28 + 0xa0);
            sVar5 = *(short *)((longlong)puVar20 + lVar28 + 0xe0);
            sVar6 = *(short *)((longlong)puVar20 + lVar28 + 0x100);
            auVar41._0_2_ = -(ushort)(sVar11 == 0);
            auVar41._2_2_ = -(ushort)(sVar11 == 0);
            auVar41._4_2_ = -(ushort)(sVar1 == 0);
            auVar41._6_2_ = -(ushort)(sVar1 == 0);
            auVar41._8_2_ = -(ushort)(sVar2 == 0);
            auVar41._10_2_ = -(ushort)(sVar2 == 0);
            auVar41._12_2_ = -(ushort)(sVar3 == 0);
            auVar41._14_2_ = -(ushort)(sVar3 == 0);
            auVar9._8_4_ = 0xffffffff;
            auVar9._0_8_ = 0xffffffffffffffff;
            auVar9._12_4_ = 0xffffffff;
            auVar41 = auVar41 ^ auVar9;
            auVar36 = auVar36 | auVar41;
            auVar42._0_2_ = -(ushort)(sVar12 == 0);
            auVar42._2_2_ = -(ushort)(sVar12 == 0);
            auVar42._4_2_ = -(ushort)(sVar4 == 0);
            auVar42._6_2_ = -(ushort)(sVar4 == 0);
            auVar42._8_2_ = -(ushort)(sVar5 == 0);
            auVar42._10_2_ = -(ushort)(sVar5 == 0);
            auVar42._12_2_ = -(ushort)(sVar6 == 0);
            auVar42._14_2_ = -(ushort)(sVar6 == 0);
            auVar10._8_4_ = 0xffffffff;
            auVar10._0_8_ = 0xffffffffffffffff;
            auVar10._12_4_ = 0xffffffff;
            auVar42 = auVar42 ^ auVar10;
            auVar35 = auVar35 | auVar42;
            uVar30 = uVar30 + auVar41._0_4_;
            iVar14 = iVar14 + auVar41._4_4_;
            iVar33 = iVar33 + auVar41._8_4_;
            iVar34 = iVar34 + auVar41._12_4_;
            iVar37 = iVar37 + auVar42._0_4_;
            iVar38 = iVar38 + auVar42._4_4_;
            iVar39 = iVar39 + auVar42._8_4_;
            iVar40 = iVar40 + auVar42._12_4_;
            lVar28 = lVar28 + 0x100;
          } while (lVar16 != lVar28);
          uVar30 = iVar40 + iVar34 + iVar38 + iVar14 + iVar39 + iVar33 + iVar37 + uVar30;
          auVar35 = auVar35 | auVar36;
          auVar36._0_4_ = auVar35._0_4_ << 0x1f;
          auVar36._4_4_ = auVar35._4_4_ << 0x1f;
          auVar36._8_4_ = auVar35._8_4_ << 0x1f;
          auVar36._12_4_ = auVar35._12_4_ << 0x1f;
          iVar14 = movmskps((int)lVar16,auVar36);
          uVar31 = 0;
          if (iVar14 == 0) {
            uVar31 = local_78;
          }
          uVar15 = (uint)uVar31;
          if ((uVar23 & 0x7ffffff8) == uVar23) goto LAB_1400957cd;
        }
        lVar16 = uVar23 - uVar24;
        puVar29 = puVar20 + uVar24 * 8;
        do {
          puVar29 = puVar29 + 8;
          bVar32 = (short)*puVar29 != 0;
          if (bVar32) {
            uVar31 = 0;
          }
          uVar30 = uVar30 - bVar32;
          lVar16 = lVar16 + -1;
          uVar15 = (uint)uVar31;
        } while (lVar16 != 0);
      }
    }
LAB_1400957cd:
    local_c0 = uVar25;
    local_bc = bVar13;
    if (((*(int *)(param_2 + 8) == 0) || ((bVar13 & 8) == 0)) || ((int)local_80 < 1)) {
      FUN_140078780(local_90,(ushort *)puVar20,uVar25,0,bVar13);
    }
    else {
      param_4[5] = (longlong)&local_c0;
      uVar15 = 0;
    }
  }
  else if (0 < (int)uVar30) {
    uVar23 = 0;
    do {
      iVar14 = (int)plVar7[0x13];
      lVar16 = (longlong)iVar14;
      if (iVar14 < *(int *)((longlong)plVar7 + 0x9c)) {
        *(int *)(plVar7 + 0x13) = iVar14 + 1;
        lVar28 = plVar7[0x12];
        *(undefined4 *)(lVar28 + lVar16 * 0x18) = 0x5c;
        *(int *)(lVar28 + 4 + lVar16 * 0x18) = param_3;
        *(uint *)(lVar28 + 8 + lVar16 * 0x18) = uVar23;
        *(uint *)(lVar28 + 0xc + lVar16 * 0x18) = uVar23 + uVar25;
        *(undefined8 *)(lVar28 + 0x10 + lVar16 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar7,0x5c,param_3,uVar23,uVar23 + uVar25);
      }
      uVar23 = uVar23 + 1;
    } while (uVar30 != uVar23);
  }
LAB_140095804:
  puVar22 = local_90;
  if (cVar21 != '\0') {
    bVar13 = *(byte *)(param_5 + 1);
    iVar14 = FUN_1400aeb60(local_90,(uint)bVar13,*(int *)(param_5 + 4),param_7,
                           *(uint **)(local_a8 + 0x20),(int)local_78);
    FUN_140098770((longlong)puVar22,(uint)bVar13,iVar14,*(int *)(param_5 + 8));
    if ((param_4 == (longlong *)0x0) && (iVar14 = *(int *)(local_a8 + 0xc), 0 < iVar14)) {
      iVar33 = (int)plVar7[0x13];
      lVar16 = (longlong)iVar33;
      if (iVar33 < *(int *)((longlong)plVar7 + 0x9c)) {
        *(int *)(plVar7 + 0x13) = iVar33 + 1;
        lVar28 = plVar7[0x12];
        *(undefined4 *)(lVar28 + lVar16 * 0x18) = 0x31;
        *(int *)(lVar28 + 4 + lVar16 * 0x18) = iVar14;
        *(int *)(lVar28 + 8 + lVar16 * 0x18) = param_7;
        *(undefined4 *)(lVar28 + 0xc + lVar16 * 0x18) = 1;
        *(undefined8 *)(lVar28 + 0x10 + lVar16 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar7,0x31,iVar14,param_7,1);
      }
    }
  }
  iVar34 = (int)local_88;
  iVar37 = (int)local_70;
  iVar33 = (int)local_78;
  iVar14 = (int)local_80;
  switch(iVar34) {
  case 1:
    if (*(char *)((longlong)puVar22 + 0x1f) == '\0') {
      iVar14 = (int)puVar22[7] + 1;
      *(int *)(puVar22 + 7) = iVar14;
    }
    else {
      bVar13 = *(char *)((longlong)puVar22 + 0x1f) - 1;
      *(byte *)((longlong)puVar22 + 0x1f) = bVar13;
      iVar14 = *(int *)((longlong)puVar22 + (ulonglong)bVar13 * 4 + 200);
    }
    iVar34 = (int)plVar7[0x13];
    lVar16 = (longlong)iVar34;
    if (iVar34 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar34 + 1;
      lVar28 = plVar7[0x12];
      *(undefined4 *)(lVar28 + lVar16 * 0x18) = 0x5f;
      *(int *)(lVar28 + 4 + lVar16 * 0x18) = iVar33;
      *(uint *)(lVar28 + 8 + lVar16 * 0x18) = uVar30;
      *(int *)(lVar28 + 0xc + lVar16 * 0x18) = iVar14;
      *(undefined8 *)(lVar28 + 0x10 + lVar16 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x5f,iVar33,uVar30,iVar14);
    }
    iVar34 = (int)plVar7[0x13];
    if (iVar34 < *(int *)((longlong)plVar7 + 0x9c)) {
      lVar28 = (longlong)iVar34;
      *(int *)(plVar7 + 0x13) = iVar34 + 1;
      lVar16 = plVar7[0x12];
      *(undefined4 *)(lVar16 + lVar28 * 0x18) = 0x88;
      *(int *)(lVar16 + 4 + lVar28 * 0x18) = (int)local_70;
      *(int *)(lVar16 + 8 + lVar28 * 0x18) = iVar14;
      *(int *)(lVar16 + 0xc + lVar28 * 0x18) = iVar33;
      *(undefined8 *)(lVar16 + 0x10 + lVar28 * 0x18) = 0;
    }
    else {
      iVar34 = FUN_1400535b0((longlong)plVar7,0x88,(int)local_70,iVar14,iVar33);
    }
    if (*(char *)(*plVar7 + 99) == '\0') {
      lVar16 = plVar7[0x12];
      *(undefined1 *)(lVar16 + 1 + (longlong)iVar34 * 0x18) = 0xfd;
      *(uint *)(lVar16 + 0x10 + (longlong)iVar34 * 0x18) = uVar30;
    }
    if (iVar14 != 0) {
      bVar13 = *(byte *)((longlong)puVar22 + 0x1f);
      if ((ulonglong)bVar13 < 8) {
        *(byte *)((longlong)puVar22 + 0x1f) = bVar13 + 1;
        *(int *)((longlong)puVar22 + (ulonglong)bVar13 * 4 + 200) = iVar14;
      }
    }
    break;
  case 2:
    iVar14 = (int)plVar7[0x13];
    lVar16 = (longlong)iVar14;
    if (iVar14 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar14 + 1;
      lVar28 = plVar7[0x12];
      *(undefined4 *)(lVar28 + lVar16 * 0x18) = 0x8a;
      *(int *)(lVar28 + 4 + lVar16 * 0x18) = iVar37;
      *(int *)(lVar28 + 8 + lVar16 * 0x18) = iVar33;
      *(uint *)(lVar28 + 0xc + lVar16 * 0x18) = uVar30;
      *(undefined8 *)(lVar28 + 0x10 + lVar16 * 0x18) = 0;
    }
    else {
      uVar19 = 0x8a;
      iVar14 = iVar37;
LAB_140095f65:
      FUN_1400535b0((longlong)plVar7,uVar19,iVar14,iVar33,uVar30);
    }
    break;
  case 3:
    iVar14 = (int)plVar7[0x13];
    lVar16 = (longlong)iVar14;
    if (*(int *)((longlong)plVar7 + 0x9c) <= iVar14) {
      uVar30 = 0;
      uVar19 = 0x46;
      iVar14 = 1;
      iVar33 = iVar37;
      goto LAB_140095f65;
    }
    *(int *)(plVar7 + 0x13) = iVar14 + 1;
    lVar28 = plVar7[0x12];
    *(undefined8 *)(lVar28 + lVar16 * 0x18) = 0x100000046;
    *(int *)(lVar28 + 8 + lVar16 * 0x18) = iVar37;
    *(undefined4 *)(lVar28 + 0xc + lVar16 * 0x18) = 0;
    *(undefined8 *)(lVar28 + 0x10 + lVar16 * 0x18) = 0;
    break;
  case 5:
  case 8:
  case 0xc:
  case 0xe:
    uVar25 = iVar14 + 1;
    local_b0 = (ulonglong)uVar25;
    if (iVar14 == 0) {
      if (*(char *)((longlong)puVar22 + 0x1f) == '\0') {
        uVar25 = (int)puVar22[7] + 1;
        local_a0 = (ulonglong)uVar25;
        *(uint *)(puVar22 + 7) = uVar25;
      }
      else {
        bVar13 = *(char *)((longlong)puVar22 + 0x1f) - 1;
        *(byte *)((longlong)puVar22 + 0x1f) = bVar13;
        local_a0 = (ulonglong)*(uint *)((longlong)puVar22 + (ulonglong)bVar13 * 4 + 200);
      }
    }
    else if (iVar14 < (int)puVar22[5]) {
      local_a0 = (ulonglong)*(uint *)((longlong)puVar22 + 0x2c);
      *(uint *)((longlong)puVar22 + 0x2c) = *(uint *)((longlong)puVar22 + 0x2c) + uVar25;
      *(uint *)(puVar22 + 5) = (int)puVar22[5] - uVar25;
    }
    else {
      local_a0 = (ulonglong)((int)puVar22[7] + 1);
      *(uint *)(puVar22 + 7) = (int)puVar22[7] + uVar25;
    }
    iVar14 = (int)local_a0 + iVar14;
    iVar37 = (int)plVar7[0x13];
    lVar16 = (longlong)iVar37;
    if (iVar37 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar37 + 1;
      lVar28 = plVar7[0x12];
      *(undefined4 *)(lVar28 + lVar16 * 0x18) = 0x5f;
      *(int *)(lVar28 + 4 + lVar16 * 0x18) = iVar33;
      *(uint *)(lVar28 + 8 + lVar16 * 0x18) = uVar30;
      *(int *)(lVar28 + 0xc + lVar16 * 0x18) = iVar14;
      *(undefined8 *)(lVar28 + 0x10 + lVar16 * 0x18) = 0;
      if (iVar34 == 5) goto LAB_140095c62;
LAB_140095d61:
      if (param_4 == (longlong *)0x0) goto LAB_140095e00;
LAB_140095d6a:
      FUN_1400aefb0(puVar22,param_4,local_a8,iVar14,uVar15,1,(int)local_80);
      iVar34 = (int)local_a0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x5f,iVar33,uVar30,iVar14);
      if ((int)local_88 != 5) goto LAB_140095d61;
LAB_140095c62:
      iVar34 = (int)plVar7[0x13];
      iVar37 = (int)local_70 + 1;
      uVar27 = (undefined4)local_a0;
      if (iVar34 < *(int *)((longlong)plVar7 + 0x9c)) {
        lVar28 = (longlong)iVar34;
        *(int *)(plVar7 + 0x13) = iVar34 + 1;
        lVar16 = plVar7[0x12];
        *(undefined4 *)(lVar16 + lVar28 * 0x18) = 0x1f;
        *(int *)(lVar16 + 4 + lVar28 * 0x18) = iVar37;
        *(int *)(lVar16 + 8 + lVar28 * 0x18) = iVar34 + 4;
        *(undefined4 *)(lVar16 + 0xc + lVar28 * 0x18) = uVar27;
        *(undefined8 *)(lVar16 + 0x10 + lVar28 * 0x18) = 0;
      }
      else {
        local_88 = CONCAT44(local_88._4_4_,iVar14);
        iVar34 = FUN_1400535b0((longlong)plVar7,0x1f,iVar37,iVar34 + 4,uVar27);
        iVar14 = (int)local_88;
      }
      if (*(char *)(*plVar7 + 99) == '\0') {
        lVar16 = plVar7[0x12];
        *(undefined1 *)(lVar16 + 1 + (longlong)iVar34 * 0x18) = 0xfd;
        *(undefined4 *)(lVar16 + 0x10 + (longlong)iVar34 * 0x18) = 0;
      }
      iVar34 = (int)plVar7[0x13];
      if (iVar34 < *(int *)((longlong)plVar7 + 0x9c)) {
        lVar28 = (longlong)iVar34;
        *(int *)(plVar7 + 0x13) = iVar34 + 1;
        lVar16 = plVar7[0x12];
        *(undefined4 *)(lVar16 + lVar28 * 0x18) = 0x88;
        *(int *)(lVar16 + 4 + lVar28 * 0x18) = iVar37;
        *(undefined4 *)(lVar16 + 8 + lVar28 * 0x18) = uVar27;
        *(int *)(lVar16 + 0xc + lVar28 * 0x18) = iVar33;
        *(undefined8 *)(lVar16 + 0x10 + lVar28 * 0x18) = 0;
      }
      else {
        iVar34 = FUN_1400535b0((longlong)plVar7,0x88,iVar37,uVar27,iVar33);
      }
      puVar22 = local_90;
      if (*(char *)(*plVar7 + 99) != '\0') goto LAB_140095d61;
      lVar16 = plVar7[0x12];
      *(undefined1 *)(lVar16 + 1 + (longlong)iVar34 * 0x18) = 0xfd;
      *(uint *)(lVar16 + 0x10 + (longlong)iVar34 * 0x18) = uVar30;
      if (param_4 != (longlong *)0x0) goto LAB_140095d6a;
LAB_140095e00:
      if (*(char *)((longlong)puVar22 + 0x1f) == '\0') {
        iVar14 = (int)puVar22[7] + 1;
        *(int *)(puVar22 + 7) = iVar14;
      }
      else {
        bVar13 = *(char *)((longlong)puVar22 + 0x1f) - 1;
        *(byte *)((longlong)puVar22 + 0x1f) = bVar13;
        iVar14 = *(int *)((longlong)puVar22 + (ulonglong)bVar13 * 4 + 200);
      }
      iVar33 = (int)plVar7[0x13];
      lVar16 = (longlong)iVar33;
      if (iVar33 < *(int *)((longlong)plVar7 + 0x9c)) {
        *(int *)(plVar7 + 0x13) = iVar33 + 1;
        lVar28 = plVar7[0x12];
        *(undefined4 *)(lVar28 + lVar16 * 0x18) = 0x7d;
        *(int *)(lVar28 + 4 + lVar16 * 0x18) = (int)local_70;
        *(int *)(lVar28 + 8 + lVar16 * 0x18) = iVar14;
        *(undefined4 *)(lVar28 + 0xc + lVar16 * 0x18) = 0;
        *(undefined8 *)(lVar28 + 0x10 + lVar16 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar7,0x7d,(int)local_70,iVar14,0);
      }
      iVar34 = (int)local_a0;
      iVar33 = (int)plVar7[0x13];
      lVar16 = (longlong)iVar33;
      if (iVar33 < *(int *)((longlong)plVar7 + 0x9c)) {
        *(int *)(plVar7 + 0x13) = iVar33 + 1;
        lVar28 = plVar7[0x12];
        *(undefined4 *)(lVar28 + lVar16 * 0x18) = 0x7e;
        *(int *)(lVar28 + 4 + lVar16 * 0x18) = (int)local_70;
        *(int *)(lVar28 + 8 + lVar16 * 0x18) = iVar34;
        *(int *)(lVar28 + 0xc + lVar16 * 0x18) = iVar14;
        *(undefined8 *)(lVar28 + 0x10 + lVar16 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar7,0x7e,(int)local_70,iVar34,iVar14);
        iVar34 = (int)local_a0;
      }
      if (0 < (longlong)(int)plVar7[0x13]) {
        *(undefined2 *)(plVar7[0x12] + -0x16 + (longlong)(int)plVar7[0x13] * 0x18) = 8;
      }
      if (iVar14 != 0) {
        bVar13 = *(byte *)((longlong)puVar22 + 0x1f);
        if ((ulonglong)bVar13 < 8) {
          *(byte *)((longlong)puVar22 + 0x1f) = bVar13 + 1;
          *(int *)((longlong)puVar22 + (ulonglong)bVar13 * 4 + 200) = iVar14;
        }
      }
    }
    if ((int)local_80 == 0) {
      if (iVar34 != 0) {
        bVar13 = *(byte *)((longlong)puVar22 + 0x1f);
        if ((ulonglong)bVar13 < 8) {
          *(byte *)((longlong)puVar22 + 0x1f) = bVar13 + 1;
          *(int *)((longlong)puVar22 + (ulonglong)bVar13 * 4 + 200) = iVar34;
        }
      }
    }
    else if ((int)puVar22[5] <= (int)local_80) {
      *(int *)(puVar22 + 5) = (int)local_b0;
      *(int *)((longlong)puVar22 + 0x2c) = iVar34;
    }
    break;
  case 6:
  case 7:
    puVar20 = *(uint **)(param_6 + 0x20);
    uVar25 = *puVar20;
    cVar21 = *(char *)((longlong)puVar22 + 0x1f);
    if (cVar21 == '\0') {
      iVar14 = (int)puVar22[7] + 1;
      *(int *)(puVar22 + 7) = iVar14;
      if (uVar25 != 0xffffffff) goto LAB_140095bb2;
LAB_1400960f1:
      uVar15 = (int)puVar22[7] + 1;
      *(uint *)(puVar22 + 7) = uVar15;
LAB_140096103:
      local_b8 = 1;
      local_94 = 1;
    }
    else {
      bVar13 = cVar21 - 1;
      *(byte *)((longlong)puVar22 + 0x1f) = bVar13;
      iVar14 = *(int *)((longlong)puVar22 + (ulonglong)bVar13 * 4 + 200);
      puVar22 = local_90;
      if (uVar25 == 0xffffffff) {
        if (bVar13 == 0) goto LAB_1400960f1;
        *(byte *)((longlong)local_90 + 0x1f) = cVar21 - 2U;
        uVar15 = *(uint *)((longlong)local_90 + (ulonglong)(byte)(cVar21 - 2U) * 4 + 200);
        goto LAB_140096103;
      }
LAB_140095bb2:
      uVar23 = uVar25 + 2;
      local_b8 = (ulonglong)uVar23;
      if ((int)puVar22[5] < (int)uVar23) {
        uVar15 = (int)puVar22[7] + 1;
        *(uint *)(puVar22 + 7) = (int)puVar22[7] + uVar23;
      }
      else {
        uVar15 = *(uint *)((longlong)puVar22 + 0x2c);
        *(uint *)((longlong)puVar22 + 0x2c) = uVar15 + uVar23;
        *(uint *)(puVar22 + 5) = (int)puVar22[5] - uVar23;
      }
      local_94 = 0;
    }
    local_80 = (ulonglong)uVar15;
    local_b0 = CONCAT44(local_b0._4_4_,iVar14);
    iVar14 = 0;
    if (iVar34 == 6) {
      iVar14 = (int)plVar7[0x13];
      if (iVar14 < *(int *)((longlong)plVar7 + 0x9c)) {
        lVar28 = (longlong)iVar14;
        *(int *)(plVar7 + 0x13) = iVar14 + 1;
        lVar16 = plVar7[0x12];
        *(undefined4 *)(lVar16 + lVar28 * 0x18) = 0x1f;
        *(int *)(lVar16 + 4 + lVar28 * 0x18) = iVar37 + 1;
        *(undefined4 *)(lVar16 + 8 + lVar28 * 0x18) = 0;
        *(int *)(lVar16 + 0xc + lVar28 * 0x18) = iVar33;
        *(undefined8 *)(lVar16 + 0x10 + lVar28 * 0x18) = 0;
      }
      else {
        iVar14 = FUN_1400535b0((longlong)plVar7,0x1f,iVar37 + 1,0,iVar33);
      }
      if (*(char *)(*plVar7 + 99) == '\0') {
        lVar16 = plVar7[0x12];
        *(undefined1 *)(lVar16 + 1 + (longlong)iVar14 * 0x18) = 0xfd;
        *(uint *)(lVar16 + 0x10 + (longlong)iVar14 * 0x18) = uVar30;
      }
    }
    iVar38 = uVar25 + (int)local_80 + 1;
    iVar37 = (int)plVar7[0x13];
    lVar16 = (longlong)iVar37;
    local_a0 = CONCAT44(local_a0._4_4_,iVar14);
    local_88 = (ulonglong)uVar25;
    if (iVar37 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar37 + 1;
      lVar28 = plVar7[0x12];
      *(undefined4 *)(lVar28 + lVar16 * 0x18) = 0x5f;
      *(int *)(lVar28 + 4 + lVar16 * 0x18) = iVar33;
      *(uint *)(lVar28 + 8 + lVar16 * 0x18) = uVar30;
      *(int *)(lVar28 + 0xc + lVar16 * 0x18) = iVar38;
      *(undefined8 *)(lVar28 + 0x10 + lVar16 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x5f,iVar33,uVar30,iVar38);
    }
    if (iVar34 == 6) {
      iVar34 = (int)local_70 + 1;
      iVar14 = (int)plVar7[0x13];
      lVar16 = (longlong)iVar14;
      if (iVar14 < *(int *)((longlong)plVar7 + 0x9c)) {
        *(int *)(plVar7 + 0x13) = iVar14 + 1;
        lVar28 = plVar7[0x12];
        *(undefined4 *)(lVar28 + lVar16 * 0x18) = 0x88;
        *(int *)(lVar28 + 4 + lVar16 * 0x18) = iVar34;
        *(int *)(lVar28 + 8 + lVar16 * 0x18) = iVar38;
        *(undefined4 *)(lVar28 + 0xc + lVar16 * 0x18) = 0;
        *(undefined8 *)(lVar28 + 0x10 + lVar16 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar7,0x88,iVar34,iVar38,0);
      }
      if (0 < (longlong)(int)plVar7[0x13]) {
        *(undefined2 *)(plVar7[0x12] + -0x16 + (longlong)(int)plVar7[0x13] * 0x18) = 0x10;
      }
    }
    if (0 < (int)local_88) {
      lVar16 = local_88 * 0x20;
      lVar28 = 0;
      uVar24 = local_80 & 0xffffffff;
      do {
        iVar37 = (uint)*(ushort *)((longlong)puVar20 + lVar28 + 0x20) + iVar33 + -1;
        iVar14 = (int)plVar7[0x13];
        lVar17 = (longlong)iVar14;
        iVar34 = (int)uVar24;
        if (iVar14 < *(int *)((longlong)plVar7 + 0x9c)) {
          *(int *)(plVar7 + 0x13) = iVar14 + 1;
          lVar8 = plVar7[0x12];
          *(undefined4 *)(lVar8 + lVar17 * 0x18) = 0x4f;
          *(int *)(lVar8 + 4 + lVar17 * 0x18) = iVar37;
          *(int *)(lVar8 + 8 + lVar17 * 0x18) = iVar34;
          *(undefined4 *)(lVar8 + 0xc + lVar17 * 0x18) = 0;
          *(undefined8 *)(lVar8 + 0x10 + lVar17 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar7,0x4f,iVar37,iVar34,0);
        }
        uVar24 = (ulonglong)(iVar34 + 1);
        lVar28 = lVar28 + 0x20;
      } while (lVar16 != lVar28);
    }
    iVar33 = (int)local_80;
    iVar34 = iVar33 + (int)local_88;
    iVar14 = (int)plVar7[0x13];
    lVar16 = (longlong)iVar14;
    if (iVar14 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar14 + 1;
      lVar28 = plVar7[0x12];
      *(undefined4 *)(lVar28 + lVar16 * 0x18) = 0x7c;
      *(int *)(lVar28 + 4 + lVar16 * 0x18) = (int)local_70;
      *(int *)(lVar28 + 8 + lVar16 * 0x18) = iVar34;
      *(undefined4 *)(lVar28 + 0xc + lVar16 * 0x18) = 0;
      *(undefined8 *)(lVar28 + 0x10 + lVar16 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x7c,(int)local_70,iVar34,0);
    }
    puVar22 = local_90;
    uVar27 = local_94;
    iVar34 = (int)local_b0;
    iVar14 = (int)plVar7[0x13];
    lVar16 = (longlong)iVar14;
    iVar37 = (int)local_b8;
    if (iVar14 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar14 + 1;
      lVar28 = plVar7[0x12];
      *(undefined4 *)(lVar28 + lVar16 * 0x18) = 0x5f;
      *(int *)(lVar28 + 4 + lVar16 * 0x18) = iVar33;
      *(int *)(lVar28 + 8 + lVar16 * 0x18) = iVar37;
      *(int *)(lVar28 + 0xc + lVar16 * 0x18) = (int)local_b0;
      *(undefined8 *)(lVar28 + 0x10 + lVar16 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x5f,iVar33,iVar37,(int)local_b0);
    }
    iVar14 = (int)plVar7[0x13];
    if (iVar14 < *(int *)((longlong)plVar7 + 0x9c)) {
      lVar28 = (longlong)iVar14;
      *(int *)(plVar7 + 0x13) = iVar14 + 1;
      lVar16 = plVar7[0x12];
      *(undefined4 *)(lVar16 + lVar28 * 0x18) = 0x88;
      *(int *)(lVar16 + 4 + lVar28 * 0x18) = (int)local_70;
      *(int *)(lVar16 + 8 + lVar28 * 0x18) = iVar34;
      *(int *)(lVar16 + 0xc + lVar28 * 0x18) = iVar33;
      *(undefined8 *)(lVar16 + 0x10 + lVar28 * 0x18) = 0;
    }
    else {
      iVar14 = FUN_1400535b0((longlong)plVar7,0x88,(int)local_70,iVar34,iVar33);
    }
    if (*(char *)(*plVar7 + 99) == '\0') {
      lVar16 = plVar7[0x12];
      *(undefined1 *)(lVar16 + 1 + (longlong)iVar14 * 0x18) = 0xfd;
      *(int *)(lVar16 + 0x10 + (longlong)iVar14 * 0x18) = iVar37;
    }
    if ((int)local_a0 != 0) {
      if (*(char *)(*plVar7 + 99) == '\0') {
        iVar14 = (int)plVar7[0x13] + -1;
        if (-1 < (int)local_a0) {
          iVar14 = (int)local_a0;
        }
        puVar18 = (undefined1 *)((longlong)iVar14 * 0x18 + plVar7[0x12]);
      }
      else {
        puVar18 = &DAT_14011eb68;
      }
      *(int *)(puVar18 + 8) = (int)plVar7[0x13];
    }
    if (iVar34 != 0) {
      bVar13 = *(byte *)((longlong)puVar22 + 0x1f);
      if ((ulonglong)bVar13 < 8) {
        *(byte *)((longlong)puVar22 + 0x1f) = bVar13 + 1;
        *(int *)((longlong)puVar22 + (ulonglong)bVar13 * 4 + 200) = iVar34;
      }
    }
    if ((char)uVar27 == '\0') {
      if ((int)puVar22[5] < iVar37) {
        *(int *)(puVar22 + 5) = iVar37;
        *(int *)((longlong)puVar22 + 0x2c) = iVar33;
      }
    }
    else if (iVar33 != 0) {
      bVar13 = *(byte *)((longlong)puVar22 + 0x1f);
      if ((ulonglong)bVar13 < 8) {
        *(byte *)((longlong)puVar22 + 0x1f) = bVar13 + 1;
        *(int *)((longlong)puVar22 + (ulonglong)bVar13 * 4 + 200) = iVar33;
      }
    }
    break;
  case 9:
  case 0xd:
    if (param_4 != (longlong *)0x0) {
LAB_140095b66:
      FUN_1400aefb0(puVar22,param_4,local_a8,iVar33,uVar15,uVar30,iVar14);
      return;
    }
    if (iVar34 == 0xd) {
      uVar27 = *(undefined4 *)(param_6 + 4);
      iVar14 = (int)plVar7[0x13];
      lVar16 = (longlong)iVar14;
      if (iVar14 < *(int *)((longlong)plVar7 + 0x9c)) {
        *(int *)(plVar7 + 0x13) = iVar14 + 1;
        lVar28 = plVar7[0x12];
        *(undefined4 *)(lVar28 + lVar16 * 0x18) = 0xe;
        *(undefined4 *)(lVar28 + 4 + lVar16 * 0x18) = uVar27;
        *(undefined1 (*) [16])(lVar28 + 8 + lVar16 * 0x18) = (undefined1  [16])0x0;
      }
      else {
        FUN_1400535b0((longlong)plVar7,0xe,uVar27,0,0);
      }
    }
    else {
      iVar14 = (int)plVar7[0x13];
      lVar16 = (longlong)iVar14;
      if (iVar14 < *(int *)((longlong)plVar7 + 0x9c)) {
        *(int *)(plVar7 + 0x13) = iVar14 + 1;
        lVar28 = plVar7[0x12];
        *(undefined4 *)(lVar28 + lVar16 * 0x18) = 0x52;
        *(int *)(lVar28 + 4 + lVar16 * 0x18) = iVar33;
        *(uint *)(lVar28 + 8 + lVar16 * 0x18) = uVar30;
        *(undefined4 *)(lVar28 + 0xc + lVar16 * 0x18) = 0;
        *(undefined8 *)(lVar28 + 0x10 + lVar16 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar7,0x52,iVar33,uVar30,0);
      }
    }
    goto LAB_14009652b;
  case 10:
    if (param_4 != (longlong *)0x0) goto LAB_140095b66;
    goto LAB_14009652b;
  case 0xb:
    if (param_4 != (longlong *)0x0) goto LAB_140095b66;
    if (*(char *)((longlong)puVar22 + 0x1f) == '\0') {
      iVar14 = (int)puVar22[7] + 1;
      *(int *)(puVar22 + 7) = iVar14;
    }
    else {
      bVar13 = *(char *)((longlong)puVar22 + 0x1f) - 1;
      *(byte *)((longlong)puVar22 + 0x1f) = bVar13;
      iVar14 = *(int *)((longlong)puVar22 + (ulonglong)bVar13 * 4 + 200);
    }
    FUN_140073cc0(plVar7,0x5f,iVar33,uVar30,iVar14,*(longlong **)(param_6 + 0x18),uVar30);
    iVar34 = (int)plVar7[0x13];
    if (iVar34 < *(int *)((longlong)plVar7 + 0x9c)) {
      lVar28 = (longlong)iVar34;
      *(int *)(plVar7 + 0x13) = iVar34 + 1;
      lVar16 = plVar7[0x12];
      *(undefined4 *)(lVar16 + lVar28 * 0x18) = 0x88;
      *(int *)(lVar16 + 4 + lVar28 * 0x18) = (int)local_70;
      *(int *)(lVar16 + 8 + lVar28 * 0x18) = iVar14;
      *(int *)(lVar16 + 0xc + lVar28 * 0x18) = iVar33;
      *(undefined8 *)(lVar16 + 0x10 + lVar28 * 0x18) = 0;
    }
    else {
      iVar34 = FUN_1400535b0((longlong)plVar7,0x88,(int)local_70,iVar14,iVar33);
    }
    if (*(char *)(*plVar7 + 99) == '\0') {
      lVar16 = plVar7[0x12];
      *(undefined1 *)(lVar16 + 1 + (longlong)iVar34 * 0x18) = 0xfd;
      *(uint *)(lVar16 + 0x10 + (longlong)iVar34 * 0x18) = uVar30;
    }
    if (iVar14 != 0) {
      bVar13 = *(byte *)((longlong)puVar22 + 0x1f);
      if ((ulonglong)bVar13 < 8) {
        *(byte *)((longlong)puVar22 + 0x1f) = bVar13 + 1;
        *(int *)((longlong)puVar22 + (ulonglong)bVar13 * 4 + 200) = iVar14;
      }
    }
    goto LAB_14009652b;
  case 0xf:
    if (param_4 != (longlong *)0x0) goto LAB_140095b66;
    iVar14 = *(int *)(param_6 + 8);
    if (*(char *)((longlong)puVar22 + 0x1f) == '\0') {
      iVar34 = (int)puVar22[7] + 1;
      *(int *)(puVar22 + 7) = iVar34;
    }
    else {
      bVar13 = *(char *)((longlong)puVar22 + 0x1f) - 1;
      *(byte *)((longlong)puVar22 + 0x1f) = bVar13;
      iVar34 = *(int *)((longlong)puVar22 + (ulonglong)bVar13 * 4 + 200);
    }
    iVar37 = (int)plVar7[0x13];
    lVar16 = (longlong)iVar37;
    if (iVar37 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar37 + 1;
      lVar28 = plVar7[0x12];
      *(undefined4 *)(lVar28 + lVar16 * 0x18) = 0x32;
      *(int *)(lVar28 + 4 + lVar16 * 0x18) = iVar33;
      *(undefined4 *)(lVar28 + 8 + lVar16 * 0x18) = param_8;
      *(undefined4 *)(lVar28 + 0xc + lVar16 * 0x18) = 0;
      *(undefined8 *)(lVar28 + 0x10 + lVar16 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x32,iVar33,param_8,0);
    }
    iVar39 = uVar30 + (iVar14 >> 0x1f);
    iVar38 = iVar33 - (iVar14 >> 0x1f);
    iVar37 = (int)plVar7[0x13];
    lVar16 = (longlong)iVar37;
    if (iVar37 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar37 + 1;
      lVar28 = plVar7[0x12];
      *(undefined4 *)(lVar28 + lVar16 * 0x18) = 0x5f;
      *(int *)(lVar28 + 4 + lVar16 * 0x18) = iVar38;
      *(int *)(lVar28 + 8 + lVar16 * 0x18) = iVar39;
      *(int *)(lVar28 + 0xc + lVar16 * 0x18) = iVar34;
      *(undefined8 *)(lVar28 + 0x10 + lVar16 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x5f,iVar38,iVar39,iVar34);
    }
    if (iVar14 < 0) {
      FUN_140053550((longlong)plVar7,0x7e,(int)local_70,iVar34,iVar33);
    }
    else {
      FUN_140011af0(plVar7,0x88,(int)local_70,iVar34,iVar33,iVar14);
    }
    goto LAB_14009652b;
  }
  if (param_4 == (longlong *)0x0) {
LAB_14009652b:
    iVar14 = *(int *)(local_a8 + 8);
    if (iVar14 != 0) {
      iVar33 = (int)plVar7[0x13];
      lVar16 = (longlong)iVar33;
      if (iVar33 < *(int *)((longlong)plVar7 + 0x9c)) {
        *(int *)(plVar7 + 0x13) = iVar33 + 1;
        lVar28 = plVar7[0x12];
        *(undefined4 *)(lVar28 + lVar16 * 0x18) = 0x3c;
        *(int *)(lVar28 + 4 + lVar16 * 0x18) = iVar14;
        *(undefined4 *)(lVar28 + 8 + lVar16 * 0x18) = param_8;
        *(undefined4 *)(lVar28 + 0xc + lVar16 * 0x18) = 0;
        *(undefined8 *)(lVar28 + 0x10 + lVar16 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar7,0x3c,iVar14,param_8,0);
      }
    }
  }
  return;
}

