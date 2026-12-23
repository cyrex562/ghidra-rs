
void FUN_1400188c0(ulonglong *param_1,ulonglong param_2,uint param_3,ulonglong param_4,uint param_5,
                  ulonglong param_6,uint param_7,ulonglong param_8,uint param_9)

{
  uint uVar1;
  ushort uVar2;
  uint uVar3;
  ulonglong uVar4;
  bool bVar5;
  bool bVar6;
  bool bVar7;
  bool bVar8;
  bool bVar9;
  bool bVar10;
  bool bVar11;
  uint uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  ulonglong *puVar15;
  ulonglong *puVar16;
  uint uVar17;
  ulonglong *puVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  ulonglong uVar22;
  undefined1 auVar23 [16];
  undefined1 auVar24 [16];
  undefined1 auVar25 [16];
  undefined1 auVar26 [16];
  ulonglong local_b8;
  ulonglong uStack_b0;
  ulonglong uStack_a8;
  ulonglong uStack_a0;
  ulonglong local_98;
  undefined2 local_90;
  ulonglong local_88;
  ushort local_80;
  ulonglong local_78;
  ushort local_70;
  
  uVar21 = param_3 & 0xffff;
  uVar20 = param_5 & 0xffff;
  uVar12 = param_7 & 0xffff;
  uVar19 = param_9 & 0xffff;
  auVar23 = FUN_14001aa78(param_2,param_3 & 0xffff,param_6,param_7 & 0xffff);
  auVar24 = FUN_14001aa78(param_4,param_5 & 0xffff,param_8,param_9 & 0xffff);
  auVar25 = FUN_14001aa78(param_2,param_3 & 0xffff,param_8,param_9 & 0xffff);
  auVar26 = FUN_14001aa78(param_4,param_5 & 0xffff,param_6,param_7 & 0xffff);
  local_90 = auVar23._8_2_;
  local_80 = auVar24._8_2_ ^ 0x8000;
  local_98 = auVar23._0_8_;
  local_88 = auVar24._0_8_;
  FUN_14001b788(&local_78,&local_98,&local_88);
  local_b8 = local_78;
  uVar22 = (ulonglong)local_70;
  local_90 = auVar25._8_2_;
  uVar2 = ~local_70;
  local_80 = auVar26._8_2_;
  local_98 = auVar25._0_8_;
  local_88 = auVar26._0_8_;
  FUN_14001b788(&local_78,&local_98,&local_88);
  uVar14 = (ulonglong)local_70;
  puVar15 = &uStack_b0;
  puVar16 = &uStack_a8;
  puVar18 = &uStack_a0;
  uVar13 = local_78;
  if (((uVar2 & 0x7fff) != 0) || (local_b8 == 0x8000000000000000)) goto LAB_140018dd4;
  puVar16 = &uStack_a8;
  puVar15 = &uStack_b0;
  if (((~local_70 & 0x7fff) != 0) || (local_78 == 0x8000000000000000)) goto LAB_140018dd4;
  bVar5 = ((param_3 ^ 0xffffffff) & 0x7fff) == 0;
  bVar6 = param_2 != 0x8000000000000000;
  bVar7 = ((param_5 ^ 0xffffffff) & 0x7fff) != 0;
  bVar8 = param_4 != 0x8000000000000000;
  if (!((bVar7 || bVar8) && (!bVar5 || bVar6))) {
    uVar21 = 0x3fff;
    if (!bVar5 || bVar6) {
      uVar21 = 0;
    }
    param_2 = 0x8000000000000000;
    if (!bVar5 || bVar6) {
      param_2 = 0;
    }
    uVar21 = uVar21 | param_3 & 0x8000;
    param_4 = 0x8000000000000000;
    if ((bVar7 || bVar8) && (bVar5 && !bVar6)) {
      param_4 = 0;
    }
    uVar20 = 0x3fff;
    if ((bVar7 || bVar8) && (bVar5 && !bVar6)) {
      uVar20 = 0;
    }
    uVar4 = 0;
    uVar17 = param_7 & 0x8000;
    if ((~param_7 & 0x7fff) != 0 || param_6 == 0x8000000000000000) {
      uVar4 = param_6;
      uVar17 = uVar12;
    }
    param_6 = uVar4;
    uVar20 = uVar20 | param_5 & 0x8000;
    uVar4 = 0;
    uVar3 = param_9 & 0x8000;
    if ((~param_9 & 0x7fff) != 0 || param_8 == 0x8000000000000000) {
      uVar4 = param_8;
      uVar3 = uVar19;
    }
    param_8 = uVar4;
    uVar12 = uVar17;
    uVar19 = uVar3;
  }
  bVar9 = param_6 == 0x8000000000000000;
  uVar17 = uVar19 & 0x7fff;
  bVar10 = (uVar12 & 0x7fff) == 0x7fff;
  bVar11 = param_8 != 0x8000000000000000;
  if ((bVar9 && bVar10) || (uVar17 == 0x7fff && param_8 == 0x8000000000000000)) {
    uVar3 = 0x3fff;
    if (!bVar9 || !bVar10) {
      uVar3 = 0;
    }
    param_6 = 0x8000000000000000;
    if (!bVar9 || !bVar10) {
      param_6 = 0;
    }
    param_8 = 0x8000000000000000;
    if ((bVar11 || uVar17 != 0x7fff) && (bVar9 && bVar10)) {
      param_8 = 0;
    }
    uVar1 = 0x3fff;
    if ((bVar11 || uVar17 != 0x7fff) && (bVar9 && bVar10)) {
      uVar1 = 0;
    }
    bVar5 = (~uVar21 & 0x7fff) != 0;
    uVar12 = uVar3 | uVar12 & 0x8000;
    uVar17 = uVar21 & 0x8000;
    if (bVar5 || param_2 == 0x8000000000000000) {
      uVar17 = uVar21;
    }
    uVar21 = uVar17;
    uVar13 = 0;
    if (bVar5 || param_2 == 0x8000000000000000) {
      uVar13 = param_2;
    }
    uVar19 = uVar1 | uVar19 & 0x8000;
    uVar17 = uVar20 & 0x8000;
    uVar14 = 0;
    if ((~uVar20 & 0x7fff) != 0 || param_4 == 0x8000000000000000) {
      uVar17 = uVar20;
      uVar14 = param_4;
    }
    param_4 = uVar14;
    uVar20 = uVar17;
  }
  else if ((bVar7 || bVar8) && (!bVar5 || bVar6)) {
    if ((((((auVar23._8_4_ ^ 0xffffffff) & 0x7fff) != 0 || auVar23._0_8_ != 0x8000000000000000) &&
         (((auVar24._8_4_ ^ 0xffffffff) & 0x7fff) != 0 || auVar24._0_8_ != 0x8000000000000000)) &&
        (((auVar25._8_4_ ^ 0xffffffff) & 0x7fff) != 0 || auVar25._0_8_ != 0x8000000000000000)) &&
       (((auVar26._8_4_ ^ 0xffffffff) & 0x7fff) != 0 || auVar26._0_8_ != 0x8000000000000000)) {
      puVar15 = &uStack_b0;
      puVar16 = &uStack_a8;
      puVar18 = &uStack_a0;
      goto LAB_140018dd4;
    }
    bVar5 = (~uVar21 & 0x7fff) != 0;
    uVar3 = uVar21 & 0x8000;
    if (bVar5 || param_2 == 0x8000000000000000) {
      uVar3 = uVar21;
    }
    uVar21 = uVar3;
    uVar13 = 0;
    if (bVar5 || param_2 == 0x8000000000000000) {
      uVar13 = param_2;
    }
    uVar3 = uVar20 & 0x8000;
    uVar14 = 0;
    if ((~uVar20 & 0x7fff) != 0 || param_4 == 0x8000000000000000) {
      uVar3 = uVar20;
      uVar14 = param_4;
    }
    param_4 = uVar14;
    uVar20 = uVar3;
    uVar14 = 0;
    uVar3 = uVar12 & 0x8000;
    if (param_6 == 0x8000000000000000 || (uVar12 & 0x7fff) != 0x7fff) {
      uVar14 = param_6;
      uVar3 = uVar12;
    }
    uVar12 = uVar3;
    param_6 = uVar14;
    uVar3 = uVar19 & 0x8000;
    uVar14 = 0;
    if (uVar17 != 0x7fff || param_8 == 0x8000000000000000) {
      uVar3 = uVar19;
      uVar14 = param_8;
    }
    param_8 = uVar14;
    uVar19 = uVar3;
  }
  else {
    uVar13 = param_2;
  }
  auVar23 = FUN_14001aa78(uVar13,uVar21,param_6,uVar12);
  auVar24 = FUN_14001aa78(param_4,uVar20,param_8,uVar19);
  local_88 = auVar24._0_8_;
  local_80 = auVar24._8_2_ ^ 0x8000;
  local_90 = auVar23._8_2_;
  local_98 = auVar23._0_8_;
  FUN_14001b788(&local_78,&local_98,&local_88);
  uVar14 = ~(ulonglong)(local_70 & 0x7fff);
  if (0xffffffffffff8000 < uVar14 ||
      CARRY8(uVar14 + 0x7fff,(ulonglong)(local_78 < 0x8000000000000001))) {
    if (local_78 != 0 || (ulonglong)(local_70 & 0x7fff) != 0) {
      local_70 = local_70 | 0x7fff;
      local_b8 = 0x8000000000000000;
      goto LAB_140018d1c;
    }
    puVar15 = &DAT_14002c340;
    local_b8 = 0xc000000000000000;
  }
  else {
    local_b8 = local_78 | 0x4000000000000000;
LAB_140018d1c:
    puVar15 = &local_78;
  }
  uVar22 = (ulonglong)(ushort)puVar15[1];
  auVar23 = FUN_14001aa78(uVar13,uVar21,param_8,uVar19);
  auVar24 = FUN_14001aa78(param_4,uVar20,param_6,uVar12);
  local_88 = auVar24._0_8_;
  local_80 = auVar24._8_2_;
  local_90 = auVar23._8_2_;
  local_98 = auVar23._0_8_;
  FUN_14001b788(&local_78,&local_98,&local_88);
  uVar13 = ~(ulonglong)(local_70 & 0x7fff);
  if (0xffffffffffff8000 < uVar13 ||
      CARRY8(uVar13 + 0x7fff,(ulonglong)(local_78 < 0x8000000000000001))) {
    if (local_78 != 0 || (ulonglong)(local_70 & 0x7fff) != 0) {
      local_70 = local_70 | 0x7fff;
      uVar13 = 0x8000000000000000;
      goto LAB_140018dbc;
    }
    puVar15 = &DAT_14002c340;
    uVar13 = 0xc000000000000000;
  }
  else {
    uVar13 = local_78 | 0x4000000000000000;
LAB_140018dbc:
    puVar15 = &local_78;
  }
  uVar14 = (ulonglong)(ushort)puVar15[1];
  puVar15 = &local_98;
  puVar16 = &local_88;
  puVar18 = &local_78;
LAB_140018dd4:
  *puVar15 = uVar14;
  *puVar18 = uVar22;
  *puVar16 = uVar13;
  *param_1 = local_b8;
  *(short *)(param_1 + 1) = (short)uVar22;
  param_1[2] = uVar13;
  *(short *)(param_1 + 3) = (short)uVar14;
  return;
}

