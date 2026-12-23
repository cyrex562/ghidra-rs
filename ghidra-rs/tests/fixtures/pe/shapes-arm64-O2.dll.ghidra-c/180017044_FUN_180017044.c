
void FUN_180017044(undefined8 *param_1,ulonglong param_2,uint param_3,ulonglong param_4,uint param_5
                  ,ulonglong param_6,uint param_7,ulonglong param_8,uint param_9)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  undefined1 auVar4 [16];
  uint uVar5;
  ushort uVar6;
  bool bVar7;
  bool bVar8;
  int iVar9;
  ulonglong uVar10;
  ulonglong *puVar11;
  ulonglong *puVar12;
  ulonglong *puVar13;
  uint uVar14;
  uint uVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  int local_194;
  ulonglong local_160;
  ulonglong local_130;
  ushort local_128;
  ulonglong local_120;
  ushort local_118;
  int local_116;
  ulonglong local_110;
  ushort local_108;
  ulonglong local_100;
  ushort local_f8;
  int local_f6;
  undefined1 local_f0 [16];
  ulonglong local_e0;
  undefined8 uStack_d8;
  undefined1 local_d0 [16];
  ulonglong local_c0;
  undefined8 uStack_b8;
  ulonglong uStack_b0;
  ulonglong uStack_a8;
  ulonglong uStack_a0;
  ulonglong local_98;
  undefined2 local_90;
  ulonglong local_88;
  ushort local_80;
  ulonglong local_78;
  ushort local_70;
  
  uVar16 = (ulonglong)param_7;
  uVar17 = (ulonglong)param_9;
  auVar18 = FUN_180012c10(param_6,(ushort)param_7 & 0x7fff,param_8,(ushort)param_9 & 0x7fff);
  auVar18._0_8_ = auVar18._0_8_;
  uVar10 = auVar18._8_8_ & 0x7fff;
  if (uVar10 == 0x7fff) {
    local_194 = -0x80000000;
    if (auVar18._0_8_ < 0x8000000000000001) {
      local_194 = 0x7fffffff;
    }
    if (1 < local_194 + 0x80000001U) goto LAB_180017158;
LAB_18001712c:
    uVar14 = 0;
    uVar15 = 0;
    iVar9 = 0;
  }
  else {
    iVar9 = (int)uVar10;
    if (iVar9 == 0) {
      if (auVar18._0_8_ != 0 || uVar10 != 0) {
        uVar10 = auVar18._0_8_ >> 0x10 | uVar10 << 0x30;
        iVar9 = (int)LZCOUNT(uVar10);
        if (uVar10 == 0) {
          iVar9 = (int)LZCOUNT(auVar18._0_8_ << 0x30) + 0x40;
        }
        local_194 = -iVar9 + -0x3fee;
        uVar15 = -iVar9 + 0x7fffc013;
        goto joined_r0x000180017154;
      }
      uVar14 = 0;
      uVar15 = 0;
      iVar9 = 0;
      local_194 = -0x80000000;
    }
    else {
      local_194 = iVar9 + -0x3fff;
      uVar15 = iVar9 + 0x7fffc002;
joined_r0x000180017154:
      if (uVar15 < 2) goto LAB_18001712c;
LAB_180017158:
      local_130 = param_6;
      local_128 = (ushort)param_7;
      FUN_18000a3bc(&local_120,&local_130,-local_194);
      uVar16 = (ulonglong)local_118;
      local_110 = param_8;
      local_108 = (ushort)param_9;
      FUN_18000a3bc(&local_100,&local_110,-local_194);
      uVar14 = local_116 << 0x10;
      uVar17 = (ulonglong)local_f8;
      uVar15 = local_f6 << 0x10;
      param_6 = local_120;
      param_8 = local_100;
      iVar9 = local_194;
    }
  }
  uVar5 = (uint)uVar16;
  uVar2 = uVar5 & 0xffff;
  auVar18 = FUN_18001a868(param_6,uVar14 | uVar2,param_6,uVar14 | uVar2);
  uVar1 = (uint)uVar17;
  uVar3 = uVar1 & 0xffff;
  auVar19 = FUN_18001a868(param_8,uVar15 | uVar3,param_8,uVar15 | uVar3);
  local_88 = auVar19._0_8_;
  local_80 = auVar19._8_2_;
  local_90 = auVar18._8_2_;
  local_98 = auVar18._0_8_;
  FUN_18001b578(&local_78,&local_98,&local_88);
  uVar6 = local_70;
  auVar18._0_8_ = local_78;
  auVar18 = FUN_18001a868(param_2,param_3 & 0xffff,param_6,uVar14 | uVar2);
  auVar19 = FUN_18001a868(param_4,param_5 & 0xffff,param_8,uVar15 | uVar3);
  local_88 = auVar19._0_8_;
  local_80 = auVar19._8_2_;
  local_90 = auVar18._8_2_;
  local_98 = auVar18._0_8_;
  FUN_18001b578(&local_78,&local_98,&local_88);
  local_f0 = FUN_1800198fc(local_78,(ulonglong)local_70,auVar18._0_8_,(uint)uVar6);
  FUN_18000a3bc(&local_e0,(ulonglong *)local_f0,-iVar9);
  auVar18 = FUN_18001a868(param_4,param_5 & 0xffff,param_6,uVar14 | uVar2);
  auVar19 = FUN_18001a868(param_2,param_3 & 0xffff,param_8,uVar15 | uVar3);
  local_88 = auVar19._0_8_;
  local_80 = auVar19._8_2_ ^ 0x8000;
  local_90 = auVar18._8_2_;
  local_98 = auVar18._0_8_;
  FUN_18001b578(&local_78,&local_98,&local_88);
  local_d0 = FUN_1800198fc(local_78,(ulonglong)local_70,auVar18._0_8_,(uint)uVar6);
  FUN_18000a3bc(&local_c0,(ulonglong *)local_d0,-iVar9);
  auVar18._8_8_ = uStack_b8;
  auVar18._0_8_ = local_c0;
  auVar4._8_8_ = uStack_b8;
  auVar4._0_8_ = local_c0;
  auVar19._8_8_ = uStack_b8;
  auVar19._0_8_ = local_c0;
  puVar12 = &uStack_a8;
  puVar13 = &uStack_a0;
  puVar11 = &uStack_b0;
  if ((~(uint)uStack_d8 & 0x7fff) != 0) {
    auVar20._8_8_ = uStack_d8;
    auVar20._0_8_ = local_e0;
    goto LAB_180017644;
  }
  if (((local_e0 == 0x8000000000000000) || ((~(uint)uStack_b8 & 0x7fff) != 0)) ||
     (local_c0 == 0x8000000000000000)) {
LAB_180017640:
    puVar13 = &uStack_a0;
    puVar12 = &uStack_a8;
    puVar11 = &uStack_b0;
    auVar20._8_8_ = uStack_d8;
    auVar20._0_8_ = local_e0;
    auVar18 = auVar4;
    goto LAB_180017644;
  }
  if ((((((uVar6 ^ 0xffff) & 0x7fff) == 0) && (auVar18._0_8_ != 0x8000000000000000)) ||
      (((uVar6 & 0x7fff) != 0 || auVar18._0_8_ != 0 && ((auVar18._0_8_ != 0 || (uVar6 != 0)))))) ||
     (((~param_3 & 0x7fff) == 0 &&
      (((param_2 != 0x8000000000000000 && ((~param_5 & 0x7fff) == 0)) &&
       (param_4 != 0x8000000000000000)))))) {
    bVar7 = param_2 != 0x8000000000000000;
    bVar8 = (param_3 & 0x7fff) != 0x7fff;
    if (((bVar7 || bVar8) &&
        (((param_5 ^ 0xffffffff) & 0x7fff) != 0 || param_4 != 0x8000000000000000)) ||
       ((~(uVar16 & 0x7fff) < 0xffffffffffff8001 &&
         !CARRY8(~(uVar16 & 0x7fff) + 0x7fff,(ulonglong)(param_6 < 0x8000000000000000)) ||
        (~(uVar17 & 0x7fff) < 0xffffffffffff8001 &&
         !CARRY8(~(uVar17 & 0x7fff) + 0x7fff,(ulonglong)(param_8 < 0x8000000000000000)))))) {
      puVar13 = &uStack_a0;
      if ((local_194 != 0x7fffffff) ||
         (auVar18._0_8_ = ~(ulonglong)(param_3 & 0x7fff),
         auVar18._0_8_ < 0xffffffffffff8001 &&
         !CARRY8(auVar18._0_8_ + 0x7fff,(ulonglong)(param_2 < 0x8000000000000000))))
      goto LAB_180017640;
      if (~(ulonglong)(param_5 & 0x7fff) < 0xffffffffffff8001 &&
          !CARRY8(~(ulonglong)(param_5 & 0x7fff) + 0x7fff,(ulonglong)(param_4 < 0x8000000000000000))
         ) {
        auVar20._8_8_ = uStack_d8;
        auVar20._0_8_ = local_e0;
        puVar11 = &uStack_b0;
        puVar12 = &uStack_a8;
        auVar18 = auVar19;
        goto LAB_180017644;
      }
      bVar7 = (~uVar5 & 0x7fff) != 0;
      auVar18._0_8_ = 0x8000000000000000;
      if (param_6 != 0x8000000000000000 || bVar7) {
        auVar18._0_8_ = 0;
      }
      uVar15 = 0x3fff;
      if (param_6 != 0x8000000000000000 || bVar7) {
        uVar15 = 0;
      }
      bVar7 = (~uVar1 & 0x7fff) != 0;
      uVar10 = 0x8000000000000000;
      if (param_8 != 0x8000000000000000 || bVar7) {
        uVar10 = 0;
      }
      uVar14 = 0x3fff;
      if (param_8 != 0x8000000000000000 || bVar7) {
        uVar14 = 0;
      }
      auVar18 = FUN_18001a868(param_2,param_3 & 0xffff,auVar18._0_8_,uVar15 | uVar5 & 0x8000);
      auVar19 = FUN_18001a868(param_4,param_5 & 0xffff,uVar10,uVar14 | uVar1 & 0x8000);
      local_88 = auVar19._0_8_;
      local_80 = auVar19._8_2_;
      local_90 = auVar18._8_2_;
      local_98 = auVar18._0_8_;
      FUN_18001b578(&local_78,&local_98,&local_88);
      uVar16 = ~(ulonglong)(local_70 & 0x7fff);
      if (0xffffffffffff8000 < uVar16 ||
          CARRY8(uVar16 + 0x7fff,(ulonglong)(local_78 < 0x8000000000000001))) {
        if ((ulonglong)(local_70 & 0x7fff) != 0x7fff || local_78 != 0x8000000000000000) {
          local_70 = local_70 & 0x8000;
          local_160 = 0;
          goto LAB_18001781c;
        }
        puVar11 = &DAT_18002c1d0;
        local_160 = 0xc000000000000000;
      }
      else {
        local_160 = local_78 | 0x4000000000000000;
LAB_18001781c:
        puVar11 = &local_78;
      }
      uVar16 = (ulonglong)(ushort)puVar11[1];
      auVar18 = FUN_18001a868(param_4,param_5 & 0xffff,auVar18._0_8_,uVar15 | uVar5 & 0x8000);
      auVar19 = FUN_18001a868(param_2,param_3 & 0xffff,uVar10,uVar14 | uVar1 & 0x8000);
      local_88 = auVar19._0_8_;
      local_80 = auVar19._8_2_ ^ 0x8000;
      local_90 = auVar18._8_2_;
      local_98 = auVar18._0_8_;
      FUN_18001b578(&local_78,&local_98,&local_88);
      auVar18._0_8_ = ~(ulonglong)(local_70 & 0x7fff);
      if (0xffffffffffff8000 < auVar18._0_8_ ||
          CARRY8(auVar18._0_8_ + 0x7fff,(ulonglong)(local_78 < 0x8000000000000001))) {
        if ((ulonglong)(local_70 & 0x7fff) != 0x7fff || local_78 != 0x8000000000000000) {
          local_78 = 0;
          local_70 = local_70 & 0x8000;
          goto LAB_1800178e8;
        }
        puVar11 = &DAT_18002c1d0;
        local_78 = 0xc000000000000000;
      }
      else {
        local_78 = local_78 | 0x4000000000000000;
LAB_1800178e8:
        puVar11 = &local_78;
      }
    }
    else {
      auVar18._0_8_ = 0x8000000000000000;
      if (bVar7 || bVar8) {
        auVar18._0_8_ = 0;
      }
      uVar5 = 0x3fff;
      if (bVar7 || bVar8) {
        uVar5 = 0;
      }
      bVar7 = (param_5 & 0x7fff) != 0x7fff;
      uVar1 = 0x3fff;
      if (param_4 != 0x8000000000000000 || bVar7) {
        uVar1 = 0;
      }
      uVar10 = 0x8000000000000000;
      if (param_4 != 0x8000000000000000 || bVar7) {
        uVar10 = 0;
      }
      auVar18 = FUN_18001a868(auVar18._0_8_,uVar5 | param_3 & 0x8000,param_6,uVar14 | uVar2);
      auVar19 = FUN_18001a868(uVar10,uVar1 | param_5 & 0x8000,param_8,uVar15 | uVar3);
      local_88 = auVar19._0_8_;
      local_80 = auVar19._8_2_ ^ 0x8000;
      local_90 = auVar18._8_2_;
      local_98 = auVar18._0_8_;
      FUN_18001b578(&local_78,&local_98,&local_88);
      uVar16 = ~(ulonglong)(local_70 & 0x7fff);
      if (0xffffffffffff8000 < uVar16 ||
          CARRY8(uVar16 + 0x7fff,(ulonglong)(local_78 < 0x8000000000000001))) {
        if (local_78 != 0 || (ulonglong)(local_70 & 0x7fff) != 0) {
          local_70 = local_70 | 0x7fff;
          local_160 = 0x8000000000000000;
          goto LAB_180017754;
        }
        puVar11 = &DAT_18002c1d0;
        local_160 = 0xc000000000000000;
      }
      else {
        local_160 = local_78 | 0x4000000000000000;
LAB_180017754:
        puVar11 = &local_78;
      }
      uVar16 = (ulonglong)(ushort)puVar11[1];
      auVar18 = FUN_18001a868(uVar10,uVar1 | param_5 & 0x8000,param_6,uVar14 | uVar2);
      auVar19 = FUN_18001a868(auVar18._0_8_,uVar5 | param_3 & 0x8000,param_8,uVar15 | uVar3);
      local_88 = auVar19._0_8_;
      local_80 = auVar19._8_2_ ^ 0x8000;
      local_90 = auVar18._8_2_;
      local_98 = auVar18._0_8_;
      FUN_18001b578(&local_78,&local_98,&local_88);
      auVar18._0_8_ = ~(ulonglong)(local_70 & 0x7fff);
      if (0xffffffffffff8000 < auVar18._0_8_ ||
          CARRY8(auVar18._0_8_ + 0x7fff,(ulonglong)(local_78 < 0x8000000000000001))) {
        if (local_78 == 0 && (ulonglong)(local_70 & 0x7fff) == 0) {
          puVar11 = &DAT_18002c1d0;
          local_78 = 0xc000000000000000;
        }
        else {
          puVar11 = &local_78;
          local_78 = 0x8000000000000000;
          local_70 = local_70 | 0x7fff;
        }
      }
      else {
        puVar11 = &local_78;
        local_78 = local_78 | 0x4000000000000000;
      }
    }
    auVar20._8_8_ = uVar16;
    auVar20._0_8_ = local_160;
    auVar18._8_2_ = (short)puVar11[1];
    auVar18._0_8_ = local_78;
    auVar18._10_6_ = 0;
  }
  else {
    auVar20 = FUN_18001a868(0x8000000000000000,uVar5 & 0xffff | 0x7fff,param_2,param_3 & 0xffff);
    auVar18 = FUN_18001a868(0x8000000000000000,uVar5 & 0xffff | 0x7fff,param_4,param_5 & 0xffff);
  }
  puVar11 = &local_98;
  puVar12 = &local_88;
  puVar13 = &local_78;
LAB_180017644:
  *puVar11 = auVar18._8_8_;
  *puVar13 = auVar20._8_8_;
  *puVar12 = auVar18._0_8_;
  *param_1 = auVar20._0_8_;
  *(short *)(param_1 + 1) = auVar20._8_2_;
  param_1[2] = auVar18._0_8_;
  *(short *)(param_1 + 3) = auVar18._8_2_;
  return;
}

