
void FUN_140016124(undefined1 (*param_1) [16],ulonglong param_2,ulonglong param_3,ulonglong param_4,
                  ulonglong param_5,ulonglong param_6,ulonglong param_7,ulonglong param_8,
                  ulonglong param_9)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  int iVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  undefined8 *puVar8;
  uint uVar9;
  undefined8 *puVar10;
  undefined8 *puVar11;
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  int local_15c;
  ulonglong local_118;
  ulonglong uStack_110;
  ulonglong local_108;
  ulonglong uStack_100;
  ulonglong local_f8;
  ulonglong uStack_f0;
  ulonglong local_e8;
  ulonglong uStack_e0;
  undefined1 local_d8 [16];
  ulonglong local_c8;
  ulonglong uStack_c0;
  undefined1 local_b8 [16];
  ulonglong local_a8;
  ulonglong uStack_a0;
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  undefined8 uStack_80;
  undefined8 uStack_78;
  undefined8 auStack_70 [2];
  
  auVar12 = FUN_1400123fc(param_6,param_7 & 0x7fffffffffffffff,param_8,param_9 & 0x7fffffffffffffff)
  ;
  auVar12._0_8_ = auVar12._0_8_;
  uVar9 = auVar12._14_2_ & 0x7fff;
  uVar7 = auVar12._8_8_ & 0x7fffffffffffffff;
  if (uVar9 == 0x7fff) {
    local_15c = -0x80000000;
    if (0x8000ffffffffffff < ~uVar7 ||
        CARRY8(~uVar7 + 0x7fff000000000000,(ulonglong)(auVar12._0_8_ == 0))) {
      local_15c = 0x7fffffff;
    }
    if (1 < local_15c + 0x80000001U) goto LAB_140016224;
LAB_140016200:
    iVar5 = 0;
  }
  else if ((auVar12._14_2_ & 0x7fff) == 0) {
    if (auVar12._0_8_ != 0 || uVar7 != 0) {
      iVar5 = (int)LZCOUNT(uVar7);
      if (uVar7 == 0) {
        iVar5 = (int)LZCOUNT(auVar12._0_8_) + 0x40;
      }
      local_15c = -iVar5 + -0x3fef;
      uVar9 = -iVar5 + 0x7fffc012;
      goto joined_r0x000140016220;
    }
    iVar5 = 0;
    local_15c = -0x80000000;
  }
  else {
    local_15c = uVar9 - 0x3fff;
    uVar9 = uVar9 + 0x7fffc002;
joined_r0x000140016220:
    if (uVar9 < 2) goto LAB_140016200;
LAB_140016224:
    local_118 = param_6;
    uStack_110 = param_7;
    FUN_140009a54(&local_108,&local_118,(ulonglong)(uint)-local_15c);
    local_f8 = param_8;
    uStack_f0 = param_9;
    FUN_140009a54(&local_e8,&local_f8,(ulonglong)(uint)-local_15c);
    param_6 = local_108;
    param_9 = uStack_e0;
    param_8 = local_e8;
    param_7 = uStack_100;
    iVar5 = local_15c;
  }
  auVar12 = FUN_140019d28(param_6,param_7,param_6,param_7);
  auVar13 = FUN_140019d28(param_8,param_9,param_8,param_9);
  auVar12 = FUN_14001b698(auVar12._0_8_,auVar12._8_8_,auVar13._0_8_,auVar13._8_8_);
  uVar6 = auVar12._8_8_;
  uVar7 = auVar12._0_8_;
  auVar12 = FUN_140019d28(param_2,param_3,param_6,param_7);
  auVar13 = FUN_140019d28(param_4,param_5,param_8,param_9);
  auVar12 = FUN_14001b698(auVar12._0_8_,auVar12._8_8_,auVar13._0_8_,auVar13._8_8_);
  local_d8 = FUN_140018ba4(auVar12._0_8_,auVar12._8_8_,uVar7,uVar6);
  FUN_140009a54(&local_c8,(ulonglong *)local_d8,(ulonglong)(uint)-iVar5);
  auVar12._8_8_ = uStack_c0;
  auVar12._0_8_ = local_c8;
  auVar2._8_8_ = uStack_c0;
  auVar2._0_8_ = local_c8;
  auVar1._8_8_ = uStack_c0;
  auVar1._0_8_ = local_c8;
  auVar15._8_8_ = uStack_c0;
  auVar15._0_8_ = local_c8;
  auVar13 = FUN_140019d28(param_4,param_5,param_6,param_7);
  auVar14 = FUN_140019d28(param_2,param_3,param_8,param_9);
  auVar13 = FUN_14001a7a0(auVar13._0_8_,auVar13._8_8_,auVar14._0_8_,auVar14._8_8_);
  local_b8 = FUN_140018ba4(auVar13._0_8_,auVar13._8_8_,uVar7,uVar6);
  FUN_140009a54(&local_a8,(ulonglong *)local_b8,(ulonglong)(uint)-iVar5);
  auVar13._8_8_ = uStack_a0;
  auVar13._0_8_ = local_a8;
  auVar4._8_8_ = uStack_a0;
  auVar4._0_8_ = local_a8;
  auVar3._8_8_ = uStack_a0;
  auVar3._0_8_ = local_a8;
  auVar14._8_8_ = uStack_a0;
  auVar14._0_8_ = local_a8;
  iVar5 = FUN_14001b898(local_c8,uStack_c0,local_c8,uStack_c0);
  if ((iVar5 == 0) || (iVar5 = FUN_14001b898(local_a8,uStack_a0,local_a8,uStack_a0), iVar5 == 0)) {
    puVar8 = &uStack_80;
    puVar10 = &uStack_78;
    puVar11 = auStack_70;
    goto LAB_140016744;
  }
  iVar5 = FUN_14001b898(uVar7,uVar6,0,0);
  if ((iVar5 == 0) &&
     ((iVar5 = FUN_14001b898(param_2,param_3,param_2,param_3), iVar5 == 0 ||
      (iVar5 = FUN_14001b898(param_4,param_5,param_4,param_5), iVar5 == 0)))) {
    auVar12 = FUN_140019d28(0,param_7 & 0x8000000000000000 | 0x7fff000000000000,param_2,param_3);
    uVar7 = param_7 & 0x8000000000000000 | 0x7fff000000000000;
    auVar16._8_8_ = param_5;
    auVar16._0_8_ = param_4;
  }
  else {
    uVar7 = param_3 & 0x7fffffffffffffff ^ 0x7fff000000000000;
    if (param_2 == 0 && uVar7 == 0) {
      if (((param_7 ^ 0xffffffffffffffff) & 0x7fff000000000000) != 0) {
LAB_14001647c:
        if (((param_9 ^ 0xffffffffffffffff) & 0x7fff000000000000) != 0) {
          uVar6 = 0x3fff000000000000;
          if (param_2 != 0 || uVar7 != 0) {
            uVar6 = 0;
          }
          uVar7 = 0x3fff000000000000;
          if (param_4 != 0 || (param_5 & 0x7fffffffffffffff) != 0x7fff000000000000) {
            uVar7 = 0;
          }
          auVar12 = FUN_140019d28(0,uVar6 | param_3 & 0x8000000000000000,param_6,param_7);
          auVar13 = FUN_140019d28(0,uVar7 | param_5 & 0x8000000000000000,param_8,param_9);
          auVar12 = FUN_14001a7a0(auVar12._0_8_,auVar12._8_8_,auVar13._0_8_,auVar13._8_8_);
          auVar12 = FUN_140019d28(0,0x7fff000000000000,auVar12._0_8_,auVar12._8_8_);
          auVar13 = FUN_140019d28(0,uVar7 | param_5 & 0x8000000000000000,param_6,param_7);
          auVar15 = FUN_140019d28(0,uVar6 | param_3 & 0x8000000000000000,param_8,param_9);
          auVar16 = FUN_14001a7a0(auVar13._0_8_,auVar13._8_8_,auVar15._0_8_,auVar15._8_8_);
          uVar7 = 0x7fff000000000000;
          goto LAB_14001672c;
        }
      }
    }
    else if ((param_4 == 0 && (param_5 & 0x7fffffffffffffff) == 0x7fff000000000000) &&
            ((param_7 & 0x7fff000000000000) != 0x7fff000000000000)) goto LAB_14001647c;
    puVar11 = auStack_70;
    puVar8 = &uStack_80;
    puVar10 = &uStack_78;
    auVar13 = auVar14;
    auVar12 = auVar15;
    if (((local_15c != 0x7fffffff) ||
        (auVar13 = auVar3, auVar12 = auVar1, (param_3 & 0x7fff000000000000) == 0x7fff000000000000))
       || (auVar13 = auVar4, auVar12 = auVar2, (param_5 & 0x7fff000000000000) == 0x7fff000000000000)
       ) goto LAB_140016744;
    uVar7 = 0x3fff000000000000;
    if (param_6 != 0 || (param_7 & 0x7fffffffffffffff) != 0x7fff000000000000) {
      uVar7 = 0;
    }
    uVar6 = 0x3fff000000000000;
    if (param_8 != 0 || (param_9 & 0x7fffffffffffffff) != 0x7fff000000000000) {
      uVar6 = 0;
    }
    auVar12 = FUN_140019d28(param_2,param_3,0,uVar7 | param_7 & 0x8000000000000000);
    auVar13 = FUN_140019d28(param_4,param_5,0,uVar6 | param_9 & 0x8000000000000000);
    auVar12 = FUN_14001b698(auVar12._0_8_,auVar12._8_8_,auVar13._0_8_,auVar13._8_8_);
    auVar12 = FUN_140019d28(0,0,auVar12._0_8_,auVar12._8_8_);
    auVar13 = FUN_140019d28(param_4,param_5,0,uVar7 | param_7 & 0x8000000000000000);
    auVar15 = FUN_140019d28(param_2,param_3,0,uVar6 | param_9 & 0x8000000000000000);
    auVar16 = FUN_14001a7a0(auVar13._0_8_,auVar13._8_8_,auVar15._0_8_,auVar15._8_8_);
    uVar7 = 0;
  }
LAB_14001672c:
  auVar13 = FUN_140019d28(0,uVar7,auVar16._0_8_,auVar16._8_8_);
  puVar8 = &local_98;
  puVar10 = &local_90;
  puVar11 = &local_88;
LAB_140016744:
  *puVar8 = auVar13._8_8_;
  *puVar11 = auVar12._8_8_;
  *puVar10 = auVar13._0_8_;
  *param_1 = auVar12;
  param_1[1] = auVar13;
  return;
}

