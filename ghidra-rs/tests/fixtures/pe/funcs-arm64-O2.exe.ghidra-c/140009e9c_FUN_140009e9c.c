
void FUN_140009e9c(ulonglong *param_1,ulonglong *param_2,ulonglong *param_3,int param_4)

{
  ushort uVar1;
  bool bVar2;
  bool bVar3;
  bool bVar4;
  ushort uVar5;
  ulonglong uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  ulonglong uVar10;
  ulonglong *puVar11;
  ulonglong uVar12;
  short sVar13;
  ulonglong uVar14;
  ushort uVar15;
  uint uVar16;
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  ulonglong local_d0;
  ulonglong local_b0;
  ushort uStack_a8;
  ulonglong local_a0;
  ulonglong uStack_98;
  ulonglong local_90;
  ushort local_88;
  ulonglong local_80;
  ushort local_78;
  ulonglong local_70;
  ushort local_68;
  
  uVar1 = (ushort)param_2[1];
  uVar14 = *param_2;
  local_d0 = *param_3;
  uVar15 = (ushort)param_3[1];
  uVar16 = (uint)(short)uVar1;
  uVar10 = (ulonglong)*(uint6 *)((longlong)param_2 + 10);
  uVar12 = (ulonglong)uVar1 & 0x7fff;
  if ((((int)uVar12 == 0x7fff) && (uVar14 != 0x8000000000000000)) ||
     (((uVar14 != 0xaca18bd66277c45d || ((int)uVar12 != 0x3ffe)) &&
      (0xffffffffffffc001 < ~uVar12 ||
       CARRY8(~uVar12 + 0x3ffe,(ulonglong)(uVar14 < 0xaca18bd66277c45d)))))) {
    bVar3 = false;
    bVar2 = false;
  }
  else {
    bVar3 = uVar14 != 0;
    bVar4 = (uVar1 & 0x7fff) != 0;
    local_78 = (ushort)uVar12;
    if (!bVar3 && !bVar4) {
      local_78 = uVar1;
    }
    local_88 = 0x3ffe;
    local_78 = local_78 ^ 0x8000;
    local_90 = 0xc90fdaa22168c235;
    local_80 = uVar14;
    FUN_14001ae18(&local_70,&local_90,&local_80);
    uVar1 = local_68;
    uVar14 = local_70;
    bVar2 = (bVar3 || bVar4) && (int)uVar16 < 0;
    local_90 = 0xece675d1fc8f8cbb;
    local_78 = uVar15;
    if (!bVar3 && !bVar4 || (int)uVar16 >= 0) {
      local_78 = uVar15 ^ 0x8000;
    }
    local_88 = 0xbfbc;
    local_80 = local_d0;
    FUN_14001ae18(&local_70,&local_90,&local_80);
    local_90 = uVar14;
    local_88 = uVar1;
    local_80 = local_70;
    local_78 = local_68;
    FUN_14001ae18(&local_70,&local_90,&local_80);
    uVar16 = (uint)local_68;
    uVar10 = 0;
    local_d0 = 0;
    uVar15 = 0;
    bVar3 = true;
    uVar14 = local_70;
  }
  uVar7 = uVar16 & 0xffff | (uint)(uVar10 << 0x10);
  auVar17 = FUN_14001a108(uVar14,uVar7,uVar14,uVar7);
  uVar12 = auVar17._0_8_;
  uVar8 = auVar17._8_4_;
  auVar17 = FUN_14001a108(uVar12,uVar8,uVar12,uVar8);
  uVar6 = auVar17._0_8_;
  uVar9 = auVar17._8_4_;
  auVar17 = FUN_14001a108(uVar6,uVar9,0x9c1aa1b60643f800,0x3fec);
  local_80 = auVar17._0_8_;
  local_78 = auVar17._8_2_;
  local_88 = 0x3fee;
  local_90 = 0x835ac8a0d3659800;
  FUN_14001ae18(&local_70,&local_90,&local_80);
  auVar17 = FUN_14001a108(uVar6,uVar9,local_70,(uint)local_68);
  local_80 = auVar17._0_8_;
  local_78 = auVar17._8_2_;
  local_88 = 0x3fef;
  local_90 = 0x97af2b1f2a43f000;
  FUN_14001ae18(&local_70,&local_90,&local_80);
  auVar17 = FUN_14001a108(uVar6,uVar9,local_70,(uint)local_68);
  local_80 = auVar17._0_8_;
  local_78 = auVar17._8_2_;
  local_88 = 0x3ff1;
  local_90 = 0xcbbf7e134037a000;
  FUN_14001ae18(&local_70,&local_90,&local_80);
  auVar17 = FUN_14001a108(uVar6,uVar9,local_70,(uint)local_68);
  local_80 = auVar17._0_8_;
  local_78 = auVar17._8_2_;
  local_88 = 0x3ff4;
  local_90 = 0x9aac9ac342dc1800;
  FUN_14001ae18(&local_70,&local_90,&local_80);
  auVar17 = FUN_14001a108(uVar6,uVar9,local_70,(uint)local_68);
  local_80 = auVar17._0_8_;
  local_78 = auVar17._8_2_;
  local_88 = 0x3ff6;
  local_90 = 0xeb69e8c2ebffc000;
  FUN_14001ae18(&local_70,&local_90,&local_80);
  auVar17 = FUN_14001a108(uVar6,uVar9,local_70,(uint)local_68);
  local_80 = auVar17._0_8_;
  local_78 = auVar17._8_2_;
  local_88 = 0x3ff9;
  local_90 = 0xb327a441660e1000;
  FUN_14001ae18(&local_70,&local_90,&local_80);
  auVar17 = FUN_14001a108(uVar6,uVar9,local_70,(uint)local_68);
  local_80 = auVar17._0_8_;
  local_78 = auVar17._8_2_;
  local_90 = 0x88888888888893c3;
  local_88 = 0x3ffc;
  FUN_14001ae18(&local_70,&local_90,&local_80);
  uVar1 = local_68;
  uVar10 = local_70;
  auVar17 = FUN_14001a108(uVar6,uVar9,0xdad5f79dd25ac800,0xbfec);
  local_80 = auVar17._0_8_;
  local_78 = auVar17._8_2_;
  local_88 = 0x3fec;
  local_90 = 0xa2606c066344b000;
  FUN_14001ae18(&local_70,&local_90,&local_80);
  auVar17 = FUN_14001a108(uVar6,uVar9,local_70,(uint)local_68);
  local_80 = auVar17._0_8_;
  local_78 = auVar17._8_2_;
  local_88 = 0x3ff0;
  local_90 = 0xa13ad04d9e756000;
  FUN_14001ae18(&local_70,&local_90,&local_80);
  auVar17 = FUN_14001a108(uVar6,uVar9,local_70,(uint)local_68);
  local_80 = auVar17._0_8_;
  local_78 = auVar17._8_2_;
  local_88 = 0x3ff2;
  local_90 = 0xfab1210135adf000;
  FUN_14001ae18(&local_70,&local_90,&local_80);
  auVar17 = FUN_14001a108(uVar6,uVar9,local_70,(uint)local_68);
  local_80 = auVar17._0_8_;
  local_78 = auVar17._8_2_;
  local_88 = 0x3ff5;
  local_90 = 0xbed1aa551fcb5800;
  FUN_14001ae18(&local_70,&local_90,&local_80);
  auVar17 = FUN_14001a108(uVar6,uVar9,local_70,(uint)local_68);
  local_80 = auVar17._0_8_;
  local_78 = auVar17._8_2_;
  local_88 = 0x3ff8;
  local_90 = 0x91371aae0bb09000;
  FUN_14001ae18(&local_70,&local_90,&local_80);
  auVar17 = FUN_14001a108(uVar6,uVar9,local_70,(uint)local_68);
  local_80 = auVar17._0_8_;
  local_78 = auVar17._8_2_;
  local_88 = 0x3ffa;
  local_90 = 0xdd0dd0dd0dc13ba2;
  FUN_14001ae18(&local_70,&local_90,&local_80);
  auVar17 = FUN_14001a108(uVar12,uVar8,local_70,(uint)local_68);
  auVar18 = FUN_14001a108(uVar12,uVar8,uVar14,uVar7);
  local_78 = auVar17._8_2_;
  local_90 = uVar10;
  local_88 = uVar1;
  local_80 = auVar17._0_8_;
  FUN_14001ae18(&local_70,&local_90,&local_80);
  auVar17 = FUN_14001a108(auVar18._0_8_,auVar18._8_4_,local_70,(uint)local_68);
  local_90 = auVar17._0_8_;
  local_88 = auVar17._8_2_;
  local_80 = local_d0;
  local_78 = uVar15;
  FUN_14001ae18(&local_70,&local_90,&local_80);
  auVar17 = FUN_14001a108(uVar12,uVar8,local_70,(uint)local_68);
  local_80 = auVar17._0_8_;
  local_78 = auVar17._8_2_;
  local_90 = local_d0;
  local_88 = uVar15;
  FUN_14001ae18(&local_70,&local_90,&local_80);
  uVar15 = local_68;
  uVar10 = local_70;
  auVar17 = FUN_14001a108(0xaaaaaaaaaaaaaaa5,0x3ffd,auVar18._0_8_,auVar18._8_4_);
  local_80 = auVar17._0_8_;
  local_78 = auVar17._8_2_;
  local_90 = uVar10;
  local_88 = uVar15;
  FUN_14001ae18(&local_70,&local_90,&local_80);
  uVar1 = local_68;
  uVar10 = local_70;
  uVar15 = (ushort)uVar16;
  local_80 = local_70;
  local_78 = local_68;
  local_90 = uVar14;
  local_88 = uVar15;
  FUN_14001ae18(&local_70,&local_90,&local_80);
  uVar5 = local_68;
  uVar12 = local_70;
  uVar16 = (uint)local_68;
  if (bVar3) {
    uVar7 = param_4 * -2 + 1;
    uVar16 = -uVar7;
    if (-1 < (int)uVar7) {
      uVar16 = uVar7;
    }
    sVar13 = 0x3fff;
    if (param_4 != 0) {
      sVar13 = -0x4001;
    }
    sVar13 = sVar13 + (short)(uVar16 >> 1);
    auVar17 = FUN_14001a108(local_70,(uint)local_68,local_70,(uint)local_68);
    local_88 = uVar5;
    local_90 = uVar12;
    local_80 = 0x8000000000000000;
    local_78 = sVar13;
    FUN_14001ae18(&local_70,&local_90,&local_80);
    auVar17 = FUN_14001919c(auVar17._0_8_,auVar17._8_8_,local_70,(uint)local_68);
    local_80 = auVar17._0_8_;
    local_78 = auVar17._8_2_ ^ 0x8000;
    local_90 = uVar10;
    local_88 = uVar1;
    FUN_14001ae18(&local_70,&local_90,&local_80);
    local_80 = local_70;
    local_78 = local_68;
    local_90 = uVar14;
    local_88 = uVar15;
    FUN_14001ae18(&local_70,&local_90,&local_80);
    auVar17 = FUN_14001a108(0x8000000000000000,0x4000,local_70,(uint)local_68);
    local_80 = auVar17._0_8_;
    local_78 = auVar17._8_2_ ^ 0x8000;
    local_90 = 0x8000000000000000;
    local_88 = sVar13;
    FUN_14001ae18(&local_70,&local_90,&local_80);
    if (bVar2) {
      local_b0 = local_70;
      puVar11 = &local_b0;
      uStack_a8 = local_68 ^ 0x8000;
    }
    else {
      local_a0 = local_70;
      uStack_98 = (ulonglong)local_68;
      puVar11 = &local_a0;
    }
    uVar14 = *puVar11;
    param_1[1] = puVar11[1];
    *param_1 = uVar14;
  }
  else if (param_4 == 0) {
    *param_1 = local_70;
    param_1[1] = (ulonglong)local_68;
  }
  else {
    local_90 = local_70;
    local_88 = local_68;
    local_80 = 0x8000000000000000;
    local_78 = 0x401f;
    FUN_14001ae18(&local_70,&local_90,&local_80);
    local_80 = 0x8000000000000000;
    local_90 = local_70;
    local_88 = local_68;
    local_78 = 0xc01f;
    FUN_14001ae18(&local_70,&local_90,&local_80);
    uVar5 = local_68;
    uVar6 = local_70;
    local_78 = uVar15 ^ 0x8000;
    local_90 = local_70;
    local_88 = local_68;
    local_80 = uVar14;
    FUN_14001ae18(&local_70,&local_90,&local_80);
    local_90 = uVar10;
    local_78 = local_68 ^ 0x8000;
    local_88 = uVar1;
    local_80 = local_70;
    FUN_14001ae18(&local_70,&local_90,&local_80);
    uVar15 = local_68;
    uVar14 = local_70;
    auVar17 = FUN_14001919c(0x8000000000000000,0xbfff,uVar12,uVar16);
    local_80 = 0x8000000000000000;
    local_88 = auVar17._8_2_;
    local_78 = 0x401f;
    local_90 = auVar17._0_8_;
    FUN_14001ae18(&local_70,&local_90,&local_80);
    local_80 = 0x8000000000000000;
    local_90 = local_70;
    local_88 = local_68;
    local_78 = 0xc01f;
    FUN_14001ae18(&local_70,&local_90,&local_80);
    uVar1 = local_68;
    uVar10 = local_70;
    auVar18 = FUN_14001a108(local_70,(uint)local_68,uVar6,(uint)uVar5);
    local_80 = auVar18._0_8_;
    local_78 = auVar18._8_2_;
    local_90 = 0x8000000000000000;
    local_88 = 0x3fff;
    FUN_14001ae18(&local_70,&local_90,&local_80);
    uVar5 = local_68;
    uVar12 = local_70;
    auVar18 = FUN_14001a108(uVar10,(uint)uVar1,uVar14,(uint)uVar15);
    local_80 = auVar18._0_8_;
    local_78 = auVar18._8_2_;
    local_90 = uVar12;
    local_88 = uVar5;
    FUN_14001ae18(&local_70,&local_90,&local_80);
    auVar17 = FUN_14001a108(auVar17._0_8_,auVar17._8_4_,local_70,(uint)local_68);
    local_80 = auVar17._0_8_;
    local_78 = auVar17._8_2_;
    local_90 = uVar10;
    local_88 = uVar1;
    FUN_14001ae18(&local_70,&local_90,&local_80);
    *param_1 = local_70;
    param_1[1] = (ulonglong)local_68;
  }
  return;
}

