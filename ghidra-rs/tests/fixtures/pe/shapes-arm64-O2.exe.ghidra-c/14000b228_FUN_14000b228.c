
void FUN_14000b228(undefined1 (*param_1) [16],ulonglong param_2,ulonglong param_3,ulonglong param_4,
                  ulonglong param_5,int param_6)

{
  undefined8 *puVar1;
  int iVar2;
  uint uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  undefined8 uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  uint local_a4;
  ulonglong local_98;
  undefined8 auStack_80 [2];
  undefined8 local_70 [2];
  
  auVar11._8_8_ = param_3;
  auVar11._0_8_ = param_2;
  iVar2 = FUN_14001c160(param_2,param_3 & 0x7fffffffffffffff,0x88b97785729b280f,0x3ffe594317acc4ef);
  if (iVar2 < 0) {
    local_a4 = 0;
    local_98 = param_4;
  }
  else {
    uVar3 = FUN_14001c208(param_2,param_3,0,0);
    local_a4 = uVar3 >> 0x1f;
    uVar4 = param_5 ^ 0x8000000000000000;
    uVar5 = param_3 ^ 0x8000000000000000;
    if (-1 < (int)uVar3) {
      uVar4 = param_5;
      uVar5 = param_3;
    }
    auVar11 = FUN_14001b110(0x8469898cc51701b8,0x3ffe921fb54442d1,param_2,uVar5);
    auVar12 = FUN_14001b110(0xa67cc74020bbea60,0x3f8bcd129024e088,param_4,uVar4);
    auVar11 = FUN_14001c008(auVar11._0_8_,auVar11._8_8_,auVar12._0_8_,auVar12._8_8_);
    local_98 = 0;
    param_5 = 0;
  }
  uVar10 = auVar11._8_8_;
  uVar9 = auVar11._0_8_;
  auVar11 = FUN_14001a698(uVar9,uVar10,uVar9,uVar10);
  uVar6 = auVar11._8_8_;
  uVar4 = auVar11._0_8_;
  auVar11 = FUN_14001a698(uVar4,uVar6,uVar4,uVar6);
  uVar7 = auVar11._8_8_;
  uVar5 = auVar11._0_8_;
  auVar11 = FUN_14001a698(uVar5,uVar7,0xa000000000000000,0x3fde47edbdba6f43);
  auVar11 = FUN_14001c008(0x4000000000000000,0x3fe1a92fc98c2955,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001a698(uVar5,uVar7,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001c008(0xa000000000000000,0x3fe294c0668da786,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001a698(uVar5,uVar7,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001c008(0x2000000000000000,0x3fe2dc6c702a0526,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001a698(uVar5,uVar7,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001c008(0x9000000000000000,0x3fe49baa1b122321,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001a698(uVar5,uVar7,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001c008(0x9a520f98f50081fc,0x3fe72f3190f4718a,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001a698(uVar5,uVar7,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001c008(0xe0bdd701057dfe3,0x3fe9cd2a5a292b18,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001a698(uVar5,uVar7,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001c008(0x13df38d0fbc00267,0x3fec5ef2daf21d11,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001a698(uVar5,uVar7,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001c008(0xc81be49eff7afd50,0x3fef0b132d39f055,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001a698(uVar5,uVar7,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001c008(0xed942dfdc518d6c,0x3ff1967e18afcb18,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001a698(uVar5,uVar7,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001c008(0x477dfcf726649efe,0x3ff4355824803674,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001a698(uVar5,uVar7,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001c008(0xfb5fed8e84e27b37,0x3ff6d6d3d0e157dd,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001a698(uVar5,uVar7,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001c008(0x9f32d6bbe09d8bcd,0x3ff9664f4882c10f,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001a698(uVar5,uVar7,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001c008(0x1111111111111eb5,0x3ffc111111111111,auVar11._0_8_,auVar11._8_8_);
  auVar12 = FUN_14001a698(uVar5,uVar7,0x9000000000000000,0xbfe051106cbc779a);
  auVar12 = FUN_14001c008(0x8000000000000000,0xbfe22e763b884526,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001a698(uVar5,uVar7,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001c008(0x6000000000000000,0xbfe19ecef3569ebb,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001a698(uVar5,uVar7,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001c008(0x9000000000000000,0x3fe307385dfb2452,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001a698(uVar5,uVar7,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001c008(0x8000000000000000,0x3fe5e8a759297793,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001a698(uVar5,uVar7,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001c008(0xc01a31d0a6f7d518,0x3fe875c7357d0298,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001a698(uVar5,uVar7,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001c008(0x4988cdaa04c96626,0x3feb1c77d6eac023,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001a698(uVar5,uVar7,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001c008(0xbfa2fbc1059d90b6,0x3fedb0f72d33eff7,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001a698(uVar5,uVar7,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001c008(0x5bc7e2aa79b9f2cd,0x3ff0497d8eea21e9,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001a698(uVar5,uVar7,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001c008(0x6e0aceb716f614c2,0x3ff2f57d7734d165,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001a698(uVar5,uVar7,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001c008(0x2b5fce9ee7c2c92e,0x3ff57da36452b75e,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001a698(uVar5,uVar7,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001c008(0xc8f5b4f5762322ee,0x3ff8226e355e6c23,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001a698(uVar5,uVar7,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001c008(0xba1ba1ba1b694cd6,0x3ffaba1ba1ba1ba1,auVar12._0_8_,auVar12._8_8_);
  auVar12 = FUN_14001a698(uVar4,uVar6,auVar12._0_8_,auVar12._8_8_);
  auVar13 = FUN_14001a698(uVar4,uVar6,uVar9,uVar10);
  auVar11 = FUN_14001c008(auVar11._0_8_,auVar11._8_8_,auVar12._0_8_,auVar12._8_8_);
  auVar11 = FUN_14001a698(auVar13._0_8_,auVar13._8_8_,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001c008(auVar11._0_8_,auVar11._8_8_,local_98,param_5);
  auVar11 = FUN_14001a698(uVar4,uVar6,auVar11._0_8_,auVar11._8_8_);
  auVar11 = FUN_14001c008(local_98,param_5,auVar11._0_8_,auVar11._8_8_);
  auVar12 = FUN_14001a698(0x5555555555555553,0x3ffd555555555555,auVar13._0_8_,auVar13._8_8_);
  auVar11 = FUN_14001c008(auVar11._0_8_,auVar11._8_8_,auVar12._0_8_,auVar12._8_8_);
  uVar8 = auVar11._8_8_;
  uVar4 = auVar11._0_8_;
  auVar11 = FUN_14001c008(uVar9,uVar10,uVar4,uVar8);
  uVar6 = auVar11._8_8_;
  uVar5 = auVar11._0_8_;
  if (iVar2 < 0) {
    if (param_6 == 0) {
      *param_1 = auVar11;
    }
    else {
      auVar11 = FUN_14001c008(uVar5,uVar6,0,0x401f000000000000);
      auVar11 = FUN_14001b110(auVar11._0_8_,auVar11._8_8_,0,0x401f000000000000);
      auVar12 = FUN_14001b110(auVar11._0_8_,auVar11._8_8_,uVar9,uVar10);
      auVar12 = FUN_14001b110(uVar4,uVar8,auVar12._0_8_,auVar12._8_8_);
      auVar13 = FUN_140019514(0,0xbfff000000000000,uVar5,uVar6);
      auVar14 = FUN_14001c008(auVar13._0_8_,auVar13._8_8_,0,0x401f000000000000);
      auVar14 = FUN_14001b110(auVar14._0_8_,auVar14._8_8_,0,0x401f000000000000);
      uVar5 = auVar14._8_8_;
      uVar4 = auVar14._0_8_;
      auVar11 = FUN_14001a698(uVar4,uVar5,auVar11._0_8_,auVar11._8_8_);
      auVar11 = FUN_14001c008(0,0x3fff000000000000,auVar11._0_8_,auVar11._8_8_);
      auVar12 = FUN_14001a698(uVar4,uVar5,auVar12._0_8_,auVar12._8_8_);
      auVar11 = FUN_14001c008(auVar11._0_8_,auVar11._8_8_,auVar12._0_8_,auVar12._8_8_);
      auVar11 = FUN_14001a698(auVar13._0_8_,auVar13._8_8_,auVar11._0_8_,auVar11._8_8_);
      auVar11 = FUN_14001c008(uVar4,uVar5,auVar11._0_8_,auVar11._8_8_);
      *param_1 = auVar11;
    }
  }
  else {
    auVar11 = FUN_14001e058(param_6 * -2 + 1);
    auVar12 = FUN_14001a698(uVar5,uVar6,uVar5,uVar6);
    auVar13 = FUN_14001c008(uVar5,uVar6,auVar11._0_8_,auVar11._8_8_);
    auVar12 = FUN_140019514(auVar12._0_8_,auVar12._8_8_,auVar13._0_8_,auVar13._8_8_);
    auVar12 = FUN_14001b110(uVar4,uVar8,auVar12._0_8_,auVar12._8_8_);
    auVar12 = FUN_14001c008(uVar9,uVar10,auVar12._0_8_,auVar12._8_8_);
    auVar12 = FUN_14001a698(0,0x4000000000000000,auVar12._0_8_,auVar12._8_8_);
    auVar11 = FUN_14001b110(auVar11._0_8_,auVar11._8_8_,auVar12._0_8_,auVar12._8_8_);
    uVar4 = auVar11._8_8_ ^ 0x8000000000000000;
    puVar1 = auStack_80;
    if (local_a4 == 0) {
      uVar4 = auVar11._8_8_;
      puVar1 = local_70;
    }
    *puVar1 = auVar11._0_8_;
    puVar1[1] = uVar4;
    uVar8 = *puVar1;
    *(undefined8 *)(*param_1 + 8) = puVar1[1];
    *(undefined8 *)*param_1 = uVar8;
  }
  return;
}

