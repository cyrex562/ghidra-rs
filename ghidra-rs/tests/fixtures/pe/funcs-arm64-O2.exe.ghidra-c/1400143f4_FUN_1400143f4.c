
void FUN_1400143f4(undefined1 (*param_1) [16],ulonglong *param_2)

{
  longlong lVar1;
  ulonglong *puVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  int iVar5;
  uint uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  double dVar11;
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  ulonglong local_90;
  ulonglong uStack_88;
  undefined1 local_80 [16];
  
  uVar7 = *param_2;
  uVar8 = param_2[1];
  if (((uVar8 ^ 0xffffffffffffffff) & 0x7fff000000000000) == 0) {
    iVar5 = FUN_14001b898(uVar7,uVar8,uVar7,uVar8);
    if (iVar5 == 0) {
      puVar2 = &DAT_140026758;
      if (-1 < (longlong)uVar8) {
        puVar2 = param_2;
      }
      local_90 = *puVar2;
      uStack_88 = puVar2[1];
    }
    else {
      uStack_88 = 0x7fff800000000000;
      local_90 = 0;
    }
  }
  else {
    iVar5 = FUN_14001b7f0(uVar7,uVar8 & 0x7fffffffffffffff,0,0x400d09a000000000);
    if (iVar5 < 1) {
      iVar5 = FUN_14001b898(uVar7,uVar8 & 0x7fffffffffffffff,0xe1777d0ffda0d23a,0x3f8d71547652b82f);
      if (iVar5 < 0) {
        auVar12 = FUN_14001b698(0,0x3fff000000000000,uVar7,uVar8);
        *param_1 = auVar12;
        return;
      }
      auVar12 = FUN_140019d28(uVar7,uVar8,0,0x4005000000000000);
      auVar12 = FUN_14000e810(auVar12._0_8_,auVar12._8_8_);
      uVar8 = auVar12._8_8_;
      uVar7 = auVar12._0_8_;
      uVar6 = FUN_140020338(uVar7,uVar8);
      auVar12 = FUN_140019d28(uVar7,uVar8,0,0x3ff9000000000000);
      auVar12 = FUN_14001a7a0(*param_2,param_2[1],auVar12._0_8_,auVar12._8_8_);
      auVar13 = FUN_140019d28(uVar7,uVar8,0,0);
      auVar12 = FUN_14001b698(auVar12._0_8_,auVar12._8_8_,auVar13._0_8_,auVar13._8_8_);
      uVar9 = auVar12._8_8_;
      uVar7 = auVar12._0_8_;
      auVar12 = FUN_140021838(uVar7,uVar9);
      dVar11 = auVar12._0_8_;
      auVar12 = FUN_140019d28(uVar7,uVar9,uVar7,uVar9);
      uVar10 = auVar12._8_8_;
      uVar8 = auVar12._0_8_;
      auVar12 = FUN_140019d28(uVar7,uVar9,0x686ccf95d369c582,0x3feeffcbfc588b0c);
      auVar12 = FUN_14001b698(0x76f5c0688f025e23,0x3ff2430912f86c78,auVar12._0_8_,auVar12._8_8_);
      auVar13 = FUN_140019d28(uVar7,uVar9,0x110717f696ac539b,0x3ff55d87fe78a673);
      auVar13 = FUN_14001b698(0x729ccbbe084b8110,0x3ff83b2ab6fba4e7,auVar13._0_8_,auVar13._8_8_);
      auVar14 = FUN_140019d28(uVar7,uVar9,0xf8b33a762bb32bde,0x3ffac6b08d704a0b);
      auVar14 = FUN_14001b698(0xea86f16b06ec9740,0x3ffcebfbdff82c58,auVar14._0_8_,auVar14._8_8_);
      auVar15 = FUN_14002228c((ulonglong)
                              (dVar11 * 1.017808600923766e-07 + 1.321548679014168e-06 +
                              dVar11 * dVar11 *
                              (dVar11 * 4.445540987582123e-10 + 7.0549159308426e-09)));
      auVar15 = FUN_140019d28(uVar8,uVar10,auVar15._0_8_,auVar15._8_8_);
      auVar12 = FUN_14001b698(auVar12._0_8_,auVar12._8_8_,auVar15._0_8_,auVar15._8_8_);
      auVar12 = FUN_140019d28(uVar8,uVar10,auVar12._0_8_,auVar12._8_8_);
      auVar12 = FUN_14001b698(auVar13._0_8_,auVar13._8_8_,auVar12._0_8_,auVar12._8_8_);
      auVar12 = FUN_140019d28(uVar8,uVar10,auVar12._0_8_,auVar12._8_8_);
      auVar12 = FUN_14001b698(auVar14._0_8_,auVar14._8_8_,auVar12._0_8_,auVar12._8_8_);
      auVar12 = FUN_140019d28(uVar7,uVar9,auVar12._0_8_,auVar12._8_8_);
      auVar12 = FUN_14001b698(0xf35793c7673007e6,0x3ffe62e42fefa39e,auVar12._0_8_,auVar12._8_8_);
      auVar12 = FUN_140019d28(uVar7,uVar9,auVar12._0_8_,auVar12._8_8_);
      lVar1 = (ulonglong)(uVar6 & 0x3f) * 0x20;
      uVar7 = *(ulonglong *)(&DAT_14002baa8 + lVar1);
      uVar3 = *(undefined8 *)(&DAT_14002bab0 + lVar1);
      uVar8 = *(ulonglong *)(&DAT_14002bab8 + lVar1);
      uVar4 = *(undefined8 *)(&DAT_14002bac0 + lVar1);
      auVar13 = FUN_14001b698(uVar7,uVar3,uVar8,uVar4);
      auVar12 = FUN_140019d28(auVar13._0_8_,auVar13._8_8_,auVar12._0_8_,auVar12._8_8_);
      auVar12 = FUN_14001b698(uVar8,uVar4,auVar12._0_8_,auVar12._8_8_);
      local_80 = FUN_14001b698(uVar7,uVar3,auVar12._0_8_,auVar12._8_8_);
      FUN_140009a54(&local_90,(ulonglong *)local_80,(ulonglong)(uint)((int)uVar6 >> 6));
    }
    else {
      if ((longlong)uVar8 < 0) {
        *(undefined8 *)*param_1 = 0;
        *(undefined8 *)(*param_1 + 8) = 0;
        return;
      }
      uStack_88 = 0x7fff000000000000;
      local_90 = 0;
    }
  }
  *(ulonglong *)(*param_1 + 8) = uStack_88;
  *(ulonglong *)*param_1 = local_90;
  return;
}

