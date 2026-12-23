
void FUN_180015654(undefined1 (*param_1) [16],ulonglong *param_2)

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
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  ulonglong local_90;
  ulonglong uStack_88;
  undefined1 local_80 [16];
  
  uVar7 = *param_2;
  uVar8 = param_2[1];
  if (((uVar8 ^ 0xffffffffffffffff) & 0x7fff000000000000) == 0) {
    iVar5 = FUN_18001bff8(uVar7,uVar8,uVar7,uVar8);
    if (iVar5 == 0) {
      puVar2 = &DAT_180026668;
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
    iVar5 = FUN_18001bf50(uVar7,uVar8 & 0x7fffffffffffffff,0,0x400c770000000000);
    if (iVar5 < 1) {
      iVar5 = FUN_18001bff8(uVar7,uVar8 & 0x7fffffffffffffff,0,0x3f8d000000000000);
      if (iVar5 < 0) {
        auVar12 = FUN_18001bdf8(0,0x3fff000000000000,uVar7,uVar8);
        *param_1 = auVar12;
        return;
      }
      auVar12 = FUN_18001a488(uVar7,uVar8,0xe1777d0ffda0d23a,0x400571547652b82f);
      auVar12 = FUN_18000ef70(auVar12._0_8_,auVar12._8_8_);
      uVar8 = auVar12._8_8_;
      uVar7 = auVar12._0_8_;
      uVar6 = FUN_180020a98(uVar7,uVar8);
      auVar12 = FUN_18001a488(uVar7,uVar8,0xf35793c767300000,0x3ff862e42fefa39e);
      auVar13 = FUN_18001af00(*param_2,param_2[1],auVar12._0_8_,auVar12._8_8_);
      auVar14 = FUN_18001a488(uVar7,uVar8,0x93394c5b16c5068c,0xbf92f97b57a079a1);
      auVar12 = FUN_18001bdf8(auVar13._0_8_,auVar13._8_8_,auVar14._0_8_,auVar14._8_8_);
      uVar9 = auVar12._8_8_;
      uVar7 = auVar12._0_8_;
      auVar12 = FUN_180021f98(uVar7,uVar9);
      dVar11 = auVar12._0_8_;
      auVar12 = FUN_18001a488(uVar7,uVar9,uVar7,uVar9);
      uVar10 = auVar12._8_8_;
      uVar8 = auVar12._0_8_;
      auVar12 = FUN_18001a488(uVar7,uVar9,0xa01b002f1c7709dc,0x3ff2a01a01a01a01);
      auVar12 = FUN_18001bdf8(0x6c17884f18399451,0x3ff56c16c16c16c1,auVar12._0_8_,auVar12._8_8_);
      auVar15 = FUN_18001a488(uVar7,uVar9,0x111111110f813d2c,0x3ff8111111111111);
      auVar15 = FUN_18001bdf8(0x5555555553d71c43,0x3ffa555555555555,auVar15._0_8_,auVar15._8_8_);
      auVar16 = FUN_18001a488(uVar7,uVar9,0x5555555555555558,0x3ffc555555555555);
      auVar16 = FUN_18001bdf8(1,0x3ffe000000000000,auVar16._0_8_,auVar16._8_8_);
      auVar17 = FUN_1800229ec((ulonglong)
                              (dVar11 * 2.7557319223981314e-06 + 2.4801587301583375e-05 +
                              dVar11 * dVar11 *
                              (dVar11 * 2.505212251285768e-08 + 2.7557334529014434e-07)));
      auVar17 = FUN_18001a488(uVar8,uVar10,auVar17._0_8_,auVar17._8_8_);
      auVar12 = FUN_18001bdf8(auVar12._0_8_,auVar12._8_8_,auVar17._0_8_,auVar17._8_8_);
      auVar12 = FUN_18001a488(uVar8,uVar10,auVar12._0_8_,auVar12._8_8_);
      auVar12 = FUN_18001bdf8(auVar15._0_8_,auVar15._8_8_,auVar12._0_8_,auVar12._8_8_);
      auVar12 = FUN_18001a488(uVar8,uVar10,auVar12._0_8_,auVar12._8_8_);
      auVar12 = FUN_18001bdf8(auVar16._0_8_,auVar16._8_8_,auVar12._0_8_,auVar12._8_8_);
      auVar12 = FUN_18001a488(uVar8,uVar10,auVar12._0_8_,auVar12._8_8_);
      auVar12 = FUN_18001bdf8(auVar14._0_8_,auVar14._8_8_,auVar12._0_8_,auVar12._8_8_);
      auVar12 = FUN_18001bdf8(auVar13._0_8_,auVar13._8_8_,auVar12._0_8_,auVar12._8_8_);
      lVar1 = (ulonglong)(uVar6 & 0x3f) * 0x20;
      uVar7 = *(ulonglong *)(&DAT_18002b9b8 + lVar1);
      uVar3 = *(undefined8 *)(&DAT_18002b9c0 + lVar1);
      uVar8 = *(ulonglong *)(&DAT_18002b9c8 + lVar1);
      uVar4 = *(undefined8 *)(&DAT_18002b9d0 + lVar1);
      auVar13 = FUN_18001bdf8(uVar7,uVar3,uVar8,uVar4);
      auVar12 = FUN_18001a488(auVar13._0_8_,auVar13._8_8_,auVar12._0_8_,auVar12._8_8_);
      auVar12 = FUN_18001bdf8(uVar8,uVar4,auVar12._0_8_,auVar12._8_8_);
      local_80 = FUN_18001bdf8(uVar7,uVar3,auVar12._0_8_,auVar12._8_8_);
      FUN_18000a1b4(&local_90,(ulonglong *)local_80,(ulonglong)(uint)((int)uVar6 >> 6));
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

