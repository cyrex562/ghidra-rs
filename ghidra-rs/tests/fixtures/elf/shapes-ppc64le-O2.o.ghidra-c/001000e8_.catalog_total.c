
undefined8 _catalog_total(void)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  long unaff_r2;
  undefined8 in_vs0;
  long lVar13;
  undefined8 in_vs2;
  
                    /* local function entry for global function catalog_total at {@address 001000e0}
                        */
  lVar13 = (long)*(int *)(unaff_r2 + 0xc);
  auVar1._8_8_ = lVar13;
  auVar1._0_8_ = in_vs0;
  auVar2._8_8_ = lVar13;
  auVar2._0_8_ = in_vs0;
  xscvsxddpOp(auVar1,auVar2);
  auVar3._8_8_ = lVar13;
  auVar3._0_8_ = in_vs0;
  auVar10._8_8_ = *(undefined8 *)(unaff_r2 + 0x10);
  auVar10._0_8_ = in_vs2;
  xsmaddadpOp(auVar3,auVar10,(undefined1  [16])0x0);
  lVar13 = (long)*(int *)(unaff_r2 + 0x24);
  auVar4._8_8_ = lVar13;
  auVar4._0_8_ = in_vs0;
  auVar5._8_8_ = lVar13;
  auVar5._0_8_ = in_vs0;
  xscvsxddpOp(auVar4,auVar5);
  auVar6._8_8_ = lVar13;
  auVar6._0_8_ = in_vs0;
  auVar11._8_8_ = *(undefined8 *)(unaff_r2 + 0x28);
  auVar11._0_8_ = in_vs2;
  xsmaddadpOp(auVar6,auVar11,(undefined1  [16])0x0);
  lVar13 = (long)*(int *)(unaff_r2 + 0x3c);
  auVar7._8_8_ = lVar13;
  auVar7._0_8_ = in_vs0;
  auVar8._8_8_ = lVar13;
  auVar8._0_8_ = in_vs0;
  xscvsxddpOp(auVar7,auVar8);
  auVar9._8_8_ = lVar13;
  auVar9._0_8_ = in_vs0;
  auVar12._8_8_ = *(undefined8 *)(unaff_r2 + 0x40);
  auVar12._0_8_ = in_vs2;
  xsmaddadpOp(auVar9,auVar12,(undefined1  [16])0x0);
  return 0;
}

