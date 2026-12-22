
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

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
  undefined8 in_vs0;
  long lVar13;
  undefined8 in_vs2;
  
                    /* local function entry for global function catalog_total at {@address 01011f00}
                        */
  lVar13 = (long)_DAT_0103060c;
  auVar1._8_8_ = lVar13;
  auVar1._0_8_ = in_vs0;
  auVar2._8_8_ = lVar13;
  auVar2._0_8_ = in_vs0;
  xscvsxddpOp(auVar1,auVar2);
  auVar3._8_8_ = lVar13;
  auVar3._0_8_ = in_vs0;
  auVar10._8_8_ = _DAT_01030610;
  auVar10._0_8_ = in_vs2;
  xsmaddadpOp(auVar3,auVar10,(undefined1  [16])0x0);
  lVar13 = (long)_DAT_01030624;
  auVar4._8_8_ = lVar13;
  auVar4._0_8_ = in_vs0;
  auVar5._8_8_ = lVar13;
  auVar5._0_8_ = in_vs0;
  xscvsxddpOp(auVar4,auVar5);
  auVar6._8_8_ = lVar13;
  auVar6._0_8_ = in_vs0;
  auVar11._8_8_ = _DAT_01030628;
  auVar11._0_8_ = in_vs2;
  xsmaddadpOp(auVar6,auVar11,(undefined1  [16])0x0);
  lVar13 = (long)_DAT_0103063c;
  auVar7._8_8_ = lVar13;
  auVar7._0_8_ = in_vs0;
  auVar8._8_8_ = lVar13;
  auVar8._0_8_ = in_vs0;
  xscvsxddpOp(auVar7,auVar8);
  auVar9._8_8_ = lVar13;
  auVar9._0_8_ = in_vs0;
  auVar12._8_8_ = _DAT_01030640;
  auVar12._0_8_ = in_vs2;
  xsmaddadpOp(auVar9,auVar12,(undefined1  [16])0x0);
  return 0;
}

