
void poly(undefined8 param_1)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined8 in_f0;
  undefined8 in_vs0;
  undefined8 in_vs1;
  undefined1 in_vs2 [16];
  undefined1 in_vs3 [16];
  
  auVar1 = ZEXT416(3);
  auVar2 = ZEXT416(2);
  auVar3._0_8_ = in_f0;
  auVar3._8_8_ = in_vs0;
  xvcvsxwdpOp(auVar1 | auVar1 << 0x20 | auVar1 << 0x40 | auVar1 << 0x60,auVar3);
  xvcvsxwdpOp(auVar2 | auVar2 << 0x20 | auVar2 << 0x40 | auVar2 << 0x60,in_vs2);
  auVar1 = ZEXT416(0xffffffff);
  xvcvsxwdpOp(auVar1 | auVar1 << 0x20 | auVar1 << 0x40 | auVar1 << 0x60,in_vs3);
  auVar1 = ZEXT416(4);
  auVar2._0_8_ = in_f0;
  auVar2._8_8_ = in_vs0;
  auVar5._0_8_ = param_1;
  auVar5._8_8_ = in_vs1;
  xsmaddadpOp(auVar5,auVar2,in_vs2);
  auVar4._0_8_ = in_f0;
  auVar4._8_8_ = in_vs0;
  xvcvsxwdpOp(auVar1 | auVar1 << 0x20 | auVar1 << 0x40 | auVar1 << 0x60,auVar4);
  auVar6._0_8_ = param_1;
  auVar6._8_8_ = in_vs1;
  xsmaddadpOp(in_vs2,auVar6,in_vs3);
  auVar1._0_8_ = in_f0;
  auVar1._8_8_ = in_vs0;
  auVar7._0_8_ = param_1;
  auVar7._8_8_ = in_vs1;
  xsmaddadpOp(in_vs3,auVar7,auVar1);
  return;
}

