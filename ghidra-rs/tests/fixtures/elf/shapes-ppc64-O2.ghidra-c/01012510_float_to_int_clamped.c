
long float_to_int_clamped(void)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  int iVar4;
  byte in_cr0;
  undefined8 in_vs0;
  undefined1 in_vs1 [16];
  
  iVar4 = 1000;
  auVar1._0_8_ = 0x408f400000000000;
  auVar1._8_8_ = in_vs0;
  xscmpudpOp(in_cr0,in_vs1,auVar1);
  if (!(bool)(in_cr0 >> 2 & 1)) {
    iVar4 = -1000;
    auVar2._0_8_ = 0xc08f400000000000;
    auVar2._8_8_ = in_vs0;
    xscmpudpOp(in_cr0,in_vs1,auVar2);
    if (!(bool)(in_cr0 >> 3 & 1)) {
      auVar3._0_8_ = 0xc08f400000000000;
      auVar3._8_8_ = in_vs0;
      xscvdpsxwsOp(in_vs1,auVar3);
      iVar4 = 0;
    }
  }
  return (long)iVar4;
}

