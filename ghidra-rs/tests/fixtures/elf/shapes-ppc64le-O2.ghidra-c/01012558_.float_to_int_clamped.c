
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

long _float_to_int_clamped(void)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  int iVar4;
  byte in_cr0;
  undefined8 in_vs0;
  int iVar5;
  undefined4 uVar6;
  undefined1 in_vs1 [16];
  
                    /* local function entry for global function float_to_int_clamped at
                       {@address 01012550} */
  auVar1._8_4_ = SUB84((double)_DAT_00ff8298,0);
  auVar1._0_8_ = in_vs0;
  auVar1._12_4_ = (int)((ulong)(double)_DAT_00ff8298 >> 0x20);
  xscmpudpOp(in_cr0,in_vs1,auVar1);
  iVar4 = 1000;
  if (!(bool)(in_cr0 >> 2 & 1)) {
    iVar5 = SUB84((double)_DAT_00ff829c,0);
    uVar6 = (undefined4)((ulong)(double)_DAT_00ff829c >> 0x20);
    auVar2._8_4_ = iVar5;
    auVar2._0_8_ = in_vs0;
    auVar2._12_4_ = uVar6;
    xscmpudpOp(in_cr0,in_vs1,auVar2);
    iVar4 = -1000;
    if (!(bool)(in_cr0 >> 3 & 1)) {
      auVar3._8_4_ = iVar5;
      auVar3._0_8_ = in_vs0;
      auVar3._12_4_ = uVar6;
      xscvdpsxwsOp(in_vs1,auVar3);
      iVar4 = iVar5;
    }
  }
  return (long)iVar4;
}

