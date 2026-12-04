
bool FUN_14002f540(undefined4 param_1,uint param_2)

{
  int iVar1;
  uint in_XMM0_Da;
  undefined1 auVar2 [16];
  
  auVar2._0_4_ = -(uint)(-0x800000 < (int)(param_2 | 0x80000000));
  auVar2._4_4_ = -(uint)(-0x800000 < (int)(param_2 | 0x80000000));
  auVar2._8_4_ = -(uint)(-0x800000 < (int)(in_XMM0_Da | 0x80000000));
  auVar2._12_4_ = -(uint)(-0x800000 < (int)(in_XMM0_Da | 0x80000000));
  iVar1 = movmskpd(param_1,auVar2);
  return iVar1 != 0;
}

