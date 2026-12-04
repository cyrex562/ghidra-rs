
bool FUN_14002caf0(uint param_1,uint param_2)

{
  undefined4 in_ECX;
  int iVar1;
  undefined1 auVar2 [16];
  
  auVar2._0_4_ = -(uint)(-0x800000 < (int)(param_2 | 0x80000000));
  auVar2._4_4_ = -(uint)(-0x800000 < (int)(param_2 | 0x80000000));
  auVar2._8_4_ = -(uint)(-0x800000 < (int)(param_1 | 0x80000000));
  auVar2._12_4_ = -(uint)(-0x800000 < (int)(param_1 | 0x80000000));
  iVar1 = movmskpd(in_ECX,auVar2);
  return iVar1 != 0;
}

