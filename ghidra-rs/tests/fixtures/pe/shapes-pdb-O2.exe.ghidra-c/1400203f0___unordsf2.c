
long64 __cdecl __unordsf2(float param_1,float param_2)

{
  undefined4 in_ECX;
  int iVar1;
  undefined1 auVar2 [16];
  
  auVar2._0_4_ = -(uint)(-0x800000 < (int)((uint)param_2 | 0x80000000));
  auVar2._4_4_ = -(uint)(-0x800000 < (int)((uint)param_2 | 0x80000000));
  auVar2._8_4_ = -(uint)(-0x800000 < (int)((uint)param_1 | 0x80000000));
  auVar2._12_4_ = -(uint)(-0x800000 < (int)((uint)param_1 | 0x80000000));
  iVar1 = movmskpd(in_ECX,auVar2);
  return (ulonglong)(iVar1 != 0);
}

