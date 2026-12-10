
undefined1  [16] mix_conv(float param_1,double param_2,int param_3,uint param_4,long param_5)

{
  undefined1 auVar1 [16];
  double dVar2;
  
  dVar2 = (double)NEON_ucvtf((ulong)param_4);
  auVar1._0_8_ = ((double)param_3 + dVar2 + (double)param_5 + (double)param_1) -
                 (double)(float)param_2;
  auVar1._8_8_ = 0;
  return auVar1;
}

