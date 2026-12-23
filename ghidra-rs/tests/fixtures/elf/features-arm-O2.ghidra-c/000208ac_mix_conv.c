
undefined4
mix_conv(float param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4,undefined4 param_5)

{
  undefined4 extraout_r0;
  undefined4 extraout_r1;
  uint in_fpscr;
  double in_d1;
  double dVar1;
  double dVar2;
  
  dVar1 = (double)VectorUnsignedToFloat(param_3,(byte)(in_fpscr >> 0x16) & 3);
  dVar2 = (double)VectorSignedToFloat(param_2,(byte)(in_fpscr >> 0x16) & 3);
  __aeabi_l2d(CONCAT44(param_5,param_4));
  return SUB84((dVar2 + dVar1 + (double)CONCAT44(extraout_r1,extraout_r0) + (double)param_1) -
               (double)(float)in_d1,0);
}

