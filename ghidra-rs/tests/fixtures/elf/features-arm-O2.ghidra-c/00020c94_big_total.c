
undefined4
big_total(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4,double param_5
         ,double param_6,double param_7)

{
  undefined4 extraout_r0;
  undefined4 extraout_r1;
  uint in_fpscr;
  double dVar1;
  i64 in_stack_00000028;
  
  __aeabi_l2d(in_stack_00000028);
  dVar1 = (double)VectorSignedToFloat(param_1,(byte)(in_fpscr >> 0x16) & 3);
  return SUB84((double)CONCAT44(param_4,param_3) + 0.0 + param_5 + param_6 + param_7 +
               (double)CONCAT44(extraout_r1,extraout_r0) + dVar1,0);
}

