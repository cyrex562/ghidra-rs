
undefined4 FUN_1000e764(uint param_1)

{
  float extraout_r0;
  float extraout_r0_00;
  undefined4 extraout_r0_01;
  int iVar1;
  uint in_fpscr;
  float fVar2;
  
  fVar2 = (float)FUN_100299e0(param_1);
  if ((int)extraout_r0 < 0x800000) {
    FUN_100299e0((uint)fVar2);
    in_fpscr = in_fpscr & 0xfffffff;
    if (extraout_r0_00 == 0.0) {
      fVar2 = -1.0;
      goto LAB_1000e886;
    }
    if ((int)extraout_r0 < 0) {
      fVar2 = extraout_r0 - extraout_r0;
      goto LAB_1000e886;
    }
    iVar1 = -0x98;
    fVar2 = extraout_r0 * 33554432.0;
  }
  else {
    if ((0xfe < (uint)extraout_r0 >> 0x17) || (extraout_r0 == 1.0)) goto LAB_1000e886;
    iVar1 = -0x7f;
    fVar2 = extraout_r0;
  }
  fVar2 = (float)VectorSignedToFloat(iVar1 + ((int)fVar2 + 0x4afb0dU >> 0x17),
                                     (byte)(in_fpscr >> 0x16) & 3);
LAB_1000e886:
  FUN_10028e38((uint)fVar2);
  return extraout_r0_01;
}

