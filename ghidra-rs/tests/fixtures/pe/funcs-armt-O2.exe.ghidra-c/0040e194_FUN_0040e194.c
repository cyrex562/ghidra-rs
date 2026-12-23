
undefined4 FUN_0040e194(uint param_1)

{
  float extraout_r0;
  float extraout_r0_00;
  undefined4 extraout_r0_01;
  int iVar1;
  uint in_fpscr;
  float fVar2;
  
  fVar2 = (float)FUN_00429410(param_1);
  if ((int)extraout_r0 < 0x800000) {
    FUN_00429410((uint)fVar2);
    in_fpscr = in_fpscr & 0xfffffff;
    if (extraout_r0_00 == 0.0) {
      fVar2 = -1.0;
      goto LAB_0040e2b6;
    }
    if ((int)extraout_r0 < 0) {
      fVar2 = extraout_r0 - extraout_r0;
      goto LAB_0040e2b6;
    }
    iVar1 = -0x98;
    fVar2 = extraout_r0 * 33554432.0;
  }
  else {
    if ((0xfe < (uint)extraout_r0 >> 0x17) || (extraout_r0 == 1.0)) goto LAB_0040e2b6;
    iVar1 = -0x7f;
    fVar2 = extraout_r0;
  }
  fVar2 = (float)VectorSignedToFloat(iVar1 + ((int)fVar2 + 0x4afb0dU >> 0x17),
                                     (byte)(in_fpscr >> 0x16) & 3);
LAB_0040e2b6:
  FUN_00428868((uint)fVar2);
  return extraout_r0_01;
}

