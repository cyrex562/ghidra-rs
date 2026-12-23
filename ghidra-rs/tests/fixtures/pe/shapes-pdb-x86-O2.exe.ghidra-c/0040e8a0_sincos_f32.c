
undefined1 __cdecl sincos_f32(struct___f32__f32__ *param_1,float param_2)

{
  ulonglong uVar1;
  undefined1 uVar2;
  uint uVar3;
  float *in_ECX;
  float fVar4;
  float in_XMM0_Da;
  float fVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  float in_stack_ffffffe0;
  double *in_stack_ffffffe4;
  double local_18;
  
  fVar4 = ABS(in_XMM0_Da);
  if ((uint)fVar4 < 0x3f490fdb) {
    if ((uint)fVar4 < 0x39800000) {
      *in_ECX = in_XMM0_Da;
      in_ECX[1] = 1.0;
      return SUB41(in_XMM0_Da,0);
    }
    dVar7 = (double)in_XMM0_Da;
LAB_0040e9a9:
    dVar8 = dVar7 * dVar7;
    dVar6 = dVar8 * dVar8;
    fVar4 = (float)(dVar6 * dVar7 * dVar8 *
                    (dVar8 * 2.718311493989822e-06 + -0.00019839334836096632) +
                   dVar7 + (dVar8 * 0.008333329385889463 + -0.16666666641626524) * dVar7 * dVar8);
    fVar5 = (float)(dVar6 * dVar8 * (dVar8 * 2.439044879627741e-05 + -0.001388676377460993) +
                   dVar8 * -0.499999997251031 + 1.0 + dVar6 * 0.04166662332373906);
LAB_0040eb17:
    *(ulonglong *)in_ECX = CONCAT44(fVar5,fVar4);
    return SUB41(in_XMM0_Da,0);
  }
  if ((uint)fVar4 < 0x407b53d2) {
    dVar7 = (double)in_XMM0_Da;
    if (0x4016cbe3 < (uint)fVar4) {
      uVar3 = ~(uint)in_XMM0_Da;
      in_XMM0_Da = (float)-((int)uVar3 >> 0x1f);
      dVar7 = dVar7 + *(double *)(&DAT_00437bd8 + ((int)uVar3 >> 0x1f) * -8);
      dVar8 = dVar7 * dVar7;
      dVar6 = dVar8 * dVar8;
      uVar1 = CONCAT44((float)(dVar6 * dVar8 *
                               (dVar8 * 2.439044879627741e-05 + -0.001388676377460993) +
                              dVar8 * -0.499999997251031 + 1.0 + dVar6 * 0.04166662332373906),
                       (float)(dVar6 * dVar7 * dVar8 *
                               (dVar8 * 2.718311493989822e-06 + -0.00019839334836096632) +
                              dVar7 + (dVar8 * 0.008333329385889463 + -0.16666666641626524) *
                                      dVar7 * dVar8)) ^ 0x8000000080000000;
      fVar4 = (float)uVar1;
      fVar5 = (float)(uVar1 >> 0x20);
      goto LAB_0040eb17;
    }
    if (-1 < (int)in_XMM0_Da) {
      dVar7 = 1.5707963267948966 - dVar7;
      dVar6 = dVar7 * dVar7;
      dVar8 = dVar6 * dVar6;
      fVar4 = (float)(dVar6 * dVar8 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993) +
                     dVar6 * -0.499999997251031 + 1.0 + dVar8 * 0.04166662332373906);
      fVar5 = (float)(dVar8 * dVar7 * dVar6 *
                      (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632) +
                     dVar7 + (dVar6 * 0.008333329385889463 + -0.16666666641626524) * dVar7 * dVar6);
      goto LAB_0040eb17;
    }
    dVar7 = dVar7 + 1.5707963267948966;
  }
  else {
    if (0x40e231d5 < (uint)fVar4) {
      if ((uint)fVar4 < 0x7f800000) {
        uVar3 = rem_pio2f(in_stack_ffffffe0,in_stack_ffffffe4);
        dVar6 = local_18 * local_18;
        dVar7 = dVar6 * dVar6;
        fVar4 = (float)(dVar7 * local_18 * dVar6 *
                        (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632) +
                       local_18 +
                       (dVar6 * 0.008333329385889463 + -0.16666666641626524) * local_18 * dVar6);
        fVar5 = (float)(dVar7 * dVar6 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993) +
                       dVar6 * -0.499999997251031 + 1.0 + dVar7 * 0.04166662332373906);
        uVar2 = (undefined1)(uVar3 & 3);
        switch(uVar3 & 3) {
        case 1:
          fVar4 = -fVar4;
          break;
        case 2:
          fVar4 = -fVar4;
          fVar5 = -fVar5;
        case 0:
          *(ulonglong *)in_ECX = CONCAT44(fVar5,fVar4);
          return uVar2;
        case 3:
          fVar5 = -fVar5;
        }
        *in_ECX = fVar5;
        in_ECX[1] = fVar4;
        return uVar2;
      }
      fVar4 = in_XMM0_Da - in_XMM0_Da;
      *in_ECX = fVar4;
      goto LAB_0040ed6f;
    }
    dVar7 = (double)in_XMM0_Da;
    if (0x40afeddf < (uint)fVar4) {
      uVar3 = ~(uint)in_XMM0_Da;
      in_XMM0_Da = (float)-((int)uVar3 >> 0x1f);
      dVar7 = dVar7 + *(double *)(&DAT_00437b90 + ((int)uVar3 >> 0x1f) * -8);
      goto LAB_0040e9a9;
    }
    if ((int)in_XMM0_Da < 0) {
      dVar7 = dVar7 + 4.71238898038469;
      dVar6 = dVar7 * dVar7;
      dVar8 = dVar6 * dVar6;
      *in_ECX = (float)(dVar6 * dVar8 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993) +
                       dVar8 * 0.04166662332373906 + dVar6 * -0.499999997251031 + 1.0);
      fVar4 = -(float)(dVar7 * dVar6 * dVar8 *
                       (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632) +
                      (dVar6 * 0.008333329385889463 + -0.16666666641626524) * dVar7 * dVar6 + dVar7)
      ;
      goto LAB_0040ed6f;
    }
    dVar7 = dVar7 + -4.71238898038469;
  }
  dVar6 = dVar7 * dVar7;
  dVar8 = dVar6 * dVar6;
  *in_ECX = -(float)(dVar6 * dVar8 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993) +
                    dVar8 * 0.04166662332373906 + dVar6 * -0.499999997251031 + 1.0);
  fVar4 = (float)(dVar7 * dVar6 * dVar8 * (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632)
                 + (dVar6 * 0.008333329385889463 + -0.16666666641626524) * dVar7 * dVar6 + dVar7);
LAB_0040ed6f:
  in_ECX[1] = fVar4;
  return SUB41(in_XMM0_Da,0);
}

