
undefined1 __cdecl sincos_f32(struct___f32__f32__ *param_1,float param_2)

{
  uint uVar1;
  ulonglong uVar2;
  float fVar3;
  double dVar4;
  struct___f32__f32__ sVar5;
  double dVar6;
  double dVar7;
  struct___f32__f32__ sVar8;
  float fVar10;
  struct___f32__f32__ sVar9;
  double dVar11;
  double dVar12;
  double local_38 [5];
  
  uVar2 = (ulonglong)(uint)param_2;
  fVar3 = ABS(param_2);
  if ((uint)fVar3 < 0x3f490fdb) {
    if ((uint)fVar3 < 0x39800000) {
      param_1->_ = param_2;
      param_1->_ = 1.0;
      goto LAB_14000e27b;
    }
    dVar6 = (double)param_2;
    dVar12 = dVar6 * dVar6;
    dVar4 = dVar12 * dVar12;
    dVar7 = dVar6 + (dVar12 * 0.008333329385889463 + -0.16666666641626524) * dVar6 * dVar12;
    dVar11 = dVar12 * -0.499999997251031 + 1.0 + dVar4 * 0.04166662332373906;
    dVar6 = dVar4 * dVar6 * dVar12 * (dVar12 * 2.718311493989822e-06 + -0.00019839334836096632);
    dVar4 = dVar4 * dVar12 * (dVar12 * 2.439044879627741e-05 + -0.001388676377460993);
LAB_14000de5b:
    sVar8._ = (float)(dVar6 + dVar7);
    sVar8._ = (float)(dVar4 + dVar11);
    *param_1 = sVar8;
    goto LAB_14000e27b;
  }
  if ((uint)fVar3 < 0x407b53d2) {
    dVar6 = (double)param_2;
    if (0x4016cbe3 < (uint)fVar3) {
      uVar2 = (ulonglong)(~(uint)param_2 >> 0x1f);
      dVar6 = dVar6 + *(double *)(&DAT_14002b108 + uVar2 * 8);
      dVar7 = dVar6 * dVar6;
      dVar4 = dVar7 * dVar7;
      *param_1 = (struct___f32__f32__)
                 (CONCAT44((float)(dVar4 * dVar7 *
                                   (dVar7 * 2.439044879627741e-05 + -0.001388676377460993) +
                                  dVar7 * -0.499999997251031 + 1.0 + dVar4 * 0.04166662332373906),
                           (float)(dVar4 * dVar6 * dVar7 *
                                   (dVar7 * 2.718311493989822e-06 + -0.00019839334836096632) +
                                  dVar6 + (dVar7 * 0.008333329385889463 + -0.16666666641626524) *
                                          dVar6 * dVar7)) ^ 0x8000000080000000);
      goto LAB_14000e27b;
    }
    if (-1 < (int)param_2) {
      dVar6 = 1.5707963267948966 - dVar6;
      dVar4 = dVar6 * dVar6;
      dVar7 = dVar4 * dVar4;
      sVar5._ = (float)(dVar4 * dVar7 * (dVar4 * 2.439044879627741e-05 + -0.001388676377460993) +
                       dVar4 * -0.499999997251031 + 1.0 + dVar7 * 0.04166662332373906);
      sVar5._ = (float)(dVar7 * dVar6 * dVar4 *
                        (dVar4 * 2.718311493989822e-06 + -0.00019839334836096632) +
                       dVar6 + (dVar4 * 0.008333329385889463 + -0.16666666641626524) * dVar6 * dVar4
                       );
      *param_1 = sVar5;
      goto LAB_14000e27b;
    }
    dVar6 = dVar6 + 1.5707963267948966;
LAB_14000e0c8:
    dVar4 = dVar6 * dVar6;
    dVar7 = dVar4 * dVar4;
    param_1->_ = -(float)(dVar4 * dVar7 * (dVar4 * 2.439044879627741e-05 + -0.001388676377460993) +
                         dVar7 * 0.04166662332373906 + dVar4 * -0.499999997251031 + 1.0);
    param_1->_ = (float)(dVar6 * dVar4 * dVar7 *
                         (dVar4 * 2.718311493989822e-06 + -0.00019839334836096632) +
                        (dVar4 * 0.008333329385889463 + -0.16666666641626524) * dVar6 * dVar4 +
                        dVar6);
    goto LAB_14000e27b;
  }
  if ((uint)fVar3 < 0x40e231d6) {
    dVar6 = (double)param_2;
    if (0x40afeddf < (uint)fVar3) {
      uVar2 = (ulonglong)(~(uint)param_2 >> 0x1f);
      dVar6 = dVar6 + *(double *)(&DAT_14002b0c0 + uVar2 * 8);
      dVar12 = dVar6 * dVar6;
      dVar4 = dVar12 * dVar12;
      dVar7 = dVar6 + (dVar12 * 0.008333329385889463 + -0.16666666641626524) * dVar6 * dVar12;
      dVar11 = dVar12 * -0.499999997251031 + 1.0 + dVar4 * 0.04166662332373906;
      dVar6 = dVar4 * dVar6 * dVar12 * (dVar12 * 2.718311493989822e-06 + -0.00019839334836096632);
      dVar4 = dVar4 * dVar12 * (dVar12 * 2.439044879627741e-05 + -0.001388676377460993);
      goto LAB_14000de5b;
    }
    if ((int)param_2 < 0) {
      dVar6 = dVar6 + 4.71238898038469;
      dVar4 = dVar6 * dVar6;
      dVar7 = dVar4 * dVar4;
      param_1->_ = (float)(dVar4 * dVar7 * (dVar4 * 2.439044879627741e-05 + -0.001388676377460993) +
                          dVar7 * 0.04166662332373906 + dVar4 * -0.499999997251031 + 1.0);
      param_1->_ = -(float)(dVar6 * dVar4 * dVar7 *
                            (dVar4 * 2.718311493989822e-06 + -0.00019839334836096632) +
                           (dVar4 * 0.008333329385889463 + -0.16666666641626524) * dVar6 * dVar4 +
                           dVar6);
      goto LAB_14000e27b;
    }
    dVar6 = dVar6 + -4.71238898038469;
    goto LAB_14000e0c8;
  }
  if (0x7f7fffff < (uint)fVar3) {
    param_1->_ = param_2 - param_2;
    param_1->_ = param_2 - param_2;
    goto LAB_14000e27b;
  }
  uVar1 = rem_pio2f(param_2,local_38);
  dVar4 = local_38[0] * local_38[0];
  dVar6 = dVar4 * dVar4;
  fVar3 = (float)(dVar6 * local_38[0] * dVar4 *
                  (dVar4 * 2.718311493989822e-06 + -0.00019839334836096632) +
                 local_38[0] +
                 (dVar4 * 0.008333329385889463 + -0.16666666641626524) * local_38[0] * dVar4);
  fVar10 = (float)(dVar6 * dVar4 * (dVar4 * 2.439044879627741e-05 + -0.001388676377460993) +
                  dVar4 * -0.499999997251031 + 1.0 + dVar6 * 0.04166662332373906);
  uVar2 = (longlong)&switchD_14000e0b5::switchdataD_140033398 +
          (longlong)(int)(&switchD_14000e0b5::switchdataD_140033398)[uVar1 & 3];
  switch(uVar1 & 3) {
  case 0:
    param_1->_ = fVar3;
    param_1->_ = fVar10;
    goto LAB_14000e27b;
  case 1:
    param_1->_ = fVar10;
    fVar3 = -fVar3;
    break;
  case 2:
    sVar9._ = -fVar3;
    sVar9._ = -fVar10;
    *param_1 = sVar9;
    goto LAB_14000e27b;
  case 3:
    param_1->_ = -fVar10;
  }
  param_1->_ = fVar3;
LAB_14000e27b:
  return (char)uVar2;
}

