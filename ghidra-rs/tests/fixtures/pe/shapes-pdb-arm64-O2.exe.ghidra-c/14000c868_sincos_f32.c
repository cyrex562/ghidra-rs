
undefined1 sincos_f32(struct___f32__f32__ *param_1,float param_2)

{
  longlong lVar1;
  struct___f32__f32__ sVar2;
  struct___f32__f32__ sVar3;
  struct___f32__f32__ sVar4;
  struct___f32__f32__ sVar5;
  float fVar6;
  uint uVar7;
  struct___f32__f32__ *psVar8;
  float fVar9;
  float fVar10;
  double dVar11;
  double dVar12;
  double dVar13;
  double dVar14;
  double local_8;
  
  fVar9 = ABS(param_2);
  psVar8 = param_1;
  if ((uint)fVar9 < 0x3f490fdb) {
    if ((uint)fVar9 >> 0x17 < 0x73) {
      param_1->_ = param_2;
      param_1->_ = 1.0;
      goto LAB_14000cdf0;
    }
    dVar12 = (double)param_2;
    dVar11 = dVar12 * dVar12;
    dVar13 = dVar11 * dVar11;
    dVar12 = dVar12 * dVar11 * dVar13 * (dVar11 * 2.718311493989822e-06 + -0.00019839334836096632) +
             dVar12 * dVar11 * (dVar11 * 0.008333329385889463 + -0.16666666641626524) + dVar12;
    dVar11 = dVar11 * dVar13 * (dVar11 * 2.439044879627741e-05 + -0.001388676377460993) +
             dVar13 * 0.04166662332373906 + dVar11 * -0.499999997251031 + 1.0;
  }
  else if ((uint)fVar9 < 0x407b53d2) {
    if (0x4016cbe3 < (uint)fVar9) {
      lVar1 = 8;
      if (0x7fffffff < (uint)param_2) {
        lVar1 = 0;
      }
      dVar12 = *(double *)((longlong)&DAT_140025740 + lVar1) + (double)param_2;
      dVar11 = dVar12 * dVar12;
      dVar13 = dVar11 * dVar11;
      sVar3._ = -(float)(dVar11 * dVar13 * (dVar11 * 2.439044879627741e-05 + -0.001388676377460993)
                        + dVar11 * -0.499999997251031 + 1.0 + dVar13 * 0.04166662332373906);
      sVar3._ = -(float)(dVar12 * dVar11 * dVar13 *
                         (dVar11 * 2.718311493989822e-06 + -0.00019839334836096632) +
                        dVar12 + dVar12 * dVar11 *
                                 (dVar11 * 0.008333329385889463 + -0.16666666641626524));
      *param_1 = sVar3;
      goto LAB_14000cdf0;
    }
    if ((int)param_2 < 0) {
      fVar9 = 1.5707964;
LAB_14000cc7c:
      fVar9 = param_2 + fVar9;
      fVar10 = fVar9 * fVar9;
      fVar6 = fVar10 * fVar10;
      fVar9 = fVar9 * fVar10 * fVar6 * (fVar10 * 2.7183114e-06 + -0.00019839335) +
              fVar9 + fVar9 * fVar10 * (fVar10 * 0.008333329 + -0.16666667);
      fVar10 = -(fVar10 * -0.5 + 1.0 + fVar6 * 0.041666623 +
                fVar10 * fVar6 * (fVar10 * 2.4390449e-05 + -0.0013886763));
LAB_14000cdec:
      param_1->_ = fVar10;
      param_1->_ = fVar9;
      goto LAB_14000cdf0;
    }
    dVar11 = 1.5707963267948966 - (double)param_2;
    dVar13 = dVar11 * dVar11;
    dVar14 = dVar13 * dVar13;
    dVar12 = dVar13 * -0.499999997251031 + 1.0 + dVar14 * 0.04166662332373906 +
             dVar14 * dVar13 * (dVar13 * 2.439044879627741e-05 + -0.001388676377460993);
    dVar11 = dVar11 + dVar11 * dVar13 * (dVar13 * 0.008333329385889463 + -0.16666666641626524) +
             dVar11 * dVar13 * dVar14 * (dVar13 * 2.718311493989822e-06 + -0.00019839334836096632);
  }
  else {
    if (0x40e231d5 < (uint)fVar9) {
      if ((uint)fVar9 >> 0x17 < 0xff) {
        uVar7 = rem_pio2f(param_2,&local_8);
        psVar8 = (struct___f32__f32__ *)(ulonglong)uVar7;
        dVar12 = local_8 * local_8;
        dVar11 = dVar12 * dVar12;
        uVar7 = uVar7 & 3;
        fVar9 = (float)(local_8 * dVar12 * dVar11 *
                        (dVar12 * 2.718311493989822e-06 + -0.00019839334836096632) +
                       local_8 + local_8 * dVar12 *
                                 (dVar12 * 0.008333329385889463 + -0.16666666641626524));
        fVar10 = (float)(dVar12 * dVar11 * (dVar12 * 2.439044879627741e-05 + -0.001388676377460993)
                        + dVar12 * -0.499999997251031 + 1.0 + dVar11 * 0.04166662332373906);
        if (uVar7 < 2) {
          if (uVar7 == 0) {
            sVar4._ = fVar10;
            sVar4._ = fVar9;
            *param_1 = sVar4;
          }
          else {
            param_1->_ = fVar10;
            param_1->_ = -fVar9;
          }
        }
        else if (uVar7 == 2) {
          sVar5._ = -fVar10;
          sVar5._ = -fVar9;
          *param_1 = sVar5;
        }
        else {
          param_1->_ = -fVar10;
          param_1->_ = fVar9;
        }
      }
      else {
        param_1->_ = param_2 - param_2;
        param_1->_ = param_2 - param_2;
      }
      goto LAB_14000cdf0;
    }
    if ((uint)fVar9 < 0x40afede0) {
      if (-1 < (int)param_2) {
        fVar9 = -4.712389;
        goto LAB_14000cc7c;
      }
      dVar12 = (double)param_2 + 4.71238898038469;
      dVar11 = dVar12 * dVar12;
      dVar13 = dVar11 * dVar11;
      fVar10 = (float)(dVar11 * -0.499999997251031 + 1.0 + dVar13 * 0.04166662332373906 +
                      dVar11 * dVar13 * (dVar11 * 2.439044879627741e-05 + -0.001388676377460993));
      fVar9 = -(float)(dVar12 * dVar11 * dVar13 *
                       (dVar11 * 2.718311493989822e-06 + -0.00019839334836096632) +
                      dVar12 + dVar12 * dVar11 *
                               (dVar11 * 0.008333329385889463 + -0.16666666641626524));
      goto LAB_14000cdec;
    }
    lVar1 = 8;
    if (0x7fffffff < (uint)param_2) {
      lVar1 = 0;
    }
    dVar12 = *(double *)((longlong)&DAT_140025700 + lVar1) + (double)param_2;
    dVar11 = dVar12 * dVar12;
    dVar13 = dVar11 * dVar11;
    dVar12 = dVar12 * dVar11 * dVar13 * (dVar11 * 2.718311493989822e-06 + -0.00019839334836096632) +
             dVar12 + dVar12 * dVar11 * (dVar11 * 0.008333329385889463 + -0.16666666641626524);
    dVar11 = dVar11 * dVar13 * (dVar11 * 2.439044879627741e-05 + -0.001388676377460993) +
             dVar11 * -0.499999997251031 + 1.0 + dVar13 * 0.04166662332373906;
  }
  sVar2._ = (float)dVar11;
  sVar2._ = (float)dVar12;
  *param_1 = sVar2;
LAB_14000cdf0:
  return (char)psVar8;
}

