
void sincos_f32(f32 x)

{
  int iVar1;
  uint uVar2;
  float *in_a0;
  f64 *in_a1;
  float in_f0;
  float fVar3;
  double dVar4;
  float fVar5;
  double dVar6;
  double dVar7;
  double local_18;
  
                    /* Unresolved local var: f64 sc1pio2@[???]
                       Unresolved local var: f64 sc2pio2@[???]
                       Unresolved local var: f64 sc3pio2@[???]
                       Unresolved local var: f64 sc4pio2@[???]
                       Unresolved local var: u32 pre_ix@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: f64 y@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: f32 c@[???]
                       Unresolved local var: f32 s@[???] */
  fVar3 = ABS(in_f0);
  if ((uint)fVar3 < 0x3f490fdb) {
    if ((uint)fVar3 >> 0x17 < 0x73) {
      in_a0[1] = 1.0;
      *in_a0 = in_f0;
    }
    else {
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 s@[???] */
      fVar3 = in_f0 * in_f0;
                    /* Unresolved local var: f64 r@[???] */
      fVar5 = fVar3 * fVar3;
      in_a0[1] = fVar3 * fVar5 * (fVar3 * 2.4390449e-05 + -0.0013886763) +
                 fVar5 * 0.041666623 + fVar3 * -0.5 + 1.0;
      *in_a0 = fVar3 * in_f0 * fVar5 * (fVar3 * 2.7183114e-06 + -0.00019839335) +
               fVar3 * in_f0 * (fVar3 * 0.008333329 + -0.16666667) + in_f0;
    }
  }
  else if ((uint)fVar3 < 0x407b53d2) {
    dVar4 = (double)in_f0;
    if ((uint)fVar3 < 0x4016cbe4) {
      if ((int)in_f0 < 0) {
        dVar4 = dVar4 + 1.5707963267948966;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
        dVar6 = dVar4 * dVar4;
                    /* Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
        dVar7 = dVar6 * dVar6;
        in_a0[1] = (float)(dVar4 * dVar6 * dVar7 *
                           (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632) +
                          dVar4 * dVar6 * (dVar6 * 0.008333329385889463 + -0.16666666641626524) +
                          dVar4);
        *in_a0 = -(float)(dVar6 * dVar7 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993) +
                         dVar7 * 0.04166662332373906 + dVar6 * -0.499999997251031 + 1.0);
      }
      else {
        dVar4 = 1.5707963267948966 - dVar4;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
        dVar6 = dVar4 * dVar4;
                    /* Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
        dVar7 = dVar6 * dVar6;
        in_a0[1] = (float)(dVar4 * dVar6 * dVar7 *
                           (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632) +
                          dVar4 * dVar6 * (dVar6 * 0.008333329385889463 + -0.16666666641626524) +
                          dVar4);
        *in_a0 = (float)(dVar6 * dVar7 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993) +
                        dVar7 * 0.04166662332373906 + dVar6 * -0.499999997251031 + 1.0);
      }
    }
    else {
      iVar1 = 8;
      if ((int)in_f0 < 0) {
        iVar1 = 0;
      }
      dVar4 = *(double *)((int)&_CPI111_9 + iVar1) + dVar4;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 r@[???] */
      dVar6 = dVar4 * dVar4;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
      dVar7 = dVar6 * dVar6;
      in_a0[1] = -(float)(dVar6 * dVar7 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993) +
                         dVar7 * 0.04166662332373906 + dVar6 * -0.499999997251031 + 1.0);
      *in_a0 = -(float)(dVar4 * dVar6 * dVar7 *
                        (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632) +
                       dVar4 * dVar6 * (dVar6 * 0.008333329385889463 + -0.16666666641626524) + dVar4
                       );
    }
  }
  else if ((uint)fVar3 < 0x40e231d6) {
    dVar4 = (double)in_f0;
    if ((uint)fVar3 < 0x40afede0) {
      if ((int)in_f0 < 0) {
        dVar4 = dVar4 + 4.71238898038469;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
        dVar6 = dVar4 * dVar4;
        dVar7 = dVar6 * dVar6;
                    /* Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 r@[???] */
        *in_a0 = (float)(dVar6 * dVar7 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993) +
                        dVar7 * 0.04166662332373906 + dVar6 * -0.499999997251031 + 1.0);
        in_a0[1] = -(float)(dVar4 * dVar6 * dVar7 *
                            (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632) +
                           dVar4 * dVar6 * (dVar6 * 0.008333329385889463 + -0.16666666641626524) +
                           dVar4);
      }
      else {
        dVar4 = dVar4 + -4.71238898038469;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
        dVar6 = dVar4 * dVar4;
                    /* Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
        dVar7 = dVar6 * dVar6;
        in_a0[1] = (float)(dVar4 * dVar6 * dVar7 *
                           (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632) +
                          dVar4 * dVar6 * (dVar6 * 0.008333329385889463 + -0.16666666641626524) +
                          dVar4);
        *in_a0 = -(float)(dVar6 * dVar7 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993) +
                         dVar7 * 0.04166662332373906 + dVar6 * -0.499999997251031 + 1.0);
      }
    }
    else {
      iVar1 = 8;
      if ((int)in_f0 < 0) {
        iVar1 = 0;
      }
      dVar4 = *(double *)((int)&_CPI111_7 + iVar1) + dVar4;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 r@[???] */
      dVar6 = dVar4 * dVar4;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
      dVar7 = dVar6 * dVar6;
      in_a0[1] = (float)(dVar6 * dVar7 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993) +
                        dVar7 * 0.04166662332373906 + dVar6 * -0.499999997251031 + 1.0);
      *in_a0 = (float)(dVar4 * dVar6 * dVar7 *
                       (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632) +
                      dVar4 * dVar6 * (dVar6 * 0.008333329385889463 + -0.16666666641626524) + dVar4)
      ;
    }
  }
  else if ((uint)fVar3 >> 0x17 < 0xff) {
    uVar2 = rem_pio2f(x,in_a1);
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 s@[???] */
    dVar4 = local_18 * local_18;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
    dVar6 = dVar4 * dVar4;
    fVar3 = (float)(dVar4 * dVar6 * (dVar4 * 2.439044879627741e-05 + -0.001388676377460993) +
                   dVar6 * 0.04166662332373906 + dVar4 * -0.499999997251031 + 1.0);
    fVar5 = (float)(local_18 * dVar4 * dVar6 *
                    (dVar4 * 2.718311493989822e-06 + -0.00019839334836096632) +
                   local_18 * dVar4 * (dVar4 * 0.008333329385889463 + -0.16666666641626524) +
                   local_18);
    switch(uVar2 & 3) {
    case 0:
      in_a0[1] = fVar3;
      *in_a0 = fVar5;
      break;
    case 1:
      *in_a0 = fVar3;
      in_a0[1] = -fVar5;
      break;
    case 2:
      in_a0[1] = -fVar3;
      *in_a0 = -fVar5;
      break;
    case 3:
      in_a0[1] = fVar5;
      *in_a0 = -fVar3;
    }
  }
  else {
                    /* Unresolved local var: f32 result@[???] */
    in_a0[1] = in_f0 - in_f0;
    *in_a0 = in_f0 - in_f0;
  }
  return;
}

