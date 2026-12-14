
f32 cos_f32(f32 x)

{
  float fVar1;
  int iVar2;
  uint uVar3;
  f64 *in_a1;
  float in_f0;
  float fVar4;
  double dVar5;
  double dVar6;
  double local_18;
  
                    /* Unresolved local var: f64 c1pio2@[???]
                       Unresolved local var: f64 c2pio2@[???]
                       Unresolved local var: f64 c3pio2@[???]
                       Unresolved local var: f64 c4pio2@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: f64 y@[???]
                       Unresolved local var: i32 n@[???] */
  fVar4 = ABS(in_f0);
  if ((uint)fVar4 < 0x3f490fdb) {
    if ((uint)fVar4 >> 0x17 < 0x73) {
      fVar4 = 1.0;
    }
    else {
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 w@[???] */
      fVar4 = in_f0 * in_f0;
      fVar4 = fVar4 * fVar4 * fVar4 * (fVar4 * 2.4390449e-05 + -0.0013886763) +
              fVar4 * fVar4 * 0.041666623 + fVar4 * -0.5 + 1.0;
    }
  }
  else if ((uint)fVar4 < 0x407b53d2) {
    dVar5 = (double)in_f0;
    if ((uint)fVar4 < 0x4016cbe4) {
      if ((int)in_f0 < 0) {
        dVar5 = dVar5 + 1.5707963267948966;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
        dVar6 = dVar5 * dVar5;
        fVar4 = (float)(dVar5 * dVar6 * dVar6 * dVar6 *
                        (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632) +
                       dVar5 * dVar6 * (dVar6 * 0.008333329385889463 + -0.16666666641626524) + dVar5
                       );
      }
      else {
        dVar5 = 1.5707963267948966 - dVar5;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
        dVar6 = dVar5 * dVar5;
        fVar4 = (float)(dVar5 * dVar6 * dVar6 * dVar6 *
                        (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632) +
                       dVar5 * dVar6 * (dVar6 * 0.008333329385889463 + -0.16666666641626524) + dVar5
                       );
      }
    }
    else {
      iVar2 = 8;
      if ((int)in_f0 < 0) {
        iVar2 = 0;
      }
      dVar5 = *(double *)((int)&_CPI111_9 + iVar2) + dVar5;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
      dVar5 = dVar5 * dVar5;
      fVar4 = -(float)(dVar5 * dVar5 * dVar5 *
                       (dVar5 * 2.439044879627741e-05 + -0.001388676377460993) +
                      dVar5 * dVar5 * 0.04166662332373906 + dVar5 * -0.499999997251031 + 1.0);
    }
  }
  else if ((uint)fVar4 < 0x40e231d6) {
    if ((uint)fVar4 < 0x40afede0) {
      if ((int)in_f0 < 0) {
        fVar4 = -4.712389 - in_f0;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
        fVar1 = fVar4 * fVar4;
        fVar4 = fVar4 * fVar1 * fVar1 * fVar1 * (fVar1 * 2.7183114e-06 + -0.00019839335) +
                fVar4 * fVar1 * (fVar1 * 0.008333329 + -0.16666667) + fVar4;
      }
      else {
        fVar4 = in_f0 + -4.712389;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
        fVar1 = fVar4 * fVar4;
        fVar4 = fVar4 * fVar1 * fVar1 * fVar1 * (fVar1 * 2.7183114e-06 + -0.00019839335) +
                fVar4 * fVar1 * (fVar1 * 0.008333329 + -0.16666667) + fVar4;
      }
    }
    else {
      iVar2 = 8;
      if ((int)in_f0 < 0) {
        iVar2 = 0;
      }
      dVar5 = *(double *)((int)&_CPI111_7 + iVar2) + (double)in_f0;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
      dVar5 = dVar5 * dVar5;
      fVar4 = (float)(dVar5 * dVar5 * dVar5 *
                      (dVar5 * 2.439044879627741e-05 + -0.001388676377460993) +
                     dVar5 * dVar5 * 0.04166662332373906 + dVar5 * -0.499999997251031 + 1.0);
    }
  }
  else if ((uint)fVar4 >> 0x17 < 0xff) {
    uVar3 = rem_pio2f(x,in_a1);
    switch(uVar3 & 3) {
    case 0:
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
      dVar5 = local_18 * local_18;
      fVar4 = (float)(dVar5 * dVar5 * dVar5 *
                      (dVar5 * 2.439044879627741e-05 + -0.001388676377460993) +
                     dVar5 * dVar5 * 0.04166662332373906 + dVar5 * -0.499999997251031 + 1.0);
      break;
    case 1:
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 w@[???] */
      dVar5 = local_18 * local_18;
      fVar4 = (float)(dVar5 * -local_18 * dVar5 * dVar5 *
                      (dVar5 * 2.718311493989822e-06 + -0.00019839334836096632) +
                     (dVar5 * -local_18 * (dVar5 * 0.008333329385889463 + -0.16666666641626524) -
                     local_18));
      break;
    case 2:
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
      dVar5 = local_18 * local_18;
      fVar4 = -(float)(dVar5 * dVar5 * dVar5 *
                       (dVar5 * 2.439044879627741e-05 + -0.001388676377460993) +
                      dVar5 * dVar5 * 0.04166662332373906 + dVar5 * -0.499999997251031 + 1.0);
      break;
    case 3:
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 w@[???] */
      dVar5 = local_18 * local_18;
      fVar4 = (float)(local_18 * dVar5 * dVar5 * dVar5 *
                      (dVar5 * 2.718311493989822e-06 + -0.00019839334836096632) +
                     local_18 * dVar5 * (dVar5 * 0.008333329385889463 + -0.16666666641626524) +
                     local_18);
    }
  }
  else {
    fVar4 = in_f0 - in_f0;
  }
  return (f32)fVar4;
}

