
/* WARNING: Unknown calling convention */

void sincos_f32(f32 x)

{
  float fVar1;
  float fVar2;
  float fVar3;
  f32 *in_r0;
  uint uVar4;
  f32 fVar5;
  double *pdVar6;
  f32 fVar7;
  double dVar8;
  double dVar9;
  double dVar10;
  double dVar11;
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
  fVar5 = (f32)ABS((float)x);
  if ((uint)fVar5 < 0x3f490fdb) {
    if ((uint)fVar5 < 0x39800000) {
      *in_r0 = x;
      in_r0[1] = 1.0;
      return;
    }
    dVar8 = (double)(float)x;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 s@[???] */
    dVar9 = dVar8 * dVar8;
    dVar10 = dVar9 * dVar9;
    dVar11 = dVar9 * dVar8;
LAB_00034db8:
    *in_r0 = (f32)(float)(dVar8 + dVar11 * (dVar9 * 0.008333329385889463 + -0.16666666641626524) +
                         dVar11 * dVar10 * (dVar9 * 2.718311493989822e-06 + -0.00019839334836096632)
                         );
    in_r0[1] = (f32)(float)(dVar9 * -0.499999997251031 + 1.0 + dVar10 * 0.04166662332373906 +
                           dVar9 * dVar10 * (dVar9 * 2.439044879627741e-05 + -0.001388676377460993))
    ;
    return;
  }
  if ((uint)fVar5 < 0x407b53d2) {
    if (0x4016cbe3 < (uint)fVar5) {
      pdVar6 = (double *)&DAT_000351b8;
      if ((uint)x < 0x80000000) {
        pdVar6 = (double *)&DAT_000351c0;
      }
      dVar8 = *pdVar6 + (double)(float)x;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
      dVar9 = dVar8 * dVar8;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 r@[???] */
      dVar10 = dVar9 * dVar9;
      *in_r0 = (f32)-(float)(dVar8 + dVar8 * dVar9 *
                                     (dVar9 * 0.008333329385889463 + -0.16666666641626524) +
                            dVar8 * dVar9 * dVar10 *
                            (dVar9 * 2.718311493989822e-06 + -0.00019839334836096632));
      in_r0[1] = (f32)-(float)(dVar9 * -0.499999997251031 + 1.0 + dVar10 * 0.04166662332373906 +
                              dVar9 * dVar10 *
                              (dVar9 * 2.439044879627741e-05 + -0.001388676377460993));
      return;
    }
    fVar1 = 1.5707964;
    if (-1 < (int)x) {
      dVar8 = 1.5707963267948966 - (double)(float)x;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
      dVar9 = dVar8 * dVar8;
                    /* Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???] */
      dVar10 = dVar9 * dVar9;
      *in_r0 = (f32)(float)(dVar9 * -0.499999997251031 + 1.0 + dVar10 * 0.04166662332373906 +
                           dVar9 * dVar10 * (dVar9 * 2.439044879627741e-05 + -0.001388676377460993))
      ;
      in_r0[1] = (f32)(float)(dVar8 + dVar8 * dVar9 *
                                      (dVar9 * 0.008333329385889463 + -0.16666666641626524) +
                             dVar8 * dVar9 * dVar10 *
                             (dVar9 * 2.718311493989822e-06 + -0.00019839334836096632));
      return;
    }
  }
  else {
    if (0x40e231d5 < (uint)fVar5) {
      if (0xfe < (uint)fVar5 >> 0x17) {
                    /* Unresolved local var: f32 result@[???] */
        *in_r0 = (f32)((float)x - (float)x);
        in_r0[1] = (f32)((float)x - (float)x);
        return;
      }
      uVar4 = rem_pio2f(x,(f64 *)&local_18);
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
      dVar8 = local_18 * local_18;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 r@[???] */
      dVar9 = dVar8 * dVar8;
      fVar7 = (f32)(float)(dVar8 * -0.499999997251031 + 1.0 + dVar9 * 0.04166662332373906 +
                          dVar8 * dVar9 * (dVar8 * 2.439044879627741e-05 + -0.001388676377460993));
      fVar5 = (f32)(float)(local_18 +
                           local_18 * dVar8 * (dVar8 * 0.008333329385889463 + -0.16666666641626524)
                          + local_18 * dVar8 * dVar9 *
                            (dVar8 * 2.718311493989822e-06 + -0.00019839334836096632));
      switch(uVar4 & 3) {
      case 1:
        *in_r0 = fVar7;
        in_r0[1] = (f32)-(float)fVar5;
        return;
      case 2:
        fVar7 = (f32)-(float)fVar7;
        fVar5 = (f32)-(float)fVar5;
        break;
      case 3:
        *in_r0 = (f32)-(float)fVar7;
        in_r0[1] = fVar5;
        return;
      }
      *in_r0 = fVar5;
      in_r0[1] = fVar7;
      return;
    }
    if (0x40afeddf < (uint)fVar5) {
      pdVar6 = (double *)&DAT_00035198;
      if ((uint)x < 0x80000000) {
        pdVar6 = (double *)&DAT_000351a0;
      }
      dVar8 = *pdVar6 + (double)(float)x;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???] */
      dVar9 = dVar8 * dVar8;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???] */
      dVar10 = dVar9 * dVar9;
      dVar11 = dVar8 * dVar9;
      goto LAB_00034db8;
    }
    if ((int)x < 0) {
      dVar8 = (double)(float)x + 4.71238898038469;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
      dVar9 = dVar8 * dVar8;
                    /* Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???] */
      dVar10 = dVar9 * dVar9;
      *in_r0 = (f32)(float)(dVar9 * -0.499999997251031 + 1.0 + dVar10 * 0.04166662332373906 +
                           dVar9 * dVar10 * (dVar9 * 2.439044879627741e-05 + -0.001388676377460993))
      ;
      in_r0[1] = (f32)-(float)(dVar8 + dVar8 * dVar9 *
                                       (dVar9 * 0.008333329385889463 + -0.16666666641626524) +
                              dVar8 * dVar9 * dVar10 *
                              (dVar9 * 2.718311493989822e-06 + -0.00019839334836096632));
      return;
    }
    fVar1 = -4.712389;
  }
  fVar1 = (float)x + fVar1;
  fVar2 = fVar1 * fVar1;
  fVar3 = fVar2 * fVar2;
  *in_r0 = (f32)-(fVar2 * -0.5 + 1.0 + fVar3 * 0.041666623 +
                 fVar2 * fVar3 * (fVar2 * 2.4390449e-05 + -0.0013886763));
  in_r0[1] = (f32)(fVar1 + fVar1 * fVar2 * (fVar2 * 0.008333329 + -0.16666667) +
                  fVar1 * fVar2 * fVar3 * (fVar2 * 2.7183114e-06 + -0.00019839335));
  return;
}

