
/* WARNING: Unknown calling convention */

void sincos_f32(f32 x)

{
  float fVar1;
  float *in__r3;
  float fVar2;
  uint uVar3;
  usize prec;
  double dVar4;
  double dVar5;
  double dVar6;
  undefined4 in_f1;
  double dVar7;
  double local_20;
  double local_18 [3];
  
                    /* Unresolved local var: u32 pre_ix@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: f64 sc1pio2@[???]
                       Unresolved local var: f64 sc2pio2@[???]
                       Unresolved local var: f64 sc3pio2@[???]
                       Unresolved local var: f64 sc4pio2@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: f64 y@[???]
                       Unresolved local var: f32 s@[???]
                       Unresolved local var: f32 c@[???] */
  dVar4 = (double)CONCAT44(x,in_f1);
  fVar1 = (float)dVar4;
  fVar2 = ABS(fVar1);
  if ((uint)fVar2 < 0x3f490fdb) {
    if (((uint)fVar1 >> 0x17 & 0xff) < 0x73) {
      *in__r3 = (float)dVar4;
      in__r3[1] = 1.0;
      return;
    }
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 r@[???] */
    dVar5 = dVar4 * dVar4;
    dVar7 = dVar5 * dVar5;
                    /* Unresolved local var: f64 r@[???] */
    dVar6 = dVar5 * -0.499999997251031 + 1.0 + dVar7 * 0.04166662332373906 +
            dVar5 * dVar7 * (dVar5 * 2.439044879627741e-05 + -0.001388676377460993);
    fVar1 = (float)(dVar5 * dVar4 * dVar7 *
                    (dVar5 * 2.718311493989822e-06 + -0.00019839334836096632) +
                   dVar5 * dVar4 * (dVar5 * 0.008333329385889463 + -0.16666666641626524) + dVar4);
  }
  else {
    if (0x407b53d1 < (uint)fVar2) {
      if ((uint)fVar2 < 0x40e231d6) {
        if (0x40afeddf < (uint)fVar2) {
          dVar4 = *(double *)(&DAT_000103e8 + (~(uint)fVar1 >> 0x1c & 8)) + dVar4;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 r@[???] */
          dVar6 = dVar4 * dVar4;
          dVar5 = dVar6 * dVar6;
                    /* Unresolved local var: f64 r@[???] */
          *in__r3 = (float)(dVar4 * dVar6 * dVar5 *
                            (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632) +
                           dVar4 + dVar4 * dVar6 *
                                   (dVar6 * 0.008333329385889463 + -0.16666666641626524));
          fVar2 = (float)(dVar6 * -0.499999997251031 + 1.0 + dVar5 * 0.04166662332373906 +
                         dVar6 * dVar5 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993));
          goto LAB_000549a4;
        }
        if (-1 < (int)fVar1) {
          dVar6 = -4.71238898038469;
          goto LAB_0005447c;
        }
        dVar4 = dVar4 + 4.71238898038469;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
        dVar6 = dVar4 * dVar4;
        dVar5 = dVar6 * dVar6;
                    /* Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 r@[???] */
        fVar1 = (float)(dVar6 * -0.499999997251031 + 1.0 + dVar5 * 0.04166662332373906 +
                       dVar6 * dVar5 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993));
        fVar2 = (float)(dVar4 * dVar6 * dVar5 *
                        (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632) +
                       dVar4 + dVar4 * dVar6 * (dVar6 * 0.008333329385889463 + -0.16666666641626524)
                       );
      }
      else {
        uVar3 = (uint)fVar1 >> 0x17 & 0xff;
        if (0xfe < uVar3) {
                    /* Unresolved local var: f32 result@[???] */
          fVar2 = (float)(dVar4 - dVar4);
          *in__r3 = fVar2;
          goto LAB_000549a4;
        }
                    /* Unresolved local var: f64[1] tx@[???]
                       Unresolved local var: f64[1] ty@[???]
                       Unresolved local var: f64 fn@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: u32 e0@[???]
                       Unresolved local var: u32 ui@[???]
                       Unresolved local var: u32 ix@[???] */
        if ((uint)fVar2 < 0x4dc90fdb) {
          dVar6 = dVar4 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
          uVar3 = (uint)dVar6;
          local_18[0] = dVar4 + dVar6 * -1.5707963109016418 + dVar6 * -1.5893254773528196e-08;
          if (-0.7853981852531433 <= local_18[0]) {
            if (local_18[0] <= 0.7853981852531433) goto LAB_000548c8;
            dVar6 = dVar6 + 1.0;
            uVar3 = uVar3 + 1;
          }
          else {
            uVar3 = uVar3 - 1;
            dVar6 = dVar6 + -1.0;
          }
          local_18[0] = dVar4 + dVar6 * -1.5707963109016418 + dVar6 * -1.5893254773528196e-08;
        }
        else {
          prec = uVar3 - 0x96;
          local_20 = (double)(float)((int)fVar2 + prec * -0x800000);
          uVar3 = rem_pio2_large((i32)&local_20,(i32)local_18,prec);
          if ((int)fVar1 < 0) {
            local_18[0] = -local_18[0];
            uVar3 = -uVar3;
          }
        }
LAB_000548c8:
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 r@[???] */
        dVar4 = local_18[0] * local_18[0];
        dVar6 = dVar4 * dVar4;
        uVar3 = uVar3 & 3;
                    /* Unresolved local var: f64 r@[???] */
        fVar2 = (float)(local_18[0] * dVar4 * dVar6 *
                        (dVar4 * 2.718311493989822e-06 + -0.00019839334836096632) +
                       local_18[0] +
                       local_18[0] * dVar4 * (dVar4 * 0.008333329385889463 + -0.16666666641626524));
        fVar1 = (float)(dVar4 * -0.499999997251031 + 1.0 + dVar6 * 0.04166662332373906 +
                       dVar4 * dVar6 * (dVar4 * 2.439044879627741e-05 + -0.001388676377460993));
        if (1 < uVar3) {
          if (uVar3 != 2) {
            *in__r3 = -fVar1;
            goto LAB_000549a4;
          }
          goto LAB_00054610;
        }
        if (uVar3 == 0) {
          *in__r3 = fVar2;
          in__r3[1] = fVar1;
          return;
        }
      }
      *in__r3 = fVar1;
      fVar2 = -fVar2;
      goto LAB_000549a4;
    }
    if (0x4016cbe3 < (uint)fVar2) {
      dVar4 = *(double *)(&DAT_00010458 + (~(uint)fVar1 >> 0x1c & 8)) + dVar4;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 r@[???] */
      dVar6 = dVar4 * dVar4;
      dVar5 = dVar6 * dVar6;
                    /* Unresolved local var: f64 r@[???] */
      fVar1 = (float)(dVar6 * -0.499999997251031 + 1.0 + dVar5 * 0.04166662332373906 +
                     dVar6 * dVar5 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993));
      fVar2 = (float)(dVar4 * dVar6 * dVar5 *
                      (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632) +
                     dVar4 + dVar4 * dVar6 * (dVar6 * 0.008333329385889463 + -0.16666666641626524));
LAB_00054610:
      *in__r3 = -fVar2;
      fVar2 = -fVar1;
      goto LAB_000549a4;
    }
    dVar6 = 1.5707963267948966;
    if ((int)fVar1 < 0) {
LAB_0005447c:
      dVar4 = dVar4 + dVar6;
      dVar5 = dVar4 * dVar4;
      dVar7 = dVar5 * dVar5;
      dVar6 = dVar4 * dVar5 * dVar7 * (dVar5 * 2.718311493989822e-06 + -0.00019839334836096632) +
              dVar4 + dVar4 * dVar5 * (dVar5 * 0.008333329385889463 + -0.16666666641626524);
      fVar1 = -(float)(dVar5 * -0.499999997251031 + 1.0 + dVar7 * 0.04166662332373906 +
                      dVar5 * dVar7 * (dVar5 * 2.439044879627741e-05 + -0.001388676377460993));
    }
    else {
      dVar4 = 1.5707963267948966 - dVar4;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
      dVar6 = dVar4 * dVar4;
      dVar5 = dVar6 * dVar6;
                    /* Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 r@[???] */
      fVar1 = (float)(dVar6 * -0.499999997251031 + 1.0 + dVar5 * 0.04166662332373906 +
                     dVar6 * dVar5 * (dVar6 * 2.439044879627741e-05 + -0.001388676377460993));
      dVar6 = dVar4 * dVar6 * dVar5 * (dVar6 * 2.718311493989822e-06 + -0.00019839334836096632) +
              dVar4 + dVar4 * dVar6 * (dVar6 * 0.008333329385889463 + -0.16666666641626524);
    }
  }
  *in__r3 = fVar1;
  fVar2 = (float)dVar6;
LAB_000549a4:
  in__r3[1] = fVar2;
  return;
}

