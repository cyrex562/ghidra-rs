
/* WARNING: Unknown calling convention */

void sincos_f32(f32 x)

{
  f32 *in_r0;
  uint uVar1;
  f32 fVar2;
  double *pdVar3;
  f32 fVar4;
  double dVar5;
  double dVar6;
  double dVar7;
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
  fVar2 = (f32)ABS((float)x);
  if ((uint)fVar2 < 0x3f490fdb) {
    if ((uint)fVar2 < 0x39800000) {
      *in_r0 = x;
      in_r0[1] = 1.0;
      return;
    }
    dVar5 = (double)(float)x;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 s@[???] */
    dVar6 = dVar5 * dVar5;
    dVar7 = dVar6 * dVar6;
    dVar8 = dVar6 * dVar5;
LAB_00034db8:
    dVar11 = dVar6 * DAT_00035158;
    dVar9 = DAT_00035178 + dVar6 * DAT_00035170;
    dVar10 = dVar7 * DAT_00035180;
    *in_r0 = (f32)(float)(dVar5 + dVar8 * (DAT_00035168 + dVar6 * DAT_00035160) +
                         dVar8 * dVar7 * (DAT_00035190 + dVar6 * DAT_00035188));
    in_r0[1] = (f32)(float)(dVar11 + 1.0 + dVar10 + dVar6 * dVar7 * dVar9);
    return;
  }
  if ((uint)fVar2 < 0x407b53d2) {
    if (0x4016cbe3 < (uint)fVar2) {
      pdVar3 = (double *)&DAT_000351b8;
      if ((uint)x < 0x80000000) {
        pdVar3 = (double *)&DAT_000351c0;
      }
      dVar7 = *pdVar3 + (double)(float)x;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
      dVar8 = dVar7 * dVar7;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 r@[???] */
      dVar5 = dVar8 * DAT_00035158;
      dVar11 = dVar8 * dVar8;
      dVar10 = DAT_00035178 + dVar8 * DAT_00035170;
      dVar6 = dVar11 * DAT_00035180;
      *in_r0 = (f32)-(float)(dVar7 + dVar7 * dVar8 * (DAT_00035168 + dVar8 * DAT_00035160) +
                            dVar7 * dVar8 * dVar11 * (DAT_00035190 + dVar8 * DAT_00035188));
      in_r0[1] = (f32)-(float)(dVar5 + 1.0 + dVar6 + dVar8 * dVar11 * dVar10);
      return;
    }
    dVar5 = DAT_000350e8;
    if (-1 < (int)x) {
      dVar5 = DAT_000350e8 - (double)(float)x;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
      dVar6 = dVar5 * dVar5;
                    /* Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???] */
      dVar8 = DAT_00035110 + dVar6 * DAT_00035108;
      dVar7 = dVar6 * dVar6;
      dVar11 = DAT_00035130 + dVar6 * DAT_00035120;
      *in_r0 = (f32)(float)(dVar6 * DAT_00035118 + 1.0 + dVar7 * DAT_00035138 +
                           dVar6 * dVar7 * (DAT_00035128 + dVar6 * DAT_000350e0));
      in_r0[1] = (f32)(float)(dVar5 + dVar5 * dVar6 * dVar8 + dVar5 * dVar6 * dVar7 * dVar11);
      return;
    }
  }
  else {
    if (0x40e231d5 < (uint)fVar2) {
      if (0xfe < (uint)fVar2 >> 0x17) {
                    /* Unresolved local var: f32 result@[???] */
        *in_r0 = (f32)((float)x - (float)x);
        in_r0[1] = (f32)((float)x - (float)x);
        return;
      }
      uVar1 = rem_pio2f(x,(f64 *)&local_18);
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
      dVar5 = local_18 * local_18;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 r@[???] */
      dVar6 = dVar5 * dVar5;
      fVar4 = (f32)(float)(dVar5 * DAT_00035158 + 1.0 + dVar6 * DAT_00035180 +
                          dVar5 * dVar6 * (DAT_00035178 + dVar5 * DAT_00035170));
      fVar2 = (f32)(float)(local_18 + local_18 * dVar5 * (DAT_00035168 + dVar5 * DAT_00035160) +
                          local_18 * dVar5 * dVar6 * (DAT_00035190 + dVar5 * DAT_00035188));
      switch(uVar1 & 3) {
      case 1:
        *in_r0 = fVar4;
        in_r0[1] = (f32)-(float)fVar2;
        return;
      case 2:
        fVar4 = (f32)-(float)fVar4;
        fVar2 = (f32)-(float)fVar2;
        break;
      case 3:
        *in_r0 = (f32)-(float)fVar4;
        in_r0[1] = fVar2;
        return;
      }
      *in_r0 = fVar2;
      in_r0[1] = fVar4;
      return;
    }
    if (0x40afeddf < (uint)fVar2) {
      pdVar3 = (double *)&DAT_00035198;
      if ((uint)x < 0x80000000) {
        pdVar3 = (double *)&DAT_000351a0;
      }
      dVar5 = *pdVar3 + (double)(float)x;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???] */
      dVar6 = dVar5 * dVar5;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???] */
      dVar7 = dVar6 * dVar6;
      dVar8 = dVar5 * dVar6;
      goto LAB_00034db8;
    }
    if ((int)x < 0) {
      dVar5 = (double)(float)x + DAT_000351a8;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
      dVar6 = dVar5 * dVar5;
                    /* Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???] */
      dVar7 = DAT_00035168 + dVar6 * DAT_00035160;
      dVar11 = dVar6 * dVar6;
      dVar8 = DAT_00035190 + dVar6 * DAT_00035188;
      *in_r0 = (f32)(float)(dVar6 * DAT_00035158 + 1.0 + dVar11 * DAT_00035180 +
                           dVar6 * dVar11 * (DAT_00035178 + dVar6 * DAT_00035170));
      in_r0[1] = (f32)-(float)(dVar5 + dVar5 * dVar6 * dVar7 + dVar5 * dVar6 * dVar11 * dVar8);
      return;
    }
    dVar5 = DAT_000351b0;
  }
  dVar5 = (double)(float)x + dVar5;
  dVar6 = dVar5 * dVar5;
  dVar8 = DAT_00035168 + dVar6 * DAT_00035160;
  dVar7 = dVar6 * dVar6;
  dVar11 = DAT_00035190 + dVar6 * DAT_00035188;
  *in_r0 = (f32)-(float)(dVar6 * DAT_00035158 + 1.0 + dVar7 * DAT_00035180 +
                        dVar6 * dVar7 * (DAT_00035178 + dVar6 * DAT_00035170));
  in_r0[1] = (f32)(float)(dVar5 + dVar5 * dVar6 * dVar8 + dVar5 * dVar6 * dVar7 * dVar11);
  return;
}

