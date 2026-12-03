
/* WARNING: Unknown calling convention */

void sincos_f64(f64 x)

{
  f64 *in_r0;
  uint uVar1;
  double dVar2;
  f64 fVar3;
  double dVar4;
  f64 fVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  double dVar9;
  double local_20;
  double local_18;
  
                    /* Unresolved local var: f64[2] y@[DW_OP_breg13(sp): +16]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: f64 c@[???]
                       Unresolved local var: f64 s@[???] */
  uVar1 = (uint)((ulonglong)x >> 0x20) & 0x7fffffff;
  if (0x3fe921fb < uVar1) {
    if (0x7fefffff < uVar1) {
                    /* Unresolved local var: f64 result@[???] */
      *in_r0 = (f64)((double)x - (double)x);
      in_r0[1] = (f64)((double)x - (double)x);
      return;
    }
    uVar1 = rem_pio2(x,(f64 (*) [2])&local_20);
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???] */
    dVar2 = local_20 * local_20;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 hz@[???]
                       Unresolved local var: f64 w@[???] */
    dVar6 = dVar2 * dVar2;
    dVar4 = 1.0 - dVar2 * 0.5;
    fVar5 = (f64)(dVar4 + ((1.0 - dVar4) - dVar2 * 0.5) +
                          (dVar2 * (dVar6 * dVar6 *
                                    (DAT_00034c40 + dVar2 * (DAT_00034c18 + dVar2 * DAT_00034c10)) +
                                   dVar2 * (DAT_00034c60 +
                                           dVar2 * (DAT_00034c38 + dVar2 * DAT_00034c30))) -
                          local_20 * local_18));
    fVar3 = (f64)(local_20 -
                 ((dVar2 * (local_18 * 0.5 -
                           local_20 * dVar2 *
                           (DAT_00034c58 + dVar2 * (DAT_00034c28 + dVar2 * DAT_00034c20) +
                           dVar2 * dVar6 * (DAT_00034c50 + dVar2 * DAT_00034c48))) - local_18) +
                 local_20 * dVar2 * DAT_00034c68));
    switch(uVar1 & 3) {
    case 1:
      *in_r0 = fVar5;
      in_r0[1] = (f64)-(double)fVar3;
      return;
    case 2:
      fVar5 = (f64)-(double)fVar5;
      fVar3 = (f64)-(double)fVar3;
      break;
    case 3:
      *in_r0 = (f64)-(double)fVar5;
      in_r0[1] = fVar3;
      return;
    }
    *in_r0 = fVar3;
    in_r0[1] = fVar5;
    return;
  }
  if (uVar1 < 0x3e46a09e) {
    *in_r0 = x;
    in_r0[1] = 1.0;
    return;
  }
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???] */
  dVar2 = (double)x * (double)x;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: f64 hz@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 w@[???] */
  dVar7 = dVar2 * dVar2;
  dVar4 = DAT_00034c40 + dVar2 * (DAT_00034c18 + dVar2 * DAT_00034c10);
  dVar9 = DAT_00034c60 + dVar2 * (DAT_00034c38 + dVar2 * DAT_00034c30);
  dVar6 = (double)x * DAT_00034c70;
  dVar8 = 1.0 - dVar2 * 0.5;
  *in_r0 = (f64)((double)x +
                (double)x * dVar2 *
                (DAT_00034c78 +
                dVar2 * (DAT_00034c58 + dVar2 * (DAT_00034c28 + dVar2 * DAT_00034c20) +
                        dVar2 * dVar7 * (DAT_00034c50 + dVar2 * DAT_00034c48))));
  in_r0[1] = (f64)(dVar8 + ((1.0 - dVar8) - dVar2 * 0.5) +
                           dVar6 + dVar2 * (dVar7 * dVar7 * dVar4 + dVar2 * dVar9));
  return;
}

