
/* WARNING: Unknown calling convention */

f64 cos_f64(f64 x)

{
  uint uVar1;
  double dVar2;
  double dVar3;
  double dVar4;
  double local_18;
  double local_10;
  
                    /* Unresolved local var: f64[2] y@[DW_OP_breg13(sp): +8]
                       Unresolved local var: u64 ix@[???]
                       Unresolved local var: i32 n@[???] */
  uVar1 = (uint)((ulonglong)x >> 0x20) & 0x7fffffff;
  if (0x3fe921fb < uVar1) {
    if (0x7fefffff < uVar1) {
      return (f64)((double)x - (double)x);
    }
    uVar1 = rem_pio2(x,(f64 (*) [2])&local_18);
    dVar2 = local_18 * local_18;
    dVar4 = dVar2 * dVar2;
    switch(uVar1 & 3) {
    case 0:
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 hz@[???]
                       Unresolved local var: f64 w@[???] */
      dVar3 = 1.0 - dVar2 * 0.5;
      return (f64)(dVar3 + ((1.0 - dVar3) - dVar2 * 0.5) +
                           (dVar2 * (dVar4 * dVar4 *
                                     (DAT_00046df0 + dVar2 * (DAT_00046dd8 + dVar2 * DAT_00046dd0))
                                    + dVar2 * (DAT_00046df8 +
                                              dVar2 * (DAT_00046de8 + dVar2 * DAT_00046de0))) -
                           local_18 * local_10));
    case 1:
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???] */
      return (f64)-(local_18 -
                   ((dVar2 * (local_10 * 0.5 -
                             local_18 * dVar2 *
                             (DAT_00046dc0 + dVar2 * (DAT_00046da8 + dVar2 * DAT_00046da0) +
                             dVar2 * dVar4 * (DAT_00046db8 + dVar2 * DAT_00046db0))) - local_10) +
                   local_18 * dVar2 * DAT_00046dc8));
    case 2:
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 hz@[???]
                       Unresolved local var: f64 w@[???] */
      dVar3 = 1.0 - dVar2 * 0.5;
      return (f64)-(dVar3 + ((1.0 - dVar3) - dVar2 * 0.5) +
                            (dVar2 * (dVar4 * dVar4 *
                                      (DAT_00046df0 + dVar2 * (DAT_00046dd8 + dVar2 * DAT_00046dd0))
                                     + dVar2 * (DAT_00046df8 +
                                               dVar2 * (DAT_00046de8 + dVar2 * DAT_00046de0))) -
                            local_18 * local_10));
    case 3:
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???] */
      return (f64)(local_18 -
                  ((dVar2 * (local_10 * 0.5 -
                            local_18 * dVar2 *
                            (DAT_00046dc0 + dVar2 * (DAT_00046da8 + dVar2 * DAT_00046da0) +
                            dVar2 * dVar4 * (DAT_00046db8 + dVar2 * DAT_00046db0))) - local_10) +
                  local_18 * dVar2 * DAT_00046dc8));
    }
  }
  if (uVar1 < 0x3e46a09e) {
    return 1.0;
  }
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 hz@[???]
                       Unresolved local var: f64 w@[???] */
  dVar2 = (double)x * (double)x;
  dVar4 = 1.0 - dVar2 * 0.5;
  return (f64)(dVar4 + ((1.0 - dVar4) - dVar2 * 0.5) +
                       (double)x * DAT_00046e00 +
                       dVar2 * (dVar2 * dVar2 * dVar2 * dVar2 *
                                (DAT_00046df0 + dVar2 * (DAT_00046dd8 + dVar2 * DAT_00046dd0)) +
                               dVar2 * (DAT_00046df8 + dVar2 * (DAT_00046de8 + dVar2 * DAT_00046de0)
                                       )));
}

