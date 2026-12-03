
/* WARNING: Unknown calling convention */

f64 tan_f64(f64 x)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  f64 fVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double local_18;
  double local_10;
  
                    /* Unresolved local var: f64[2] y@[DW_OP_breg13(sp): +16]
                       Unresolved local var: u64 ix@[???]
                       Unresolved local var: i32 n@[???] */
  uVar2 = (uint)((ulonglong)x >> 0x20);
  uVar3 = uVar2 & 0x7fffffff;
  if (uVar3 < 0x3fe921fc) {
    if (uVar3 < 0x3e400000) {
      if (uVar3 < 0x100000) {
        return x;
      }
      return x;
    }
                    /* Unresolved local var: f64 x@[???]
                       Unresolved local var: f64 y@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 a@[???]
                       Unresolved local var: f64 w0@[???]
                       Unresolved local var: f64 a0@[???] */
    uVar2 = uVar2 & 0x7ffffff8;
    dVar5 = (DAT_0002c5a0 - ABS((double)x)) + DAT_0002c5a8;
    fVar4 = x;
    if (0x3fe59427 < uVar2) {
      fVar4 = (f64)dVar5;
    }
    dVar7 = (double)fVar4 * (double)fVar4;
    dVar6 = dVar7 * dVar7;
    dVar6 = dVar7 * ((double)fVar4 * dVar7 *
                     (DAT_0002c608 +
                      dVar6 * (DAT_0002c5f8 +
                              dVar6 * (DAT_0002c5e8 +
                                      dVar6 * (DAT_0002c5d8 +
                                              dVar6 * (DAT_0002c5c8 + dVar6 * DAT_0002c5c0)))) +
                     dVar7 * (DAT_0002c600 +
                             dVar6 * (DAT_0002c5f0 +
                                     dVar6 * (DAT_0002c5e0 +
                                             dVar6 * (DAT_0002c5d0 +
                                                     dVar6 * (DAT_0002c5b8 + dVar6 * DAT_0002c5b0)))
                                     ))) + 0.0) + 0.0 + (double)fVar4 * dVar7 * DAT_0002c610;
    fVar4 = (f64)((double)fVar4 + dVar6);
    if (0x3fe59427 < uVar2) {
      dVar5 = dVar5 + (dVar6 - ((double)fVar4 * (double)fVar4) / ((double)fVar4 + 1.0));
      dVar5 = 1.0 - (dVar5 + dVar5);
      if ((longlong)x < 0) {
        dVar5 = -dVar5;
      }
      return (f64)dVar5;
    }
  }
  else {
    if (0x7fefffff < uVar3) {
      return (f64)((double)x - (double)x);
    }
    uVar3 = rem_pio2(x,(f64 (*) [2])&local_18);
                    /* Unresolved local var: f64 y@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 a@[???]
                       Unresolved local var: f64 w0@[???]
                       Unresolved local var: f64 a0@[???]
                       Unresolved local var: u32 hx@[???]
                       Unresolved local var: f64 x@[???]
                       Unresolved local var: bool big@[???] */
    uVar2 = (uint)((ulonglong)local_18 >> 0x20);
    bVar1 = 0x3fe59427 < (uVar2 & 0x7ffffff8);
    if (bVar1) {
      uVar2 = uVar2 >> 0x1f;
      if ((longlong)local_18 < 0) {
        local_10 = -local_10;
      }
      local_18 = (DAT_0002c5a0 - ABS(local_18)) + (DAT_0002c5a8 - local_10);
      local_10 = 0.0;
    }
    dVar5 = local_18 * local_18;
    dVar6 = dVar5 * dVar5;
    dVar5 = local_10 +
            dVar5 * (local_10 +
                    local_18 * dVar5 *
                    (DAT_0002c608 +
                     dVar6 * (DAT_0002c5f8 +
                             dVar6 * (DAT_0002c5e8 +
                                     dVar6 * (DAT_0002c5d8 +
                                             dVar6 * (DAT_0002c5c8 + dVar6 * DAT_0002c5c0)))) +
                    dVar5 * (DAT_0002c600 +
                            dVar6 * (DAT_0002c5f0 +
                                    dVar6 * (DAT_0002c5e0 +
                                            dVar6 * (DAT_0002c5d0 +
                                                    dVar6 * (DAT_0002c5b8 + dVar6 * DAT_0002c5b0))))
                            ))) + local_18 * dVar5 * DAT_0002c610;
    fVar4 = (f64)(local_18 + dVar5);
    if (bVar1) {
      dVar6 = -1.0;
      if ((uVar3 & 1) == 0) {
        dVar6 = 1.0;
      }
      local_18 = local_18 + (dVar5 - ((double)fVar4 * (double)fVar4) / (dVar6 + (double)fVar4));
      dVar6 = dVar6 - (local_18 + local_18);
      if ((uVar2 & 1) != 0) {
        dVar6 = -dVar6;
      }
      return (f64)dVar6;
    }
    if ((uVar3 & 1) != 0) {
      dVar6 = (double)((ulonglong)(-1.0 / (double)fVar4) & 0xffffffff00000000);
      fVar4 = (f64)(dVar6 + (-1.0 / (double)fVar4) *
                            ((double)((ulonglong)fVar4 & 0xffffffff00000000) * dVar6 + 1.0 +
                            (dVar5 - ((double)((ulonglong)fVar4 & 0xffffffff00000000) - local_18)) *
                            dVar6));
    }
  }
  return fVar4;
}

