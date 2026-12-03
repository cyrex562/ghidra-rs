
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
    dVar5 = (0.7853981633974483 - ABS((double)x)) + 3.061616997868383e-17;
    fVar4 = x;
    if (0x3fe59427 < uVar2) {
      fVar4 = (f64)dVar5;
    }
    dVar7 = (double)fVar4 * (double)fVar4;
    dVar6 = dVar7 * dVar7;
    dVar6 = dVar7 * ((double)fVar4 * dVar7 *
                     (dVar6 * (dVar6 * (dVar6 * (dVar6 * (dVar6 * -1.8558637485527546e-05 +
                                                         7.817944429395571e-05) +
                                                0.0005880412408202641) + 0.0035920791075913124) +
                              0.021869488294859542) + 0.13333333333320124 +
                     dVar7 * (dVar6 * (dVar6 * (dVar6 * (dVar6 * (dVar6 * 2.590730518636337e-05 +
                                                                 7.140724913826082e-05) +
                                                        0.0002464631348184699) +
                                               0.0014562094543252903) + 0.0088632398235993) +
                             0.05396825397622605)) + 0.0) + 0.0 +
            (double)fVar4 * dVar7 * 0.3333333333333341;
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
      local_18 = (0.7853981633974483 - ABS(local_18)) + (3.061616997868383e-17 - local_10);
      local_10 = 0.0;
    }
    dVar5 = local_18 * local_18;
    dVar6 = dVar5 * dVar5;
    dVar5 = local_10 +
            dVar5 * (local_10 +
                    local_18 * dVar5 *
                    (dVar6 * (dVar6 * (dVar6 * (dVar6 * (dVar6 * -1.8558637485527546e-05 +
                                                        7.817944429395571e-05) +
                                               0.0005880412408202641) + 0.0035920791075913124) +
                             0.021869488294859542) + 0.13333333333320124 +
                    dVar5 * (dVar6 * (dVar6 * (dVar6 * (dVar6 * (dVar6 * 2.590730518636337e-05 +
                                                                7.140724913826082e-05) +
                                                       0.0002464631348184699) +
                                              0.0014562094543252903) + 0.0088632398235993) +
                            0.05396825397622605))) + local_18 * dVar5 * 0.3333333333333341;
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

