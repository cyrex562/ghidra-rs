
f64 tan_f64(f64 x)

{
  bool bVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  f64 (*in_a2) [2];
  double in_f0_1;
  double dVar5;
  double dVar6;
  double dVar7;
  double local_20;
  double local_18;
  
                    /* Unresolved local var: f64[2] y@[DW_OP_breg29(sp): +16]
                       Unresolved local var: u64 ix@[???]
                       Unresolved local var: i32 n@[???] */
  uVar4 = (uint)((ulonglong)in_f0_1 >> 0x20);
  uVar3 = uVar4 & 0x7fffffff;
  if (uVar3 < 0x3fe921fc) {
    if (0xf8 < uVar3 >> 0x16) {
                    /* Unresolved local var: f64 x@[???]
                       Unresolved local var: f64 y@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 a@[???]
                       Unresolved local var: f64 w0@[???]
                       Unresolved local var: f64 a0@[???]
                       Unresolved local var: bool big@[???] */
      bVar1 = (uVar4 & 0x7ffffff8) < 0x3fe59428;
      if (bVar1) {
        dVar6 = in_f0_1;
      }
      else {
        uVar4 = uVar4 >> 0x1f;
        dVar6 = (0.7853981633974483 - ABS(in_f0_1)) + 3.061616997868383e-17;
      }
      dVar5 = dVar6 * dVar6;
      dVar7 = dVar5 * dVar5;
      dVar5 = dVar6 * dVar5 * 0.3333333333333341 +
              dVar5 * (dVar6 * dVar5 *
                       (dVar5 * (dVar7 * (dVar7 * (dVar7 * (dVar7 * (dVar7 * 2.590730518636337e-05 +
                                                                    7.140724913826082e-05) +
                                                           0.0002464631348184699) +
                                                  0.0014562094543252903) + 0.0088632398235993) +
                                0.05396825397622605) +
                       dVar7 * (dVar7 * (dVar7 * (dVar7 * (dVar7 * -1.8558637485527546e-05 +
                                                          7.817944429395571e-05) +
                                                 0.0005880412408202641) + 0.0035920791075913124) +
                               0.021869488294859542) + 0.13333333333320124) + 0.0) + 0.0;
      in_f0_1 = dVar6 + dVar5;
      if (!bVar1) {
        dVar6 = dVar6 + (dVar5 - (in_f0_1 * in_f0_1) / (in_f0_1 + 1.0));
        in_f0_1 = 1.0 - (dVar6 + dVar6);
        if ((uVar4 & 1) != 0) {
          in_f0_1 = -in_f0_1;
        }
      }
    }
  }
  else if (uVar3 >> 0x14 < 0x7ff) {
    uVar3 = rem_pio2(x,in_a2);
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 a@[???]
                       Unresolved local var: f64 w0@[???]
                       Unresolved local var: f64 a0@[???]
                       Unresolved local var: u32 hx@[???]
                       Unresolved local var: f64 y@[???]
                       Unresolved local var: f64 x@[???]
                       Unresolved local var: bool big@[???] */
    uVar4 = (uint)((ulonglong)local_20 >> 0x20);
    bVar1 = (uVar4 & 0x7ffffff8) < 0x3fe59428;
    if (!bVar1) {
      uVar4 = uVar4 >> 0x1f;
      if ((longlong)local_20 < 0) {
        local_18 = -local_18;
      }
      local_20 = (0.7853981633974483 - ABS(local_20)) + (3.061616997868383e-17 - local_18);
      local_18 = 0.0;
    }
    dVar6 = local_20 * local_20;
    dVar5 = dVar6 * dVar6;
    dVar6 = local_20 * dVar6 * 0.3333333333333341 +
            dVar6 * (local_20 * dVar6 *
                     (dVar6 * (dVar5 * (dVar5 * (dVar5 * (dVar5 * (dVar5 * 2.590730518636337e-05 +
                                                                  7.140724913826082e-05) +
                                                         0.0002464631348184699) +
                                                0.0014562094543252903) + 0.0088632398235993) +
                              0.05396825397622605) +
                     dVar5 * (dVar5 * (dVar5 * (dVar5 * (dVar5 * -1.8558637485527546e-05 +
                                                        7.817944429395571e-05) +
                                               0.0005880412408202641) + 0.0035920791075913124) +
                             0.021869488294859542) + 0.13333333333320124) + local_18) + local_18;
    in_f0_1 = local_20 + dVar6;
    if (bVar1) {
      if ((uVar3 & 1) != 0) {
        dVar5 = (double)((ulonglong)(-1.0 / in_f0_1) & 0xffffffff00000000);
        in_f0_1 = (-1.0 / in_f0_1) *
                  ((dVar6 - ((double)((ulonglong)in_f0_1 & 0xffffffff00000000) - local_20)) * dVar5
                  + (double)((ulonglong)in_f0_1 & 0xffffffff00000000) * dVar5 + 1.0) + dVar5;
      }
    }
    else {
      iVar2 = 8;
      if ((uVar3 & 1) != 0) {
        iVar2 = 0;
      }
      dVar6 = local_20 +
              (dVar6 - (in_f0_1 * in_f0_1) / (*(double *)((int)&_CPI110_17 + iVar2) + in_f0_1));
      in_f0_1 = *(double *)((int)&_CPI110_17 + iVar2) - (dVar6 + dVar6);
      if ((uVar4 & 1) != 0) {
        in_f0_1 = -in_f0_1;
      }
    }
  }
  else {
    in_f0_1 = in_f0_1 - in_f0_1;
  }
  return (f64)in_f0_1;
}

