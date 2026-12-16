
/* WARNING: Unknown calling convention */

f64 expm1__func_127(f64 x)

{
  int iVar1;
  uint uVar2;
  float *pfVar3;
  uint in__r4;
  double dVar4;
  double dVar5;
  undefined1 local_14 [4];
  uint local_10;
  
                    /* Unresolved local var: f64 o_threshold@[???]
                       Unresolved local var: f64 ln2_hi@[???]
                       Unresolved local var: f64 ln2_lo@[???]
                       Unresolved local var: f64 invln2@[???]
                       Unresolved local var: f64 Q1@[???]
                       Unresolved local var: f64 Q2@[???]
                       Unresolved local var: f64 Q3@[???]
                       Unresolved local var: f64 Q4@[???]
                       Unresolved local var: f64 Q5@[???]
                       Unresolved local var: f64 x@[???]
                       Unresolved local var: u64 ux@[???]
                       Unresolved local var: u32 hx@[???]
                       Unresolved local var: f64 hi@[???]
                       Unresolved local var: f64 lo@[???]
                       Unresolved local var: f64 c@[???]
                       Unresolved local var: i32 k@[???]
                       Unresolved local var: f64 hfx@[???]
                       Unresolved local var: f64 hxs@[???]
                       Unresolved local var: f64 r1@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 e@[???]
                       Unresolved local var: f64 twopk@[???]
                       Unresolved local var: f64 uf@[???] */
  if (NAN((double)x)) {
    return (f64)CONCAT44(0x10000,in__r4);
  }
  if ((double)x == -INFINITY) {
LAB_0003bfdc:
    uVar2 = 0x10000;
LAB_0003bfe4:
    return (f64)CONCAT44(uVar2,in__r4);
  }
  local_10 = (uint)((ulonglong)x >> 0x20);
  in__r4 = local_10 & 0x7fffffff;
  if (in__r4 < 0x4043687a) {
    if (in__r4 < 0x3fd62e43) {
      uVar2 = local_10 >> 0x14 & 0x7ff;
      if (uVar2 < 0x3c9) {
        if (uVar2 == 0) {
          return (f64)(CONCAT44(local_14,local_10) & 0xffffffff7fffffff);
        }
        goto LAB_0003bfe4;
      }
      uVar2 = 0;
      goto LAB_0003c14c;
    }
    if (0x3ff0a2b1 < in__r4) goto LAB_0003c0b0;
    if ((longlong)x < 0) {
      dVar5 = -1.9082149292705877e-10;
      uVar2 = 0xffffffff;
      dVar4 = (double)x + 0.6931471803691238;
    }
    else {
      uVar2 = 1;
      dVar5 = 1.9082149292705877e-10;
      dVar4 = (double)x + -0.6931471803691238;
    }
  }
  else {
    uVar2 = local_10;
    if (0x7ff00000 < in__r4) goto LAB_0003bfe4;
    if ((longlong)x < 0) goto LAB_0003bfdc;
    if (709.782712893384 < (double)x) {
      return (f64)CONCAT44(0x10000,in__r4);
    }
LAB_0003c0b0:
                    /* Unresolved local var: f64 kf@[???]
                       Unresolved local var: f64 t@[???] */
    if (((ulonglong)x & 0x8000000000000000) == 0) {
      pfVar3 = (float *)&DAT_00010214;
    }
    else {
      pfVar3 = (float *)&DAT_000101ac;
    }
    uVar2 = (uint)((double)x * 1.4426950408889634 + (double)*pfVar3);
    dVar5 = (double)CONCAT44(0x43300000,uVar2 ^ 0x80000000) - 4503601774854144.0;
    dVar4 = (double)x + dVar5 * -0.6931471803691238;
    dVar5 = dVar5 * 1.9082149292705877e-10;
  }
  x = (f64)(dVar4 - dVar5);
LAB_0003c14c:
  if (uVar2 == 0) {
    return 3.23790861658519e-319;
  }
  if (uVar2 == 1) {
    if ((double)x < -0.25) {
      return 1.39067116189079e-309;
    }
    return 1.39067116189079e-309;
  }
  if (uVar2 == 0xffffffff) {
    return 1.39067116189079e-309;
  }
  if (0x38 < uVar2) {
    return 1.39067116189079e-309;
  }
  iVar1 = (0x3ff - uVar2) * 0x100000;
  if (uVar2 < 0x14) {
    return (f64)CONCAT44(0x10000,iVar1);
  }
  return (f64)CONCAT44(0x10000,iVar1);
}

