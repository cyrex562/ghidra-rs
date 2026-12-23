
/* WARNING: Unknown calling convention */

f32 expm1__func_156(f32 x)

{
  float fVar1;
  float *pfVar2;
  uint uVar3;
  float fVar4;
  undefined4 in_f1;
  double dVar5;
  undefined1 local_c [12];
  
  dVar5 = (double)CONCAT44(x,in_f1);
                    /* Unresolved local var: f32 o_threshold@[???]
                       Unresolved local var: f32 ln2_hi@[???]
                       Unresolved local var: f32 ln2_lo@[???]
                       Unresolved local var: f32 invln2@[???]
                       Unresolved local var: f32 Q1@[???]
                       Unresolved local var: f32 Q2@[???]
                       Unresolved local var: f32 x@[???]
                       Unresolved local var: u32 ux@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u32 hx@[???]
                       Unresolved local var: f32 hi@[???]
                       Unresolved local var: f32 lo@[???]
                       Unresolved local var: f32 c@[???]
                       Unresolved local var: i32 k@[???]
                       Unresolved local var: f32 hfx@[???]
                       Unresolved local var: f32 hxs@[???]
                       Unresolved local var: f32 r1@[???]
                       Unresolved local var: f32 t@[???]
                       Unresolved local var: f32 e@[???]
                       Unresolved local var: f32 twopk@[???]
                       Unresolved local var: f32 uf@[???] */
  if (NAN(dVar5)) {
    return 9.18355e-41;
  }
  fVar1 = (float)dVar5;
  if (dVar5 == -INFINITY) {
    return 9.18355e-41;
  }
  fVar4 = ABS(fVar1);
  if ((uint)fVar4 < 0x4195b844) {
    if ((uint)fVar4 < 0x3eb17219) {
      if (((uint)fVar1 >> 0x18 & 0x7f) < 0x33) {
        if (((uint)fVar1 & 0x7f800000) == 0) {
          return (f32)local_c;
        }
        return (f32)((uint)fVar1 & 0x7f800000);
      }
      uVar3 = 0;
      goto LAB_0003f330;
    }
    if (0x3f851591 < (uint)fVar4) goto LAB_0003f290;
    if ((int)fVar1 < 0) {
      fVar4 = -9.058001e-06;
      uVar3 = 0xffffffff;
      fVar1 = (float)(dVar5 + 0.6931381225585938);
    }
    else {
      uVar3 = 1;
      fVar4 = 9.058001e-06;
      fVar1 = (float)(dVar5 + -0.6931381225585938);
    }
  }
  else {
    if (0x7f800000 < (uint)fVar4) {
      return (f32)fVar1;
    }
    if ((int)fVar1 < 0) {
      return 9.18355e-41;
    }
    if (88.7216796875 < dVar5) {
      return 9.18355e-41;
    }
LAB_0003f290:
                    /* Unresolved local var: f32 kf@[???]
                       Unresolved local var: f32 t@[???] */
    if (((uint)(float)dVar5 & 0x80000000) == 0) {
      pfVar2 = (float *)&DAT_000102b8;
    }
    else {
      pfVar2 = (float *)&DAT_00010250;
    }
    uVar3 = (uint)((float)(dVar5 * 1.4426950216293335) + *pfVar2);
    fVar4 = (float)((double)CONCAT44(0x43300000,uVar3 ^ 0x80000000) - 4503601774854144.0);
    fVar1 = (float)(dVar5 + (double)(fVar4 * -0.6931381));
    fVar4 = fVar4 * 9.058001e-06;
  }
  dVar5 = (double)(fVar1 - fVar4);
LAB_0003f330:
  if (uVar3 == 0) {
    return 0.0;
  }
  if (uVar3 == 1) {
    if (dVar5 < -0.25) {
      return 9.18355e-41;
    }
    return 9.18355e-41;
  }
  if (uVar3 == 0xffffffff) {
    return 9.18355e-41;
  }
  if (0x38 < uVar3) {
    return 9.18355e-41;
  }
  if (uVar3 < 0x17) {
    return 9.18355e-41;
  }
  return 9.18355e-41;
}

