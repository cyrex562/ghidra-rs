
i32 rem_pio2f(f32 x,f64 *y)

{
  float fVar1;
  double *in_a0;
  usize prec;
  float in_f0;
  double dVar2;
  double dVar3;
  double dVar4;
  int iVar5;
  double local_20;
  double local_18;
  
                    /* Unresolved local var: f64[1] tx@[DW_OP_breg29(sp): 0]
                       Unresolved local var: f64[1] ty@[DW_OP_breg29(sp): +8]
                       Unresolved local var: u32 ui@[???]
                       Unresolved local var: f64 fn@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: u32 e0@[???] */
  fVar1 = ABS(in_f0);
  if ((uint)fVar1 < 0x4dc90fdb) {
    dVar2 = (double)in_f0;
    dVar3 = dVar2 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    iVar5 = (int)dVar3;
    dVar4 = dVar3 * -1.5893254773528196e-08 + dVar3 * -1.5707963109016418 + dVar2;
    *in_a0 = dVar4;
    if (dVar4 < -0.7853981852531433) {
      iVar5 = iVar5 + -1;
      *in_a0 = (dVar3 + -1.0) * -1.5893254773528196e-08 +
               (dVar3 + -1.0) * -1.5707963109016418 + dVar2;
    }
    else if (0.7853981852531433 < dVar4) {
      iVar5 = iVar5 + 1;
      *in_a0 = (dVar3 + 1.0) * -1.5893254773528196e-08 + (dVar3 + 1.0) * -1.5707963109016418 + dVar2
      ;
    }
  }
  else if ((uint)fVar1 >> 0x17 < 0xff) {
    prec = ((uint)fVar1 >> 0x17) - 0x96;
    local_20 = (double)(float)((int)fVar1 + prec * -0x800000);
    iVar5 = rem_pio2_large((i32)&local_20,(i32)&local_18,prec);
    if ((int)in_f0 < 0) {
      iVar5 = -iVar5;
      *in_a0 = -local_18;
    }
    else {
      *in_a0 = local_18;
    }
  }
  else {
    iVar5 = 0;
    *in_a0 = (double)(in_f0 - in_f0);
  }
  return iVar5;
}

