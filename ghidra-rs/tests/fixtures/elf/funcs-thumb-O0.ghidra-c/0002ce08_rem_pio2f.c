
i32 rem_pio2f(f32 x,f64 *y)

{
  i32 iVar1;
  f32 fVar2;
  int iVar3;
  usize prec;
  double dVar4;
  double dVar5;
  double dVar6;
  double local_20;
  double local_18;
  
                    /* Unresolved local var: f64[1] tx@[DW_OP_breg13(sp): +8]
                       Unresolved local var: f64[1] ty@[DW_OP_breg13(sp): +16]
                       Unresolved local var: f64 fn@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: u32 e0@[???]
                       Unresolved local var: u32 ui@[???] */
  fVar2 = (f32)ABS((float)x);
  if ((uint)fVar2 < 0x4dc90fdb) {
    dVar4 = (double)(float)x;
    dVar5 = dVar4 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    iVar3 = (int)(longlong)dVar5;
    dVar6 = dVar4 + dVar5 * -1.5707963109016418 + dVar5 * -1.5893254773528196e-08;
    *y = (f64)dVar6;
    if (-0.7853981852531433 <= dVar6) {
      if (0.7853981852531433 < dVar6) {
        *y = (f64)(dVar4 + (dVar5 + 1.0) * -1.5707963109016418 +
                  (dVar5 + 1.0) * -1.5893254773528196e-08);
        return iVar3 + 1;
      }
    }
    else {
      iVar3 = iVar3 + -1;
      *y = (f64)(dVar4 + (dVar5 + -1.0) * -1.5707963109016418 +
                (dVar5 + -1.0) * -1.5893254773528196e-08);
    }
    return iVar3;
  }
  if (0xfe < (uint)fVar2 >> 0x17) {
    *y = (f64)(double)((float)x - (float)x);
    return 0;
  }
  prec = ((uint)fVar2 >> 0x17) - 0x96;
  local_20 = (double)(float)((int)fVar2 + prec * -0x800000);
  iVar1 = rem_pio2_large((i32)&local_20,(i32)&local_18,prec);
  if ((int)x < 0) {
    *y = (f64)-local_18;
    return -iVar1;
  }
  *y = (f64)local_18;
  return iVar1;
}

