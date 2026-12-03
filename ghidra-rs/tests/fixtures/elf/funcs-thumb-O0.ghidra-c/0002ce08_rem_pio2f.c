
i32 rem_pio2f(f32 x,f64 *y)

{
  double dVar1;
  double dVar2;
  double dVar3;
  i32 iVar4;
  f32 fVar5;
  int iVar6;
  usize prec;
  double dVar7;
  double dVar8;
  double dVar9;
  double local_20;
  double local_18;
  
  dVar3 = DAT_0002cf88;
  dVar2 = DAT_0002cf80;
                    /* Unresolved local var: f64[1] tx@[DW_OP_breg13(sp): +8]
                       Unresolved local var: f64[1] ty@[DW_OP_breg13(sp): +16]
                       Unresolved local var: f64 fn@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: u32 e0@[???]
                       Unresolved local var: u32 ui@[???] */
  dVar1 = DAT_0002cf78;
  fVar5 = (f32)ABS((float)x);
  if ((uint)fVar5 < 0x4dc90fdb) {
    dVar7 = (double)(float)x;
    dVar8 = DAT_0002cf68 + dVar7 * DAT_0002cf60 + DAT_0002cf70;
    iVar6 = (int)(longlong)dVar8;
    dVar9 = dVar7 + dVar8 * DAT_0002cf78 + dVar8 * DAT_0002cf80;
    *y = (f64)dVar9;
    if (dVar3 <= dVar9) {
      if (DAT_0002cf90 < dVar9) {
        *y = (f64)(dVar7 + (dVar8 + 1.0) * dVar1 + (dVar8 + 1.0) * dVar2);
        return iVar6 + 1;
      }
    }
    else {
      iVar6 = iVar6 + -1;
      *y = (f64)(dVar7 + (dVar8 + -1.0) * dVar1 + (dVar8 + -1.0) * dVar2);
    }
    return iVar6;
  }
  if (0xfe < (uint)fVar5 >> 0x17) {
    *y = (f64)(double)((float)x - (float)x);
    return 0;
  }
  prec = ((uint)fVar5 >> 0x17) - 0x96;
  local_20 = (double)(float)((int)fVar5 + prec * -0x800000);
  iVar4 = rem_pio2_large((i32)&local_20,(i32)&local_18,prec);
  if ((int)x < 0) {
    *y = (f64)-local_18;
    return -iVar4;
  }
  *y = (f64)local_18;
  return iVar4;
}

