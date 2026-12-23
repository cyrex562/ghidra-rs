
/* WARNING: Unknown calling convention */

f64 cosh(f64 x)

{
  ulonglong uVar1;
  ulonglong in_r4;
  double x_00;
  f64 fVar2;
  uint local_18;
  
                    /* Unresolved local var: u64 u@[???]
                       Unresolved local var: u32 w@[???]
                       Unresolved local var: f64 ax@[???] */
  if ((double)x == 0.0) {
    uVar1 = 0x10000;
  }
  else {
    local_18 = (uint)((ulonglong)x >> 0x20);
    x_00 = ABS((double)x);
    if ((local_18 & 0x7fffffff) < 0x3fe62e42) {
      in_r4 = 0x10000;
                    /* Unresolved local var: f64 t@[???] */
      uVar1 = (ulonglong)(local_18 >> 0x14) & 0x7ff;
      if (0x3e4 < uVar1) {
        fVar2 = expm1__func_127((f64)x_00);
        uVar1 = (ulonglong)fVar2 >> 0x20;
        in_r4 = (ulonglong)fVar2 & 0xffffffff;
      }
    }
    else if ((local_18 & 0x7fffffff) < 0x40862e42) {
                    /* Unresolved local var: f64 t@[???] */
      fVar2 = exp((f64)x_00);
      in_r4 = (ulonglong)fVar2 & 0xffffffff;
      uVar1 = 0x10000;
    }
    else {
                    /* Unresolved local var: u32 k@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: f64 scale@[???] */
      fVar2 = exp((f64)(x_00 + -1416.0996898839683));
      in_r4 = (ulonglong)fVar2 & 0xffffffff;
      uVar1 = 0x10000;
    }
  }
  return (f64)CONCAT44((int)uVar1,(int)in_r4);
}

