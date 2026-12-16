
/* WARNING: Unknown calling convention */

f64 tanh(f64 x)

{
  ulonglong uVar1;
  double dVar2;
  f64 fVar3;
  undefined4 local_28;
  uint local_18;
  
                    /* Unresolved local var: u64 u@[???]
                       Unresolved local var: u64 ux@[???]
                       Unresolved local var: u32 w@[???]
                       Unresolved local var: f64 ax@[???]
                       Unresolved local var: bool sign@[???]
                       Unresolved local var: f64 t@[???] */
  dVar2 = ABS((double)x);
  local_18 = (uint)((ulonglong)dVar2 >> 0x20);
  local_28 = (undefined4)((ulonglong)x >> 0x20);
  if (local_18 < 0x3fe193eb) {
    uVar1 = 0x3fd058ae;
    if (local_18 < 0x3fd058af) {
      if (((ulonglong)dVar2 & 0xfff0000000000000) != 0) {
        fVar3 = expm1__func_127((f64)(dVar2 * -2.0));
        uVar1 = (ulonglong)fVar3 & 0xffffffff;
        local_28 = (undefined4)((ulonglong)x >> 0x20);
      }
    }
    else {
      fVar3 = expm1__func_127((f64)(dVar2 + dVar2));
      uVar1 = (ulonglong)fVar3 & 0xffffffff;
      local_28 = (undefined4)((ulonglong)x >> 0x20);
    }
  }
  else {
    uVar1 = 0x40340000;
    if (local_18 < 0x40340001) {
      fVar3 = expm1__func_127((f64)(dVar2 + dVar2));
      uVar1 = (ulonglong)fVar3 & 0xffffffff;
      local_28 = (undefined4)((ulonglong)x >> 0x20);
    }
  }
  return (f64)CONCAT44(local_28,(int)uVar1);
}

