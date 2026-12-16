
/* WARNING: Unknown calling convention */

f64 log_f64(f64 x)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint local_10;
  undefined4 uStack_c;
  
  local_10 = (uint)((ulonglong)x >> 0x20);
                    /* Unresolved local var: i64 ix@[???]
                       Unresolved local var: i64 LO@[???]
                       Unresolved local var: i64 HI@[???]
                       Unresolved local var: compiler_rt.log.log_f64__struct_59 tmp@[???]
                       Unresolved local var: i64 iz@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 invc@[???]
                       Unresolved local var: f64 logc@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 kd@[???]
                       Unresolved local var: f64 r2@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 hi@[???]
                       Unresolved local var: f64 lo@[???]
                       Unresolved local var: f64 y@[???] */
  uVar1 = (ulonglong)local_10;
                    /* Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 rhi@[???]
                       Unresolved local var: f64 rlo@[???]
                       Unresolved local var: f64 r2@[???]
                       Unresolved local var: f64 r3@[???]
                       Unresolved local var: f64 y@[???]
                       Unresolved local var: f64 hi@[???]
                       Unresolved local var: f64 lo@[???] */
  uStack_c = SUB84(x,0);
  uVar2 = (ulonglong)x & 0xffffffff;
  if ((uVar1 - 0x3fee0000 & 0xffffffff) >> 8 < 0x309) {
    if (uVar2 == 0 && uVar1 == 0x3ff00000) {
      return (f64)CONCAT44(0x10000,uStack_c);
    }
  }
  else {
    if ((uVar1 - 0x7ff00000 & 0xffffffff) >> 0x15 < 0x401) {
      if ((double)x == 0.0) {
        return (f64)CONCAT44(0x10000,uStack_c);
      }
      uVar3 = uVar2 | uVar1 ^ 0x7ff00000;
      uVar2 = 0;
      if (uVar3 == 0) goto LAB_0005ec00;
      if (((longlong)x < 0) || (uVar3 = 0x7ff00000, (local_10 & 0x7ff00000) == 0x7ff00000)) {
        return (f64)CONCAT44(0x10000,(int)uVar3);
      }
    }
    uVar2 = 0x10000;
  }
  uVar1 = 0x10000;
LAB_0005ec00:
  return (f64)CONCAT44((int)uVar1,(int)uVar2);
}

