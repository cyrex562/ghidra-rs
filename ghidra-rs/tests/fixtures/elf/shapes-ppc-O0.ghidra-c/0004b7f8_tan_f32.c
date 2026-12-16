
/* WARNING: Unknown calling convention */

f32 tan_f32(f32 x)

{
  float fVar1;
  uint uVar2;
  usize prec;
  double dVar3;
  undefined4 in_f1;
  double dVar4;
  undefined1 local_30 [4];
  undefined1 local_2c [12];
  float local_20;
  float local_1c;
  double local_18;
  undefined1 local_10 [16];
  
                    /* Unresolved local var: f64 t1pio2@[???]
                       Unresolved local var: f64 t2pio2@[???]
                       Unresolved local var: f64 t3pio2@[???]
                       Unresolved local var: f64 t4pio2@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: f64 y@[???] */
  dVar3 = (double)CONCAT44(x,in_f1);
  fVar1 = (float)dVar3;
  local_20 = ABS(fVar1);
  if ((uint)local_20 < 0x3f490fdb) {
    uVar2 = (uint)fVar1 >> 0x17 & 0xff;
    if (0x72 < uVar2) {
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 u@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 r0@[???] */
      return (f32)&__init_array_end;
    }
    if (uVar2 == 0) {
      return (f32)local_30;
    }
    return (f32)local_2c;
  }
  if ((uint)local_20 < 0x407b53d2) {
    if (0x4016cbe3 < (uint)local_20) {
LAB_0004ba08:
      return (f32)&__init_array_end;
    }
  }
  else {
    if (0x40e231d5 < (uint)local_20) {
      uVar2 = (uint)fVar1 >> 0x17 & 0xff;
      if (0xfe < uVar2) {
        return (f32)local_20;
      }
                    /* Unresolved local var: f64[1] tx@[???]
                       Unresolved local var: f64[1] ty@[???]
                       Unresolved local var: f64 fn@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: u32 e0@[???]
                       Unresolved local var: u32 ui@[???]
                       Unresolved local var: u32 ix@[???] */
      if ((uint)local_20 < 0x4dc90fdb) {
        dVar4 = dVar3 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
        uVar2 = (uint)dVar4;
        dVar3 = dVar3 + dVar4 * -1.5707963109016418 + dVar4 * -1.5893254773528196e-08;
        if (-0.7853981852531433 <= dVar3) {
          if (0.7853981852531433 < dVar3) {
            uVar2 = uVar2 + 1;
          }
        }
        else {
          uVar2 = uVar2 - 1;
        }
      }
      else {
        prec = uVar2 - 0x96;
        local_20 = (float)((int)local_20 + prec * -0x800000);
        local_18 = (double)local_20;
        local_1c = fVar1;
        uVar2 = rem_pio2_large((i32)&local_18,(i32)local_10,prec);
        if ((int)fVar1 < 0) {
          uVar2 = -uVar2;
        }
      }
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 u@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 r0@[???] */
      if ((uVar2 & 1) == 0) {
        return 0.0;
      }
      return (f32)&__init_array_end;
    }
    if (0x40afeddf < (uint)local_20) goto LAB_0004ba08;
  }
  return (f32)&__init_array_end;
}

