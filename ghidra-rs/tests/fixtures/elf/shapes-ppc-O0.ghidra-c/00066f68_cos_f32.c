
/* WARNING: Unknown calling convention */

f32 cos_f32(f32 x)

{
  float fVar1;
  float fVar2;
  uint uVar3;
  usize prec;
  double dVar4;
  undefined4 in_f1;
  double dVar5;
  double local_18;
  undefined1 local_10 [16];
  
                    /* Unresolved local var: f64 c1pio2@[???]
                       Unresolved local var: f64 c2pio2@[???]
                       Unresolved local var: f64 c3pio2@[???]
                       Unresolved local var: f64 c4pio2@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: f64 y@[???] */
  dVar4 = (double)CONCAT44(x,in_f1);
  fVar1 = (float)dVar4;
  fVar2 = ABS(fVar1);
  if ((uint)fVar2 < 0x3f490fdb) {
    if (((uint)fVar1 >> 0x17 & 0xff) < 0x73) {
      return 9.18355e-41;
    }
  }
  else if ((uint)fVar2 < 0x407b53d2) {
    if (0x4016cbe3 < (uint)fVar2) {
      return 9.18355e-41;
    }
  }
  else if (0x40e231d5 < (uint)fVar2) {
    uVar3 = (uint)fVar1 >> 0x17 & 0xff;
    if (0xfe < uVar3) {
      return (f32)fVar2;
    }
                    /* Unresolved local var: f64[1] tx@[???]
                       Unresolved local var: f64[1] ty@[???]
                       Unresolved local var: f64 fn@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: u32 e0@[???]
                       Unresolved local var: u32 ui@[???]
                       Unresolved local var: u32 ix@[???] */
    if ((uint)fVar2 < 0x4dc90fdb) {
      dVar5 = dVar4 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
      uVar3 = (uint)dVar5;
      dVar4 = dVar4 + dVar5 * -1.5707963109016418 + dVar5 * -1.5893254773528196e-08;
      if (-0.7853981852531433 <= dVar4) {
        if (0.7853981852531433 < dVar4) {
          uVar3 = uVar3 + 1;
        }
      }
      else {
        uVar3 = uVar3 - 1;
      }
    }
    else {
      prec = uVar3 - 0x96;
      local_18 = (double)(float)((int)fVar2 + prec * -0x800000);
      uVar3 = rem_pio2_large((i32)&local_18,(i32)local_10,prec);
      if ((int)fVar1 < 0) {
        uVar3 = -uVar3;
      }
    }
    if ((1 < (uVar3 & 3)) && ((uVar3 & 3) == 2)) {
      return 9.18355e-41;
    }
  }
  return 9.18355e-41;
}

