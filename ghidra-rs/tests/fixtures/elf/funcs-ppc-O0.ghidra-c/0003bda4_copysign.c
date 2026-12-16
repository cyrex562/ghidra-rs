
/* WARNING: Unknown calling convention */

f64 copysign(f64 x,f64 y)

{
  undefined4 in__r4;
  undefined1 local_10;
  
                    /* Unresolved local var: u64 sgn@[???]
                       Unresolved local var: u64 sign_bit_mask@[???] */
  local_10 = (undefined1)((ulonglong)y >> 0x38);
  if (((ulonglong)y & 0x8000000000000000) == 0) {
    return (f64)((ulonglong)CONCAT14(local_10,in__r4) & 0x80ffffffff);
  }
  return (f64)((ulonglong)CONCAT14(local_10,in__r4) & 0x80ffffffff);
}

