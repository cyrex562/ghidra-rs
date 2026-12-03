
i32 __modsi3(i32 n,i32 d)

{
  uint uVar1;
  u32 uVar2;
  u32 d_00;
  
                    /* Unresolved local var: i32 abs_n@[???]
                       Unresolved local var: i32 abs_d@[???]
                       Unresolved local var: u32 res@[???] */
  uVar2 = n;
  if (n < 0) {
    uVar2 = -n;
  }
  d_00 = d;
  if (d < 0) {
    d_00 = -d;
  }
  uVar2 = __aeabi_uidiv(uVar2,d_00);
  uVar1 = (d ^ n) >> 0x1f;
  return (uVar1 - (uVar2 ^ uVar1)) * d + n;
}

