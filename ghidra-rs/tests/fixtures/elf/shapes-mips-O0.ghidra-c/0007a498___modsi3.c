
i32 __modsi3(i32 n,i32 d)

{
  uint uVar1;
  uint uVar2;
  
                    /* Unresolved local var: i32 abs_d@[???]
                       Unresolved local var: i32 abs_n@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u32 res@[???] */
  uVar1 = (d ^ d >> 0x1f) - (d >> 0x1f);
  if (uVar1 == 0) {
    trap(7);
  }
  uVar2 = (d ^ n) >> 0x1f;
  return (uVar2 - ((uint)((n ^ n >> 0x1f) - (n >> 0x1f)) / uVar1 ^ uVar2)) * d + n;
}

