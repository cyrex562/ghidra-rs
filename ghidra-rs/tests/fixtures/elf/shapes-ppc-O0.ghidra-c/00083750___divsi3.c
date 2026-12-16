
i32 __divsi3(i32 n,i32 d)

{
  uint uVar1;
  
                    /* Unresolved local var: i32 abs_n@[???]
                       Unresolved local var: i32 abs_d@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u32 res@[???] */
  uVar1 = (d ^ n) >> 0x1f;
  return ((uint)((((ulonglong)(uint)n ^ (longlong)(n >> 0x1f)) - (longlong)(n >> 0x1f) & 0xffffffff)
                / (((ulonglong)(uint)d ^ (longlong)(d >> 0x1f)) - (longlong)(d >> 0x1f) & 0xffffffff
                  )) ^ uVar1) - uVar1;
}

