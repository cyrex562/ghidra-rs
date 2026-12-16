
i32 __divmodsi4(i32 a,i32 b,i32 *rem)

{
  uint uVar1;
  int iVar2;
  
                    /* Unresolved local var: i32 d@[???] */
                    /* Unresolved local var: i32 abs_n@[???]
                       Unresolved local var: i32 abs_d@[???]
                       Unresolved local var: u32 res@[???]
                       Unresolved local var: u32 sign@[???] */
  uVar1 = (b ^ a) >> 0x1f;
  iVar2 = ((uint)((((ulonglong)(uint)a ^ (longlong)(a >> 0x1f)) - (longlong)(a >> 0x1f) & 0xffffffff
                  ) / (((ulonglong)(uint)b ^ (longlong)(b >> 0x1f)) - (longlong)(b >> 0x1f) &
                      0xffffffff)) ^ uVar1) - uVar1;
  *rem = a - iVar2 * b;
  return iVar2;
}

