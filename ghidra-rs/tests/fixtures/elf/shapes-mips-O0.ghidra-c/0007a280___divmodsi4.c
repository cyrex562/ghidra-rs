
i32 __divmodsi4(i32 a,i32 b,i32 *rem)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  
                    /* Unresolved local var: i32 d@[???] */
                    /* Unresolved local var: i32 abs_d@[???]
                       Unresolved local var: i32 abs_n@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u32 res@[???] */
  uVar1 = (b ^ b >> 0x1f) - (b >> 0x1f);
  if (uVar1 == 0) {
    trap(7);
  }
  uVar2 = (b ^ a) >> 0x1f;
  iVar3 = ((uint)((a ^ a >> 0x1f) - (a >> 0x1f)) / uVar1 ^ uVar2) - uVar2;
  *rem = a - iVar3 * b;
  return iVar3;
}

