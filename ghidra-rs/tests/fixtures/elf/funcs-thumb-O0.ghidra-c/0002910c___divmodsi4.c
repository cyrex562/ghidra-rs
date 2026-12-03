
i32 __divmodsi4(i32 a,i32 b,i32 *rem)

{
  uint uVar1;
  u32 uVar2;
  int iVar3;
  u32 d;
  
                    /* Unresolved local var: i32 d@[???] */
                    /* Unresolved local var: i32 abs_n@[???]
                       Unresolved local var: i32 abs_d@[???]
                       Unresolved local var: u32 res@[???] */
  uVar2 = a;
  if (a < 0) {
    uVar2 = -a;
  }
  d = b;
  if (b < 0) {
    d = -b;
  }
  uVar2 = __aeabi_uidiv(uVar2,d);
  uVar1 = (b ^ a) >> 0x1f;
  iVar3 = (uVar2 ^ uVar1) - uVar1;
  *rem = a - iVar3 * b;
  return iVar3;
}

