
i32 __ucmpsi2(u32 a,u32 b)

{
  int iVar1;
  
                    /* Unresolved local var: i32 cmp1@[???] */
  iVar1 = a - b;
  if (a >= b && iVar1 != 0) {
    iVar1 = 1;
  }
  if (a < b) {
    iVar1 = -1;
  }
  return iVar1 + 1;
}

