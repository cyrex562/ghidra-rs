
i32 __mulsi3(i32 a,i32 b)

{
  int iVar1;
  
                    /* Unresolved local var: u32 ua@[???]
                       Unresolved local var: u32 ub@[DW_OP_reg1(r1)]
                       Unresolved local var: u32 r@[???] */
  if (a == 0) {
    return 0;
  }
  iVar1 = 0;
  do {
    if ((a & 1U) != 0) {
      iVar1 = iVar1 + b;
    }
    b = b << 1;
    a = (uint)a >> 1;
  } while (a != 0);
  return iVar1;
}

