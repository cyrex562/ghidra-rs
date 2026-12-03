
i32 __cmpsi2(i32 a,i32 b)

{
  int iVar1;
  
                    /* Unresolved local var: i32 cmp1@[???] */
  iVar1 = a - b;
  if (iVar1 != 0 && b <= a) {
    iVar1 = 1;
  }
  if (a < b) {
    iVar1 = -1;
  }
  return iVar1 + 1;
}

