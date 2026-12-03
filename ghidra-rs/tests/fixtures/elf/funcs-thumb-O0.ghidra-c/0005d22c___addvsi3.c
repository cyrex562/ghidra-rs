
i32 __addvsi3(i32 a,i32 b)

{
  uint uVar1;
  
                    /* Unresolved local var: i32 sum@[???] */
  uVar1 = b + a;
  if (((uVar1 ^ a) & (uVar1 ^ b)) < 0x80000000) {
    return uVar1;
  }
  software_udf(0xfdee,0x5d250);
  return uVar1;
}

