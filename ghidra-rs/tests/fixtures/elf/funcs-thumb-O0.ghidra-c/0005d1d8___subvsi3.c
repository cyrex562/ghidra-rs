
i32 __subvsi3(i32 a,i32 b)

{
  uint uVar1;
  
                    /* Unresolved local var: i32 sum@[???] */
  uVar1 = a - b;
  if (((uVar1 ^ a) & (b ^ a)) < 0x80000000) {
    return uVar1;
  }
  software_udf(0xfdee,0x5d1fc);
  return uVar1;
}

