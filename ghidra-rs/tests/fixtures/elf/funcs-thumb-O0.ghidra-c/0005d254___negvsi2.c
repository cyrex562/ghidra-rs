
i32 __negvsi2(i32 a)

{
                    /* Unresolved local var: u32 N@[???]
                       Unresolved local var: i32 min@[???] */
  if (a == -0x80000000) {
    software_udf(0xfdee,0x5d268);
    return -0x80000000;
  }
  return -a;
}

