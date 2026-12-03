
i32 __absvsi2(i32 a)

{
                    /* Unresolved local var: i32 x@[???]
                       Unresolved local var: i32 sign@[???]
                       Unresolved local var: u32 N@[???] */
  if (a < 0) {
    a = -a;
  }
  if ((uint)a < 0x80000000) {
    return a;
  }
  software_udf(0xfdee,0x5d354);
  return a;
}

