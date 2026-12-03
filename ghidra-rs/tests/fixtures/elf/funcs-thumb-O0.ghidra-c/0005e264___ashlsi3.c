
i32 __ashlsi3(i32 a,i32 b)

{
                    /* Unresolved local var: compiler_rt.HalveInt(i32,false) input@[???]
                       Unresolved local var: compiler_rt.HalveInt(i32,false) output@[???] */
  if (0xf < b) {
    return (a << (b & 0xfU)) << 0x10;
  }
  if (b == 0) {
    return a;
  }
  return a << (b & 0xffU) & 0xffffU |
         ((a & 0xffffU) >> (-b & 0xfU) | ((uint)a >> 0x10) << (b & 0xffU)) << 0x10;
}

