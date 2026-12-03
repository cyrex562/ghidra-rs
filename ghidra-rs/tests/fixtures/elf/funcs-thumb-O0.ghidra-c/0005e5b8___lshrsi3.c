
i32 __lshrsi3(i32 a,i32 b)

{
  uint uVar1;
  
                    /* Unresolved local var: compiler_rt.HalveInt(i32,false) input@[???]
                       Unresolved local var: compiler_rt.HalveInt(i32,false) output@[???] */
  uVar1 = (uint)a >> 0x10;
  if (0xf < b) {
    return uVar1 >> (b & 0xfU) & 0xffff;
  }
  if (b == 0) {
    return a;
  }
  return (uVar1 >> (b & 0xffU)) << 0x10 |
         (uVar1 << (-b & 0xfU) | (a & 0xffffU) >> (b & 0xffU)) & 0xffff;
}

