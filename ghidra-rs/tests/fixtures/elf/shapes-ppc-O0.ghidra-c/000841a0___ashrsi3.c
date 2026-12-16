
i32 __ashrsi3(i32 a,i32 b)

{
  short sVar1;
  
                    /* Unresolved local var: compiler_rt.HalveInt(i32,true) input@[???]
                       Unresolved local var: compiler_rt.HalveInt(i32,true) output@[???] */
  sVar1 = (short)((uint)a >> 0x10);
  if (b < 0x10) {
    if (b != 0) {
      return ((int)sVar1 >> (b & 0x3fU)) << 0x10 |
             (((uint)a >> 0x10) << (-b & 0xfU) | (a & 0xffffU) >> (b & 0x3fU)) & 0xffff;
    }
  }
  else {
    a = ((int)sVar1 >> 0xf) << 0x10 | (int)sVar1 >> (b & 0xfU) & 0xffffU;
  }
  return a;
}

