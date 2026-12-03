
i32 __ashrsi3(i32 a,i32 b)

{
  short sVar1;
  
                    /* Unresolved local var: compiler_rt.HalveInt(i32,true) input@[???]
                       Unresolved local var: compiler_rt.HalveInt(i32,true) output@[???] */
  sVar1 = (short)((uint)a >> 0x10);
  if (0xf < b) {
    return ((int)sVar1 >> (b & 0xfU) & 0xffffU) + ((int)sVar1 >> 0xf) * 0x10000;
  }
  if (b == 0) {
    return a;
  }
  return ((((uint)a >> 0x10) << (-b & 0xfU) | (a & 0xffffU) >> (b & 0xffU)) & 0xffff) +
         ((int)sVar1 >> (b & 0xffU)) * 0x10000;
}

