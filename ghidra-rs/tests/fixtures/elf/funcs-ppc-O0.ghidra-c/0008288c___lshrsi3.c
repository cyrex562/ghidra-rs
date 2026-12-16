
i32 __lshrsi3(i32 a,i32 b)

{
  uint uVar1;
  uint uVar2;
  
                    /* Unresolved local var: compiler_rt.HalveInt(i32,false) input@[???]
                       Unresolved local var: compiler_rt.HalveInt(i32,false) output@[???] */
  uVar2 = (uint)a >> 0x10;
  if (b < 0x10) {
    if (b == 0) {
      return a;
    }
    uVar1 = uVar2 << (-b & 0xfU) | (a & 0xffffU) >> (b & 0x3fU);
    uVar2 = (uVar2 >> (b & 0x3fU)) << 0x10;
  }
  else {
    uVar1 = uVar2 >> (b & 0xfU);
    uVar2 = 0;
  }
  return uVar2 | uVar1 & 0xffff;
}

