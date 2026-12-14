
i64 __lshrdi3(i64 a,i32 b)

{
  uint uVar1;
  
  uVar1 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: compiler_rt.HalveInt(i64,false) output@[???]
                       Unresolved local var: compiler_rt.HalveInt(i64,false) input@[???] */
  if (b < 0x20) {
    if (b != 0) {
      a = CONCAT44(uVar1 >> (b & 0x1fU),uVar1 << (-b & 0x1fU) | (uint)a >> (b & 0x1fU));
    }
  }
  else {
    a = (i64)(uVar1 >> (b & 0x1fU));
  }
  return a;
}

