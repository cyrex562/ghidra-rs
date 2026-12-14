
i64 __ashldi3(i64 a,i32 b)

{
  uint uVar1;
  
  uVar1 = (uint)a;
                    /* Unresolved local var: compiler_rt.HalveInt(i64,false) output@[???]
                       Unresolved local var: compiler_rt.HalveInt(i64,false) input@[???] */
  if (b < 0x20) {
    if (b != 0) {
      a = CONCAT44((int)((ulonglong)a >> 0x20) << (b & 0x1fU) | uVar1 >> (-b & 0x1fU),
                   uVar1 << (b & 0x1fU));
    }
  }
  else {
    a = (ulonglong)(uVar1 << (b & 0x1fU)) << 0x20;
  }
  return a;
}

