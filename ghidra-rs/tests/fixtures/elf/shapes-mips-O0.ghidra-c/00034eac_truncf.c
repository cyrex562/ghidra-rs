
f32 truncf(f32 x)

{
  uint uVar1;
  uint uVar2;
  
                    /* Unresolved local var: u32 u@[???]
                       Unresolved local var: i32 e@[???]
                       Unresolved local var: u32 m@[???] */
  uVar2 = (uint)ABS((float)x) >> 0x17;
  if (uVar2 < 0x96) {
    uVar1 = uVar2 - 0x76;
    if (uVar2 < 0x7f) {
      uVar1 = 1;
    }
    uVar2 = 0xffffffff >> (uVar1 & 0x1f);
    if ((uVar2 & (uint)x) != 0) {
      x = (f32)(~uVar2 & (uint)x);
    }
  }
  return x;
}

