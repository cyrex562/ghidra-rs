
/* WARNING: Unknown calling convention */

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
    if (((uint)x & 0xffffffffU >> (uVar1 & 0xff)) == 0) {
      return x;
    }
    x = (f32)((uint)x & ~(0xffffffffU >> (uVar1 & 0xff)));
  }
  return x;
}

