
f32 sqrtf(f32 x)

{
  ushort uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
                    /* Unresolved local var: u32 ix@[???]
                       Unresolved local var: u32 m@[???]
                       Unresolved local var: u32 r@[???]
                       Unresolved local var: u32 s@[???]
                       Unresolved local var: u32 d@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: u32 ey@[???]
                       Unresolved local var: u32 d1@[???]
                       Unresolved local var: u32 d2@[???]
                       Unresolved local var: u32 tiny@[???]
                       Unresolved local var: f32 t@[???]
                       Unresolved local var: f32 y@[???] */
  if ((int)x + 0x80800000U >> 0x18 < 0x81) {
    if ((float)x == 0.0) {
      return x;
    }
    if (x == INFINITY) {
      return INFINITY;
    }
    if (0x7f800000 < (uint)x) {
      return (f32)(((float)x - (float)x) / 0.0);
    }
    x = (f32)((int)((float)x * 8388608.0) + 0xf4800000);
  }
  uVar4 = ((uint)x & 0xffffff) << 7;
  if (((uint)x & 0x800000) == 0) {
    uVar4 = (int)x << 8 | 0x80000000;
  }
  uVar1 = *(ushort *)(__anon_973085890 + ((uint)x >> 0x10 & 0xfe));
  uVar2 = (uint)((ulonglong)uVar4 * (ulonglong)uVar1 * 0x10000 >> 0x20);
  uVar5 = 0xc0000000 - (int)((ulonglong)uVar2 * (ulonglong)uVar1 * 0x10000 >> 0x20);
  uVar2 = (int)((ulonglong)uVar2 * (ulonglong)uVar5 >> 0x20) << 1;
  uVar3 = 0x1000000;
  uVar2 = (int)((ulonglong)uVar2 *
                (ulonglong)
                (0xc0000000 -
                (int)((ulonglong)uVar2 *
                      (ulonglong)
                      (uint)((int)((ulonglong)uVar5 * (ulonglong)uVar1 * 0x10000 >> 0x20) << 1) >>
                     0x20)) >> 0x20) - 1U >> 6;
  uVar4 = uVar2 * uVar2 + uVar4 * -0x10000 + uVar2;
  uVar5 = uVar2 + uVar4 + 1;
  if (uVar5 == 0) {
    uVar3 = 0;
  }
  return (f32)((float)(uVar2 - ((int)uVar4 >> 0x1f) & 0x7fffff |
                      ((uint)x >> 1) + 0x1fc00000 & 0x7f800000) +
              (float)(uVar3 | (uVar5 ^ uVar4) & 0x80000000));
}

