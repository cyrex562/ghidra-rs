
/* WARNING: Unknown calling convention */

f32 sqrtf(f32 x)

{
  bool bVar1;
  ushort uVar2;
  uint uVar3;
  uint uVar4;
  float fVar5;
  uint uVar6;
  bool bVar7;
  
                    /* Unresolved local var: u32 ix@[???]
                       Unresolved local var: u32 m@[???]
                       Unresolved local var: u32 r@[???]
                       Unresolved local var: u32 s@[???]
                       Unresolved local var: u32 d@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: u32 d1@[???]
                       Unresolved local var: u32 d2@[???]
                       Unresolved local var: u32 ey@[???]
                       Unresolved local var: f32 y@[???]
                       Unresolved local var: f32 t@[???] */
  if ((int)x + 0x80800000U < 0x81000000) {
    bVar1 = (float)x == 0.0;
    bVar7 = 0.0 <= (float)x;
    if (!bVar1) {
      bVar7 = 0x7f7fffff < (uint)x;
    }
    if (bVar1 || x == INFINITY) {
      return x;
    }
    if (bVar7 && (!bVar1 && x != INFINITY)) {
      return (f32)(((float)x - (float)x) / DAT_00034928);
    }
    x = (f32)((int)((float)x * DAT_00034924) + 0xf4800000);
  }
  uVar6 = ((uint)x & 0xffffff) << 7;
  if (((uint)x & 0x800000) == 0) {
    uVar6 = (int)x << 8 | 0x80000000;
  }
  uVar2 = *(ushort *)(DAT_0003492c + 0x34890 + (((uint)x & 0xffffff) >> 0x11) * 2);
  uVar4 = (uint)((ulonglong)uVar2 * 0x10000 * (ulonglong)uVar6 >> 0x20);
  uVar3 = 0xc0000000 - (int)((ulonglong)uVar2 * 0x10000 * (ulonglong)uVar4 >> 0x20);
  uVar4 = (int)((ulonglong)uVar3 * (ulonglong)uVar4 >> 0x20) << 1;
  uVar4 = (int)((ulonglong)
                (0xc0000000 -
                (int)((ulonglong)
                      (uint)((int)((ulonglong)uVar2 * 0x10000 * (ulonglong)uVar3 >> 0x20) << 1) *
                      (ulonglong)uVar4 >> 0x20)) * (ulonglong)uVar4 >> 0x20) - 1;
  uVar6 = (uVar4 >> 6) * (uVar4 >> 6) + uVar6 * -0x10000 + (uVar4 >> 6);
  uVar3 = uVar6 + (uVar4 >> 6) + 1;
  fVar5 = (float)((uVar3 ^ uVar6) & 0x80000000);
  if (uVar3 != 0) {
    fVar5 = (float)((uint)fVar5 | 0x1000000);
  }
  return (f32)((float)((uVar4 >> 6) - ((int)uVar6 >> 0x1f) & 0x7fffff |
                      ((uint)x >> 1) + 0x1fc00000 & 0x7f800000) + fVar5);
}

