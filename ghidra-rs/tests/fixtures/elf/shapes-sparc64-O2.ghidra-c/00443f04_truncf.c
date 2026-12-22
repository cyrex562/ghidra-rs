
/* WARNING: Removing unreachable block (ram,0x00443f04) */
/* WARNING: Removing unreachable block (ram,0x00443f7c) */

float truncf(float __x)

{
  uint uVar1;
  byte bVar2;
  
  uVar1 = (uint)__x >> 0x17 & 0xff;
  if (uVar1 < 0x96) {
    bVar2 = (char)((uint)__x >> 0x17) + 0x8a;
    if (uVar1 < 0x7f) {
      bVar2 = 1;
    }
    if ((0xffffffffU >> (bVar2 & 0x1f) & (uint)__x) != 0) {
      __x = 1.329228e+36;
    }
  }
  return __x;
}

