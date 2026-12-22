
/* WARNING: Removing unreachable block (ram,0x00461500) */
/* WARNING: Removing unreachable block (ram,0x00461594) */
/* WARNING: Removing unreachable block (ram,0x004615dc) */
/* WARNING: Removing unreachable block (ram,0x004615ec) */

float ceilf(float __x)

{
  uint uVar1;
  float fVar2;
  
  uVar1 = (uint)__x >> 0x17 & 0xff;
  fVar2 = __x;
  if (uVar1 < 0x96) {
    if (uVar1 < 0x7f) {
      if ((int)__x < 0) {
        fzeros();
        return __x + 1.329228e+36;
      }
      fVar2 = 1.0;
      if (__x == 0.0) {
        fVar2 = __x;
      }
    }
    else if (((uint)__x & ~(uint)(-1L << (0x16U - (char)((uint)__x >> 0x17) & 0x1f))) != 0) {
      return 1.329228e+36;
    }
  }
  return fVar2;
}

