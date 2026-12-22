
/* WARNING: Removing unreachable block (ram,0x0025f010) */
/* WARNING: Removing unreachable block (ram,0x0025f0ac) */
/* WARNING: Removing unreachable block (ram,0x0025f104) */
/* WARNING: Removing unreachable block (ram,0x0025f044) */
/* WARNING: Removing unreachable block (ram,0x0025f0dc) */

float floorf(float __x)

{
  uint uVar1;
  float fVar2;
  float fVar3;
  
  uVar1 = (uint)__x >> 0x17 & 0xff;
  if (uVar1 < 0x96) {
    if (uVar1 < 0x7f) {
      if (-1 < (int)__x) {
        fzeros();
        return __x + 1.329228e+36;
      }
      fVar3 = (float)fzeros();
      fVar2 = -1.0;
      if ((char)((__x < fVar3) + (fVar3 < __x) * '\x02' + (NAN(__x) || NAN(fVar3)) * '\x03') == '\0'
         ) {
        fVar2 = __x;
      }
      return fVar2;
    }
    if (((uint)__x & ~(uint)(-1L << (0x16U - (char)((uint)__x >> 0x17) & 0x1f))) != 0) {
      return 1.329228e+36;
    }
  }
  return __x;
}

