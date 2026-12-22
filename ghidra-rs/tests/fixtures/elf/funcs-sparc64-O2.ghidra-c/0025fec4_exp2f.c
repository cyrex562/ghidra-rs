
/* WARNING: Removing unreachable block (ram,0x0025fec4) */
/* WARNING: Removing unreachable block (ram,0x0025ffc0) */
/* WARNING: Removing unreachable block (ram,0x0025ff30) */
/* WARNING: Removing unreachable block (ram,0x002600a8) */
/* WARNING: Removing unreachable block (ram,0x0025ff60) */

float exp2f(float __x)

{
  uint uVar1;
  float fVar2;
  double dVar3;
  double dVar4;
  
  fVar2 = ABS(__x);
  if ((uint)fVar2 < 0x42fc0001) {
    if ((uint)fVar2 < 0x33000001) {
      return 1.0;
    }
  }
  else {
    if (0x7f800000 < (uint)fVar2) {
      return __x;
    }
    if (0x42ffffff < (int)__x) {
      return 1.7014118e+38;
    }
    if ((0x7fffffff < (uint)__x) &&
       (((0xc315ffff < (uint)__x || (((uint)__x & 0xffff) != 0)) && (0xc315ffff < (uint)__x)))) {
      fzeros();
      return -1.4013e-45 / __x;
    }
  }
  uVar1 = (int)(__x + 786432.0) + 8;
  fVar2 = __x - (__x + 786432.0 + -786432.0);
  dVar3 = (double)fVar2;
  dVar4 = *(double *)(_L__anon_973090364 + (ulonglong)(uVar1 & 0xf) * 8) * dVar3;
  return SUB84((*(double *)(_L__anon_973090364 + (ulonglong)(uVar1 & 0xf) * 8) +
                (dVar3 * 0.24022650718688965 + 0.6931471824645996) * dVar4 +
               (dVar3 * 0.009618354961276054 + 0.055505409836769104) *
               (double)fVar2 * (double)fVar2 * dVar4) *
               (double)((ulonglong)(uVar1 >> 4) + 0x3ff << 0x34),0);
}

