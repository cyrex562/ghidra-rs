
/* WARNING: Removing unreachable block (ram,0x0025f350) */
/* WARNING: Removing unreachable block (ram,0x0025f170) */
/* WARNING: Removing unreachable block (ram,0x0025f184) */

ulonglong __exp2h(undefined8 param_1,ulonglong param_2)

{
  uint uVar1;
  float fVar2;
  float fVar3;
  double dVar4;
  double dVar5;
  
  fVar3 = (float)((ulonglong)param_1 >> 0x20);
  param_2 = param_2 & 0xffffffff;
  __gnu_h2f_ieee(param_2);
  fVar2 = ABS(fVar3);
  if ((uint)fVar2 < 0x42fc0001) {
    if ((uint)fVar2 < 0x33000001) {
      fVar3 = fVar3 + 1.0;
      goto LAB_0025f34c;
    }
  }
  else {
    if (0x7f800000 < (uint)fVar2) goto LAB_0025f34c;
    if (0x42ffffff < (int)fVar3) {
      fVar3 = fVar3 * 1.7014118e+38;
      goto LAB_0025f34c;
    }
    if ((0x7fffffff < (uint)fVar3) &&
       (((0xc315ffff < (uint)fVar3 || (((uint)fVar3 & 0xffff) != 0)) && (0xc315ffff < (uint)fVar3)))
       ) {
      fVar3 = (float)fzeros();
      goto LAB_0025f34c;
    }
  }
  uVar1 = (int)(fVar3 + 786432.0) + 8;
  fVar3 = fVar3 - (fVar3 + 786432.0 + -786432.0);
  dVar4 = (double)fVar3;
  dVar5 = *(double *)(_L__anon_973090364 + (ulonglong)(uVar1 & 0xf) * 8) * dVar4;
  fVar3 = (float)((*(double *)(_L__anon_973090364 + (ulonglong)(uVar1 & 0xf) * 8) +
                   (dVar4 * 0.24022650718688965 + 0.6931471824645996) * dVar5 +
                  (dVar4 * 0.009618354961276054 + 0.055505409836769104) *
                  (double)fVar3 * (double)fVar3 * dVar5) *
                 (double)((ulonglong)(uVar1 >> 4) + 0x3ff << 0x34));
LAB_0025f34c:
  __gnu_f2h_ieee(CONCAT44(fVar3,fVar3));
  return param_2;
}

