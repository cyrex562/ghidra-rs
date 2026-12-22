
/* WARNING: Removing unreachable block (ram,0x00463d54) */
/* WARNING: Removing unreachable block (ram,0x00463fc8) */
/* WARNING: Removing unreachable block (ram,0x00463e90) */
/* WARNING: Removing unreachable block (ram,0x00464004) */
/* WARNING: Removing unreachable block (ram,0x00463ddc) */

double exp(double __x)

{
  int iVar1;
  ulonglong uVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  byte bVar6;
  char cVar7;
  
  if ((char)(NAN(__x) * '\x03') == '\x03') {
    return __x;
  }
  uVar2 = (ulonglong)__x >> 0x20 & 0x7fffffff;
  iVar1 = (int)((longlong)__x >> 0x3f);
  if (uVar2 < 0x4086232b) {
    if (uVar2 < 0x3fd62e43) {
      if (uVar2 < 0x3e300001) {
        return __x + 1.0;
      }
      iVar1 = 0;
      dVar4 = (double)fzerod();
      dVar3 = __x;
      goto LAB_00463f0c;
    }
    if (0x3ff0a2b2 < uVar2) goto LAB_00463e98;
    iVar1 = (-iVar1 ^ 1U) + iVar1;
  }
  else {
    if (0x7ff00000 < uVar2) {
      return __x;
    }
    bVar6 = (__x < 709.782712893384) + (709.782712893384 < __x) * '\x02' + NAN(__x) * '\x03';
    if (1 < bVar6 && bVar6 != 3) {
      return __x * 8.98846567431158e+307;
    }
    cVar7 = (__x < -708.3964185322641) + (-708.3964185322641 < __x) * '\x02' + NAN(__x) * '\x03';
    if (((cVar7 != '\0' && cVar7 != '\x02') && cVar7 != '\x03') &&
       (cVar7 = (__x < -745.1332191019411) + (-745.1332191019411 < __x) * '\x02' + NAN(__x) * '\x03'
       , (cVar7 != '\0' && cVar7 != '\x02') && cVar7 != '\x03')) {
      dVar3 = (double)fzerod();
      return dVar3;
    }
LAB_00463e98:
    iVar1 = (int)((ulonglong)
                  (longlong)
                  (__x * 1.4426950408889634 +
                  *(double *)(_L__anon_973091949 + ((longlong)__x >> 0x3f) * -8)) >> 0x20);
  }
  __x = __x + (double)iVar1 * -0.6931471803691238;
  dVar4 = (double)iVar1 * 1.9082149292705877e-10;
  dVar3 = __x - dVar4;
LAB_00463f0c:
  dVar5 = dVar3 * dVar3;
  dVar5 = dVar3 - dVar5 * (dVar5 * (dVar5 * (dVar5 * (dVar5 * 4.1381367970572385e-08 +
                                                     -1.6533902205465252e-06) +
                                            6.613756321437934e-05) + -0.0027777777777015593) +
                          0.16666666666666602);
  dVar3 = __x + ((dVar3 * dVar5) / (2.0 - dVar5) - dVar4) + 1.0;
  if (iVar1 == 0) {
    return dVar3;
  }
  FUN_004465d8();
  return dVar3;
}

