
/* WARNING: Removing unreachable block (ram,0x0025b6f8) */
/* WARNING: Removing unreachable block (ram,0x0025b934) */
/* WARNING: Removing unreachable block (ram,0x0025b7fc) */
/* WARNING: Removing unreachable block (ram,0x0025b954) */
/* WARNING: Removing unreachable block (ram,0x0025b7e4) */

double fmod(double __x,double __y)

{
  int iVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  double dVar7;
  bool bVar8;
  
  uVar5 = (longlong)__y * 2;
  if ((uVar5 == 0) || ((char)(NAN(__y) * '\x03') == '\x03')) {
LAB_0025b7dc:
    return (__x * __y) / (__x * __y);
  }
  uVar4 = (ulonglong)__x >> 0x34 & 0x7ff;
  if ((int)uVar4 == 0x7ff) goto LAB_0025b7dc;
  if ((ulonglong)((longlong)__x * 2) <= uVar5) {
    dVar7 = (double)fzerod();
    if ((longlong)__x * 2 == uVar5) {
      __x = __x * dVar7;
    }
    return __x;
  }
  uVar5 = (ulonglong)__y >> 0x34 & 0x7ff;
  iVar1 = (int)uVar5;
  if ((int)uVar4 == 0) {
    uVar6 = (longlong)__x << 0xc;
    uVar4 = 0;
    if (-1 < (longlong)uVar6) {
      do {
        uVar6 = uVar6 * 2;
        uVar4 = uVar4 - 1;
      } while (uVar6 < 0x8000000000000000);
    }
    uVar6 = (longlong)__x << (1U - (char)uVar4 & 0x3f);
    if (iVar1 != 0) goto LAB_0025b798;
LAB_0025b834:
    uVar2 = (longlong)__y << 0xc;
    uVar5 = 0;
    if (-1 < (longlong)uVar2) {
      do {
        uVar2 = uVar2 * 2;
        uVar5 = uVar5 - 1;
      } while (uVar2 < 0x8000000000000000);
    }
    uVar2 = (longlong)__y << (1U - (char)uVar5 & 0x3f);
    if ((int)uVar4 <= (int)uVar5) goto LAB_0025b7c4;
LAB_0025b87c:
    do {
      uVar3 = uVar6 - uVar2;
      if ((-1 < (longlong)uVar3) && (uVar6 = uVar3, uVar3 == 0)) goto LAB_0025b92c;
      uVar4 = uVar4 - 1;
      uVar6 = uVar6 * 2;
    } while ((int)uVar5 < (int)uVar4);
    uVar2 = uVar6 - uVar2;
    if ((longlong)uVar2 < 0) goto LAB_0025b8b8;
  }
  else {
    uVar6 = (ulonglong)__x & 0xfffffffffffff | 0x10000000000000;
    if (iVar1 == 0) goto LAB_0025b834;
LAB_0025b798:
    uVar2 = (ulonglong)__y & 0xfffffffffffff | 0x10000000000000;
    if (iVar1 < (int)uVar4) goto LAB_0025b87c;
LAB_0025b7c4:
    uVar5 = uVar4;
    uVar2 = uVar6 - uVar2;
    if (0x7fffffffffffffff < uVar2) goto LAB_0025b8b8;
  }
  uVar6 = uVar2;
  if (uVar2 == 0) {
LAB_0025b92c:
    dVar7 = (double)fzerod();
    return __x * dVar7;
  }
LAB_0025b8b8:
  if (uVar6 < 0x10000000000000) {
    do {
      bVar8 = uVar6 < 0x8000000000000;
      uVar6 = uVar6 << 1;
      uVar5 = uVar5 - 1;
    } while (bVar8);
  }
  if ((int)uVar5 < 1) {
    uVar6 = uVar6 >> (1U - (char)uVar5 & 0x3f);
  }
  else {
    uVar6 = uVar6 + 0xfff0000000000000 | uVar5 << 0x34;
  }
  return (double)(uVar6 | (ulonglong)__x & 0x8000000000000000);
}

