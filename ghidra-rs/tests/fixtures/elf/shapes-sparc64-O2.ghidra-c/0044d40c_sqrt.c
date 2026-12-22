
/* WARNING: Removing unreachable block (ram,0x0044d544) */
/* WARNING: Removing unreachable block (ram,0x0044d40c) */
/* WARNING: Removing unreachable block (ram,0x0044d524) */
/* WARNING: Removing unreachable block (ram,0x0044d50c) */
/* WARNING: Removing unreachable block (ram,0x0044d648) */

double sqrt(double __x)

{
  undefined8 uVar1;
  longlong lVar2;
  ulonglong uVar3;
  longlong lVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  double dVar8;
  ulonglong uVar9;
  
  uVar9 = (ulonglong)__x >> 0x34;
  if (uVar9 - 0x7ff < 0xfffffffffffff802) {
    dVar8 = (double)fzerod();
    if ((char)((__x < dVar8) + (dVar8 < __x) * '\x02' + (NAN(__x) || NAN(dVar8)) * '\x03') == '\0')
    {
      return __x;
    }
    if (__x == INFINITY) {
      return INFINITY;
    }
    if (0x7ff0000000000000 < (ulonglong)__x) {
      return (__x - __x) / dVar8;
    }
    __x = __x * 4503599627370496.0;
    uVar9 = ((ulonglong)__x >> 0x34) - 0x34;
  }
  uVar3 = ((ulonglong)__x & 0x1fffffffffffff) << 10;
  if ((uVar9 & 1) == 0) {
    uVar3 = (longlong)__x << 0xb | 0x8000000000000000;
  }
  lVar4 = (ulonglong)*(ushort *)(_L__anon_973084937 + ((ulonglong)__x >> 0x2d & 0xfe)) * 0x10000;
  uVar7 = (uVar3 >> 0x20) * lVar4 >> 0x20;
  uVar6 = 0xc0000000 - (uVar7 * lVar4 >> 0x20) & 0xffffffff;
  uVar5 = uVar6 * lVar4 >> 0x1f & 0xfffffffe;
  uVar6 = uVar5 * (0xc0000000 - ((uVar6 * uVar7 >> 0x1f & 0xfffffffe) * uVar5 >> 0x20) & 0xffffffff)
          * 2 & 0xfffffffe00000000;
  uVar1 = 0;
  __multi3(0,uVar6,0,uVar3);
  lVar4 = 0;
  __multi3(0,uVar1,0,uVar6);
  lVar2 = 0;
  __multi3(0,uVar1,0,-0x4000000000000000 - lVar4);
  uVar6 = lVar2 - 2U >> 9;
  uVar3 = (uVar6 * uVar6 - (uVar3 << 0x2a)) + uVar6;
  dVar8 = (double)(uVar6 - ((longlong)uVar3 >> 0x3f) & 0xfffffffffffff |
                  (uVar9 << 0x33) + 0x1ff8000000000000 & 0xfff0000000000000);
  uVar9 = uVar6 + uVar3 + 1;
  if (uVar9 != 0) {
    dVar8 = dVar8 + (double)((uVar9 ^ uVar3) & 0x8000000000000000 | 0x10000000000000);
  }
  return dVar8;
}

