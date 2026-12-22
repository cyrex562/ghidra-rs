
/* WARNING: Removing unreachable block (ram,0x0024a7d8) */
/* WARNING: Removing unreachable block (ram,0x0024a968) */
/* WARNING: Removing unreachable block (ram,0x0024a924) */

float sqrtf(float __x)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  longlong lVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  uint uVar7;
  ulonglong uVar8;
  float fVar9;
  
  uVar5 = (ulonglong)(uint)__x;
  if ((int)__x + 0x80800000U < 0x81000000) {
    fVar9 = (float)fzeros();
    if ((((char)((__x < fVar9) + (fVar9 < __x) * '\x02' + (NAN(__x) || NAN(fVar9)) * '\x03') == '\0'
         ) || (__x == INFINITY)) || (0x7f800000 < (uint)__x)) {
      return fVar9;
    }
    uVar5 = (ulonglong)(uint)(__x * 8388608.0) + 0xf4800000;
  }
  uVar6 = (uVar5 & 0xffffff) << 7;
  if ((uVar5 & 0x800000) == 0) {
    uVar6 = uVar5 << 8 | 0x80000000;
  }
  lVar4 = (ulonglong)*(ushort *)(_L__anon_973084937 + ((uVar5 & 0xffffffff) >> 0x11 & 0x7f) * 2) *
          0x10000;
  uVar8 = lVar4 * (uVar6 & 0xffffffff) >> 0x20;
  uVar5 = 0xc0000000 - (uVar8 * lVar4 >> 0x20) & 0xffffffff;
  uVar8 = uVar5 * uVar8 >> 0x1f & 0xfffffffe;
  iVar3 = (int)((((0xc0000000 - (uVar8 * (uVar5 * lVar4 >> 0x1f & 0xfffffffe) >> 0x20) & 0xffffffff)
                  * uVar8 >> 0x20) - 1 & 0xffffffff) >> 6);
  uVar2 = iVar3 * iVar3 + (int)uVar6 * -0x10000 + iVar3;
  uVar1 = iVar3 + uVar2 + 1;
  if (uVar1 == 0) {
    uVar7 = 0;
  }
  else {
    uVar7 = 0x1000000;
  }
  return (float)(uVar7 | (uVar1 ^ uVar2) & 0x80000000);
}

