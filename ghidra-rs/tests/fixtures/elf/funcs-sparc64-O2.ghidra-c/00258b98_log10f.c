
/* WARNING: Removing unreachable block (ram,0x00258b98) */
/* WARNING: Removing unreachable block (ram,0x00258dd4) */
/* WARNING: Removing unreachable block (ram,0x00258de4) */
/* WARNING: Removing unreachable block (ram,0x00258c20) */
/* WARNING: Removing unreachable block (ram,0x00258bf0) */

float log10f(float __x)

{
  int iVar1;
  float fVar2;
  char cVar3;
  
  if ((int)__x < 0x800000) {
    fVar2 = (float)fzeros();
    cVar3 = (__x < fVar2) + (fVar2 < __x) * '\x02' + (NAN(__x) || NAN(fVar2)) * '\x03';
    if ((cVar3 != '\x01' && cVar3 != '\x02') && cVar3 != '\x03') {
      return -1.0;
    }
    if ((int)__x < 0) {
      return fVar2;
    }
    __x = __x * 33554432.0;
    iVar1 = -0x98;
LAB_00258c5c:
    return (float)(int)(((int)__x + 0x4afb0dU >> 0x17) + iVar1) * 0.3010292;
  }
  if ((uint)__x < 0x7f800000) {
    if (__x != 1.0) {
      iVar1 = -0x7f;
      goto LAB_00258c5c;
    }
    fzeros();
  }
  return __x;
}

