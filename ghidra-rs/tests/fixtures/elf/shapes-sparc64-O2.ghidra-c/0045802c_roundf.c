
/* WARNING: Removing unreachable block (ram,0x0045802c) */
/* WARNING: Removing unreachable block (ram,0x00458120) */
/* WARNING: Removing unreachable block (ram,0x0045808c) */

float roundf(float __x)

{
  uint uVar1;
  float fVar2;
  float fVar3;
  byte bVar4;
  char cVar5;
  
  uVar1 = (uint)__x >> 0x17 & 0xff;
  if (uVar1 < 0x96) {
    fVar3 = ABS(__x);
    if (uVar1 < 0x7e) {
      fVar3 = (float)fzeros();
      return fVar3;
    }
    fVar2 = (fVar3 + 8388608.0 + -8388608.0) - fVar3;
    bVar4 = (fVar2 < 0.5) + (0.5 < fVar2) * '\x02' + NAN(fVar2) * '\x03';
    if (bVar4 < 2 || bVar4 == 3) {
      cVar5 = (fVar2 < -0.5) + (-0.5 < fVar2) * '\x02' + NAN(fVar2) * '\x03';
      fVar3 = fVar3 + fVar2;
      if (cVar5 != '\x02' && cVar5 != '\x03') {
        fVar3 = fVar3 + 1.0;
      }
    }
    else {
      fVar3 = fVar3 + fVar2 + -1.0;
    }
    __x = -fVar3;
  }
  return __x;
}

