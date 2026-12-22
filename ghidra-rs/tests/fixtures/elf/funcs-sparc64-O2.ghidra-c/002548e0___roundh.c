
/* WARNING: Removing unreachable block (ram,0x002549d8) */
/* WARNING: Removing unreachable block (ram,0x002548e0) */
/* WARNING: Removing unreachable block (ram,0x002548f4) */

ulonglong __roundh(undefined8 param_1,ulonglong param_2)

{
  uint uVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  byte bVar5;
  char cVar6;
  
  fVar2 = (float)((ulonglong)param_1 >> 0x20);
  param_2 = param_2 & 0xffffffff;
  __gnu_h2f_ieee(param_2);
  uVar1 = (uint)fVar2 >> 0x17 & 0xff;
  fVar4 = fVar2;
  if (uVar1 < 0x96) {
    fVar4 = ABS(fVar2);
    if (uVar1 < 0x7e) {
      fVar4 = (float)fzeros();
      fVar4 = fVar2 * fVar4;
    }
    else {
      fVar3 = (fVar4 + 8388608.0 + -8388608.0) - fVar4;
      bVar5 = (fVar3 < 0.5) + (0.5 < fVar3) * '\x02' + NAN(fVar3) * '\x03';
      if (bVar5 < 2 || bVar5 == 3) {
        cVar6 = (fVar3 < -0.5) + (-0.5 < fVar3) * '\x02' + NAN(fVar3) * '\x03';
        fVar4 = fVar4 + fVar3;
        if (cVar6 != '\x02' && cVar6 != '\x03') {
          fVar4 = fVar4 + 1.0;
        }
      }
      else {
        fVar4 = fVar4 + fVar3 + -1.0;
      }
      if ((int)fVar2 < 0) {
        fVar4 = -fVar4;
      }
    }
  }
  __gnu_f2h_ieee(fVar4);
  return param_2;
}

