
/* WARNING: Removing unreachable block (ram,0x0045be88) */
/* WARNING: Removing unreachable block (ram,0x0045bc8c) */
/* WARNING: Removing unreachable block (ram,0x0045bcc4) */
/* WARNING: Removing unreachable block (ram,0x0045bca0) */

ulonglong __logh(undefined8 param_1,ulonglong param_2)

{
  ulonglong uVar1;
  int iVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  float fVar6;
  float fVar7;
  float fVar8;
  char cVar9;
  
  fVar4 = (float)((ulonglong)param_1 >> 0x20);
  uVar1 = param_2 & 0xffffffff;
  __gnu_h2f_ieee(uVar1);
  if ((int)fVar4 < 0x800000) {
    uVar1 = param_2 & 0xffffffff;
    fVar3 = fVar4;
    __gnu_h2f_ieee(uVar1);
    fVar5 = (float)fzeros();
    cVar9 = (fVar3 < fVar5) + (fVar5 < fVar3) * '\x02' + (NAN(fVar3) || NAN(fVar5)) * '\x03';
    if ((cVar9 == '\x01' || cVar9 == '\x02') || cVar9 == '\x03') {
      if (-1 < (int)fVar4) {
        fVar4 = fVar4 * 33554432.0;
        iVar2 = -0x98;
        goto LAB_0045bd60;
      }
      fVar3 = fVar4 - fVar4;
    }
    else {
      fVar3 = -1.0;
      fVar5 = fVar4 * fVar4;
    }
    fVar4 = fVar3 / fVar5;
  }
  else {
    if (0x7f7fffff < (uint)fVar4) goto LAB_0045be84;
    if (fVar4 == 1.0) {
      fVar4 = (float)fzeros();
      goto LAB_0045be84;
    }
    iVar2 = -0x7f;
LAB_0045bd60:
    fVar3 = (float)(((int)fVar4 + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
    fVar5 = fVar3 / (fVar3 + 2.0);
    fVar6 = fVar5 * fVar5;
    fVar8 = fVar6 * fVar6;
    fVar7 = fVar3 * fVar3 * 0.5;
    fVar4 = (float)(int)(((int)fVar4 + 0x4afb0dU >> 0x17) + iVar2);
    fVar4 = fVar4 * 0.6931381 +
            fVar3 + ((fVar4 * 9.058001e-06 +
                     fVar5 * (fVar7 + fVar6 * (fVar8 * 0.28498787 + 0.6666666) +
                                      fVar8 * (fVar8 * 0.24279079 + 0.40000972))) - fVar7);
  }
LAB_0045be84:
  __gnu_f2h_ieee(fVar4);
  return uVar1;
}

