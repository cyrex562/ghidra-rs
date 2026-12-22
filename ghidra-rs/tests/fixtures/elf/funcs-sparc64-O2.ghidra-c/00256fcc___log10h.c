
/* WARNING: Removing unreachable block (ram,0x0025721c) */
/* WARNING: Removing unreachable block (ram,0x00256fcc) */
/* WARNING: Removing unreachable block (ram,0x00257004) */
/* WARNING: Removing unreachable block (ram,0x00256fe0) */

ulonglong __log10h(undefined8 param_1,ulonglong param_2)

{
  ulonglong uVar1;
  int iVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  float fVar6;
  float fVar7;
  float fVar8;
  float fVar9;
  char cVar10;
  
  fVar4 = (float)((ulonglong)param_1 >> 0x20);
  uVar1 = param_2 & 0xffffffff;
  __gnu_h2f_ieee(uVar1);
  if ((int)fVar4 < 0x800000) {
    uVar1 = param_2 & 0xffffffff;
    fVar3 = fVar4;
    __gnu_h2f_ieee(uVar1);
    fVar5 = (float)fzeros();
    cVar10 = (fVar3 < fVar5) + (fVar5 < fVar3) * '\x02' + (NAN(fVar3) || NAN(fVar5)) * '\x03';
    if ((cVar10 == '\x01' || cVar10 == '\x02') || cVar10 == '\x03') {
      if (-1 < (int)fVar4) {
        fVar4 = fVar4 * 33554432.0;
        iVar2 = -0x98;
        goto LAB_002570a0;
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
    if (0x7f7fffff < (uint)fVar4) goto LAB_00257218;
    if (fVar4 == 1.0) {
      fVar4 = (float)fzeros();
      goto LAB_00257218;
    }
    iVar2 = -0x7f;
LAB_002570a0:
    fVar5 = (float)(((int)fVar4 + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
    fVar6 = fVar5 / (fVar5 + 2.0);
    fVar8 = fVar6 * fVar6;
    fVar9 = fVar8 * fVar8;
    fVar7 = fVar5 * fVar5 * 0.5;
    fVar3 = (float)((uint)(fVar5 - fVar7) & 0xfffff000);
    fVar5 = ((fVar5 - fVar3) - fVar7) +
            fVar6 * (fVar7 + fVar8 * (fVar9 * 0.28498787 + 0.6666666) +
                             fVar9 * (fVar9 * 0.24279079 + 0.40000972));
    fVar4 = (float)(int)(((int)fVar4 + 0x4afb0dU >> 0x17) + iVar2);
    fVar4 = fVar4 * 0.3010292 +
            fVar3 * 0.43432617 +
            fVar5 * 0.43432617 + fVar4 * 7.903415e-07 + (fVar5 + fVar3) * -3.168997e-05;
  }
LAB_00257218:
  __gnu_f2h_ieee(fVar4);
  return uVar1;
}

