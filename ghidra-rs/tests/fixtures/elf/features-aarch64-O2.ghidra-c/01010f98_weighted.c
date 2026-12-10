
undefined1  [16] weighted(long param_1,uint param_2)

{
  double *pdVar1;
  ulong uVar2;
  int iVar3;
  ulong uVar4;
  ulong uVar5;
  long lVar6;
  ulong uVar7;
  double *pdVar8;
  double dVar9;
  ulong uVar10;
  undefined1 auVar11 [16];
  double dVar12;
  
  if ((int)param_2 < 1) {
    return ZEXT816(0);
  }
  uVar5 = (ulong)param_2;
  if (param_2 == 1) {
    dVar9 = 0.0;
    uVar4 = 0;
  }
  else {
    dVar9 = 0.0;
    pdVar8 = (double *)(param_1 + 8);
    uVar4 = uVar5 & 0x7ffffffe;
    uVar7 = 0;
    do {
      uVar2 = uVar7 + 2;
      uVar10 = CONCAT17((char)(uVar7 >> 0x18),
                        CONCAT16((char)(uVar7 >> 0x10),
                                 CONCAT15((char)(uVar7 >> 8),CONCAT14((char)uVar7,(int)uVar7)))) |
               0x100000000;
      auVar11 = NEON_umull(uVar10,0xcccccccdcccccccd,4);
      pdVar1 = pdVar8 + -1;
      dVar12 = *pdVar8;
      pdVar8 = pdVar8 + 2;
      dVar9 = dVar9 + *pdVar1 * (double)(&weights)
                                        [(ulong)((int)uVar7 + (auVar11._4_4_ >> 2) * -5) & 0xff] +
              dVar12 * (double)(&weights)
                               [(ulong)((int)(uVar10 >> 0x20) + (auVar11._12_4_ >> 2) * -5) & 0xff];
      uVar7 = uVar2;
    } while (uVar4 != uVar2);
    if (uVar4 == uVar5) goto LAB_01011084;
  }
  lVar6 = uVar5 - uVar4;
  pdVar8 = (double *)(param_1 + uVar4 * 8);
  do {
    lVar6 = lVar6 + -1;
    uVar5 = uVar4 / 5;
    iVar3 = (int)uVar4;
    uVar4 = (ulong)(iVar3 + 1);
    dVar9 = dVar9 + (double)(&weights)[(uint)(iVar3 + (int)uVar5 * -5)] * *pdVar8;
    pdVar8 = pdVar8 + 1;
  } while (lVar6 != 0);
LAB_01011084:
  auVar11._8_8_ = 0;
  auVar11._0_8_ = dVar9;
  return auVar11;
}

