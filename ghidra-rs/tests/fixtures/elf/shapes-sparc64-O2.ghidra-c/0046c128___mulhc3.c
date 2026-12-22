
/* WARNING: Removing unreachable block (ram,0x0046c15c) */
/* WARNING: Removing unreachable block (ram,0x0046c174) */
/* WARNING: Removing unreachable block (ram,0x0046c19c) */
/* WARNING: Removing unreachable block (ram,0x0046c1bc) */
/* WARNING: Removing unreachable block (ram,0x0046c1d4) */
/* WARNING: Removing unreachable block (ram,0x0046c1ec) */
/* WARNING: Removing unreachable block (ram,0x0046c204) */
/* WARNING: Removing unreachable block (ram,0x0046c284) */
/* WARNING: Removing unreachable block (ram,0x0046c304) */
/* WARNING: Removing unreachable block (ram,0x0046c4c0) */
/* WARNING: Removing unreachable block (ram,0x0046c4d4) */
/* WARNING: Removing unreachable block (ram,0x0046c570) */
/* WARNING: Removing unreachable block (ram,0x0046c4fc) */
/* WARNING: Removing unreachable block (ram,0x0046c340) */
/* WARNING: Removing unreachable block (ram,0x0046c360) */
/* WARNING: Removing unreachable block (ram,0x0046c380) */
/* WARNING: Removing unreachable block (ram,0x0046c394) */
/* WARNING: Removing unreachable block (ram,0x0046c3a8) */
/* WARNING: Removing unreachable block (ram,0x0046c3d8) */
/* WARNING: Removing unreachable block (ram,0x0046c3f8) */
/* WARNING: Removing unreachable block (ram,0x0046c410) */
/* WARNING: Removing unreachable block (ram,0x0046c424) */
/* WARNING: Removing unreachable block (ram,0x0046c128) */
/* WARNING: Removing unreachable block (ram,0x0046c418) */
/* WARNING: Removing unreachable block (ram,0x0046c404) */
/* WARNING: Removing unreachable block (ram,0x0046c3ec) */
/* WARNING: Removing unreachable block (ram,0x0046c3c4) */
/* WARNING: Removing unreachable block (ram,0x0046c3a0) */
/* WARNING: Removing unreachable block (ram,0x0046c388) */
/* WARNING: Removing unreachable block (ram,0x0046c36c) */
/* WARNING: Removing unreachable block (ram,0x0046c354) */
/* WARNING: Removing unreachable block (ram,0x0046c334) */
/* WARNING: Removing unreachable block (ram,0x0046c58c) */
/* WARNING: Removing unreachable block (ram,0x0046c4e8) */
/* WARNING: Removing unreachable block (ram,0x0046c554) */
/* WARNING: Removing unreachable block (ram,0x0046c320) */
/* WARNING: Removing unreachable block (ram,0x0046c2a0) */
/* WARNING: Removing unreachable block (ram,0x0046c218) */
/* WARNING: Removing unreachable block (ram,0x0046c1f8) */
/* WARNING: Removing unreachable block (ram,0x0046c1e0) */
/* WARNING: Removing unreachable block (ram,0x0046c1c8) */
/* WARNING: Removing unreachable block (ram,0x0046c1b0) */
/* WARNING: Removing unreachable block (ram,0x0046c188) */
/* WARNING: Removing unreachable block (ram,0x0046c168) */
/* WARNING: Removing unreachable block (ram,0x0046c148) */
/* WARNING: Removing unreachable block (ram,0x0046c13c) */

ulonglong __mulhc3(undefined8 param_1,uint param_2,uint param_3,uint param_4,uint param_5)

{
  bool bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  undefined2 *puVar8;
  uint uVar9;
  uint uVar10;
  float fVar11;
  float fVar12;
  float fVar13;
  float fVar14;
  float fVar15;
  float fVar16;
  undefined2 local_res7fb;
  undefined2 auStackX_7fd [339];
  
  fVar11 = (float)((ulonglong)param_1 >> 0x20);
  __gnu_h2f_ieee(param_4);
  uVar2 = (ulonglong)param_2;
  fVar12 = fVar11;
  __gnu_h2f_ieee();
  fVar13 = fVar11;
  __gnu_f2h_ieee(fVar12 * fVar11);
  __gnu_h2f_ieee(param_5);
  uVar3 = (ulonglong)param_3;
  fVar14 = fVar13;
  __gnu_h2f_ieee();
  __gnu_f2h_ieee(fVar14 * fVar13);
  uVar4 = uVar3;
  __gnu_f2h_ieee(fVar12 * fVar13);
  uVar5 = uVar4;
  __gnu_f2h_ieee(fVar14 * fVar11);
  __gnu_h2f_ieee(uVar3);
  uVar6 = uVar2;
  fVar13 = fVar11;
  __gnu_h2f_ieee(uVar2);
  __gnu_f2h_ieee(fVar13 - fVar11);
  __gnu_h2f_ieee(uVar4);
  uVar7 = uVar5;
  fVar12 = fVar13;
  __gnu_h2f_ieee();
  __gnu_f2h_ieee(fVar12 + fVar13);
  __gnu_h2f_ieee(uVar6);
  puVar8 = auStackX_7fd;
  if (((byte)(NAN(fVar12) * '\x03') < 3) ||
     (__gnu_h2f_ieee(uVar7 & 0xffffffff), (byte)(NAN(fVar12) * '\x03') < 3)) goto LAB_0046c434;
  uVar10 = 0x3c00;
  if (((param_2 & 0x7fff) == 0x7c00) || (uVar10 = 0, (param_3 & 0x7fff) == 0x7c00)) {
    uVar9 = 0;
    if ((param_3 & 0x7fff) == 0x7c00) {
      uVar9 = 0x3c00;
    }
    __gnu_h2f_ieee(param_4);
    if ((char)(NAN(fVar12) * '\x03') == '\x03') {
      param_4 = param_4 & 0x8000;
    }
    param_2 = uVar10 | param_2 & 0xffff8000;
    param_3 = uVar9 | param_3 & 0xffff8000;
    __gnu_h2f_ieee(param_5);
    bVar1 = true;
    if ((char)(NAN(fVar12) * '\x03') == '\x03') {
      param_5 = param_5 & 0x8000;
    }
  }
  else {
    bVar1 = false;
  }
  uVar10 = 0x3c00;
  if (((param_4 & 0x7fff) == 0x7c00) || (uVar10 = 0, (param_5 & 0x7fff) == 0x7c00)) {
    uVar9 = 0;
    if ((param_5 & 0x7fff) == 0x7c00) {
      uVar9 = 0x3c00;
    }
    __gnu_h2f_ieee(param_2);
    if ((char)(NAN(fVar12) * '\x03') == '\x03') {
      param_2 = param_2 & 0x8000;
    }
    param_4 = uVar10 | param_4 & 0xffff8000;
    param_5 = uVar9 | param_5 & 0xffff8000;
    __gnu_h2f_ieee(param_3);
    if ((char)(NAN(fVar12) * '\x03') == '\x03') {
      param_3 = param_3 & 0x8000;
    }
  }
  else if (!bVar1) {
    if ((((((uint)uVar5 & 0x7fff) != 0x7c00) && (((uint)uVar4 & 0x7fff) != 0x7c00)) &&
        (((uint)uVar2 & 0x7fff) != 0x7c00)) && (((uint)uVar3 & 0x7fff) != 0x7c00))
    goto LAB_0046c434;
    __gnu_h2f_ieee(param_2);
    if ((char)(NAN(fVar12) * '\x03') == '\x03') {
      param_2 = param_2 & 0x8000;
      __gnu_h2f_ieee(param_3);
      if ((byte)(NAN(fVar12) * '\x03') < 3) goto LAB_0046c4e8;
LAB_0046c568:
      param_3 = param_3 & 0x8000;
      __gnu_h2f_ieee(param_4);
      if ((byte)(NAN(fVar12) * '\x03') < 3) goto LAB_0046c4fc;
LAB_0046c584:
      param_4 = param_4 & 0x8000;
      __gnu_h2f_ieee(param_5);
    }
    else {
      __gnu_h2f_ieee(param_3);
      if ((char)(NAN(fVar12) * '\x03') == '\x03') goto LAB_0046c568;
LAB_0046c4e8:
      __gnu_h2f_ieee(param_4);
      if ((char)(NAN(fVar12) * '\x03') == '\x03') goto LAB_0046c584;
LAB_0046c4fc:
      __gnu_h2f_ieee(param_5);
    }
    if (2 < (byte)(NAN(fVar12) * '\x03')) {
      param_5 = param_5 & 0x8000;
    }
  }
  __gnu_h2f_ieee(param_4);
  uVar6 = (ulonglong)param_2;
  fVar13 = fVar12;
  __gnu_h2f_ieee();
  fVar14 = fVar12;
  __gnu_f2h_ieee(fVar13 * fVar12);
  __gnu_h2f_ieee(param_5);
  fVar11 = fVar14;
  __gnu_h2f_ieee(param_3);
  fVar15 = fVar14;
  __gnu_f2h_ieee(fVar11 * fVar14);
  __gnu_h2f_ieee();
  fVar16 = fVar15;
  __gnu_h2f_ieee();
  __gnu_f2h_ieee(fVar16 - fVar15);
  __gnu_h2f_ieee();
  __gnu_f2h_ieee(fVar16 * INFINITY);
  uVar2 = uVar6;
  __gnu_f2h_ieee(fVar13 * fVar14);
  uVar7 = uVar2;
  __gnu_f2h_ieee(fVar11 * fVar12);
  __gnu_h2f_ieee(uVar2);
  fVar13 = fVar12;
  __gnu_h2f_ieee();
  __gnu_f2h_ieee(fVar13 + fVar12);
  __gnu_h2f_ieee();
  __gnu_f2h_ieee(fVar13 * INFINITY);
  puVar8 = &local_res7fb;
LAB_0046c434:
  *puVar8 = (short)uVar7;
  return uVar6;
}

