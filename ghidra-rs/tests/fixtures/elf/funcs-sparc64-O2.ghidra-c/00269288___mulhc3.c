
/* WARNING: Removing unreachable block (ram,0x002692bc) */
/* WARNING: Removing unreachable block (ram,0x002692d4) */
/* WARNING: Removing unreachable block (ram,0x002692fc) */
/* WARNING: Removing unreachable block (ram,0x0026931c) */
/* WARNING: Removing unreachable block (ram,0x00269334) */
/* WARNING: Removing unreachable block (ram,0x0026934c) */
/* WARNING: Removing unreachable block (ram,0x00269364) */
/* WARNING: Removing unreachable block (ram,0x002693e4) */
/* WARNING: Removing unreachable block (ram,0x00269464) */
/* WARNING: Removing unreachable block (ram,0x00269620) */
/* WARNING: Removing unreachable block (ram,0x00269634) */
/* WARNING: Removing unreachable block (ram,0x002696d0) */
/* WARNING: Removing unreachable block (ram,0x0026965c) */
/* WARNING: Removing unreachable block (ram,0x002694a0) */
/* WARNING: Removing unreachable block (ram,0x002694c0) */
/* WARNING: Removing unreachable block (ram,0x002694e0) */
/* WARNING: Removing unreachable block (ram,0x002694f4) */
/* WARNING: Removing unreachable block (ram,0x00269508) */
/* WARNING: Removing unreachable block (ram,0x00269538) */
/* WARNING: Removing unreachable block (ram,0x00269558) */
/* WARNING: Removing unreachable block (ram,0x00269570) */
/* WARNING: Removing unreachable block (ram,0x00269584) */
/* WARNING: Removing unreachable block (ram,0x00269288) */
/* WARNING: Removing unreachable block (ram,0x00269578) */
/* WARNING: Removing unreachable block (ram,0x00269564) */
/* WARNING: Removing unreachable block (ram,0x0026954c) */
/* WARNING: Removing unreachable block (ram,0x00269524) */
/* WARNING: Removing unreachable block (ram,0x00269500) */
/* WARNING: Removing unreachable block (ram,0x002694e8) */
/* WARNING: Removing unreachable block (ram,0x002694cc) */
/* WARNING: Removing unreachable block (ram,0x002694b4) */
/* WARNING: Removing unreachable block (ram,0x00269494) */
/* WARNING: Removing unreachable block (ram,0x002696ec) */
/* WARNING: Removing unreachable block (ram,0x00269648) */
/* WARNING: Removing unreachable block (ram,0x002696b4) */
/* WARNING: Removing unreachable block (ram,0x00269480) */
/* WARNING: Removing unreachable block (ram,0x00269400) */
/* WARNING: Removing unreachable block (ram,0x00269378) */
/* WARNING: Removing unreachable block (ram,0x00269358) */
/* WARNING: Removing unreachable block (ram,0x00269340) */
/* WARNING: Removing unreachable block (ram,0x00269328) */
/* WARNING: Removing unreachable block (ram,0x00269310) */
/* WARNING: Removing unreachable block (ram,0x002692e8) */
/* WARNING: Removing unreachable block (ram,0x002692c8) */
/* WARNING: Removing unreachable block (ram,0x002692a8) */
/* WARNING: Removing unreachable block (ram,0x0026929c) */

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
     (__gnu_h2f_ieee(uVar7 & 0xffffffff), (byte)(NAN(fVar12) * '\x03') < 3)) goto LAB_00269594;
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
    goto LAB_00269594;
    __gnu_h2f_ieee(param_2);
    if ((char)(NAN(fVar12) * '\x03') == '\x03') {
      param_2 = param_2 & 0x8000;
      __gnu_h2f_ieee(param_3);
      if ((byte)(NAN(fVar12) * '\x03') < 3) goto LAB_00269648;
LAB_002696c8:
      param_3 = param_3 & 0x8000;
      __gnu_h2f_ieee(param_4);
      if ((byte)(NAN(fVar12) * '\x03') < 3) goto LAB_0026965c;
LAB_002696e4:
      param_4 = param_4 & 0x8000;
      __gnu_h2f_ieee(param_5);
    }
    else {
      __gnu_h2f_ieee(param_3);
      if ((char)(NAN(fVar12) * '\x03') == '\x03') goto LAB_002696c8;
LAB_00269648:
      __gnu_h2f_ieee(param_4);
      if ((char)(NAN(fVar12) * '\x03') == '\x03') goto LAB_002696e4;
LAB_0026965c:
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
LAB_00269594:
  *puVar8 = (short)uVar7;
  return uVar6;
}

