
/* WARNING: Removing unreachable block (ram,0x00468f00) */
/* WARNING: Removing unreachable block (ram,0x00468f4c) */
/* WARNING: Removing unreachable block (ram,0x00468fbc) */
/* WARNING: Removing unreachable block (ram,0x00468fe8) */
/* WARNING: Removing unreachable block (ram,0x00469004) */
/* WARNING: Removing unreachable block (ram,0x00469018) */
/* WARNING: Removing unreachable block (ram,0x00469038) */
/* WARNING: Removing unreachable block (ram,0x00469060) */
/* WARNING: Removing unreachable block (ram,0x0046907c) */
/* WARNING: Removing unreachable block (ram,0x00469094) */
/* WARNING: Removing unreachable block (ram,0x004690a8) */
/* WARNING: Removing unreachable block (ram,0x004690c4) */
/* WARNING: Removing unreachable block (ram,0x004690ec) */
/* WARNING: Removing unreachable block (ram,0x00469100) */
/* WARNING: Removing unreachable block (ram,0x00469114) */
/* WARNING: Removing unreachable block (ram,0x00469128) */
/* WARNING: Removing unreachable block (ram,0x00469148) */
/* WARNING: Removing unreachable block (ram,0x00469174) */
/* WARNING: Removing unreachable block (ram,0x0046939c) */
/* WARNING: Removing unreachable block (ram,0x004693b8) */
/* WARNING: Removing unreachable block (ram,0x004693d0) */
/* WARNING: Removing unreachable block (ram,0x004693ec) */
/* WARNING: Removing unreachable block (ram,0x00469404) */
/* WARNING: Removing unreachable block (ram,0x00469418) */
/* WARNING: Removing unreachable block (ram,0x00469440) */
/* WARNING: Removing unreachable block (ram,0x00469454) */
/* WARNING: Removing unreachable block (ram,0x00469468) */
/* WARNING: Removing unreachable block (ram,0x00469230) */
/* WARNING: Removing unreachable block (ram,0x00469250) */
/* WARNING: Removing unreachable block (ram,0x00469268) */
/* WARNING: Removing unreachable block (ram,0x00469284) */
/* WARNING: Removing unreachable block (ram,0x0046929c) */
/* WARNING: Removing unreachable block (ram,0x004692c4) */
/* WARNING: Removing unreachable block (ram,0x004692ec) */
/* WARNING: Removing unreachable block (ram,0x00469300) */
/* WARNING: Removing unreachable block (ram,0x00469314) */
/* WARNING: Removing unreachable block (ram,0x00469494) */
/* WARNING: Removing unreachable block (ram,0x004694ac) */
/* WARNING: Removing unreachable block (ram,0x004694c4) */
/* WARNING: Removing unreachable block (ram,0x00468ec8) */
/* WARNING: Removing unreachable block (ram,0x004694b8) */
/* WARNING: Removing unreachable block (ram,0x004694a0) */
/* WARNING: Removing unreachable block (ram,0x00469320) */
/* WARNING: Removing unreachable block (ram,0x0046930c) */
/* WARNING: Removing unreachable block (ram,0x004692f4) */
/* WARNING: Removing unreachable block (ram,0x004692d8) */
/* WARNING: Removing unreachable block (ram,0x004692a4) */
/* WARNING: Removing unreachable block (ram,0x00469290) */
/* WARNING: Removing unreachable block (ram,0x0046927c) */
/* WARNING: Removing unreachable block (ram,0x0046925c) */
/* WARNING: Removing unreachable block (ram,0x0046923c) */
/* WARNING: Removing unreachable block (ram,0x00469474) */
/* WARNING: Removing unreachable block (ram,0x00469460) */
/* WARNING: Removing unreachable block (ram,0x00469448) */
/* WARNING: Removing unreachable block (ram,0x0046942c) */
/* WARNING: Removing unreachable block (ram,0x0046940c) */
/* WARNING: Removing unreachable block (ram,0x004693f8) */
/* WARNING: Removing unreachable block (ram,0x004693e4) */
/* WARNING: Removing unreachable block (ram,0x004693c4) */
/* WARNING: Removing unreachable block (ram,0x004693a8) */
/* WARNING: Removing unreachable block (ram,0x00469188) */
/* WARNING: Removing unreachable block (ram,0x0046915c) */
/* WARNING: Removing unreachable block (ram,0x00469134) */
/* WARNING: Removing unreachable block (ram,0x00469120) */
/* WARNING: Removing unreachable block (ram,0x0046910c) */
/* WARNING: Removing unreachable block (ram,0x004690f4) */
/* WARNING: Removing unreachable block (ram,0x004690d8) */
/* WARNING: Removing unreachable block (ram,0x004690b8) */
/* WARNING: Removing unreachable block (ram,0x0046909c) */
/* WARNING: Removing unreachable block (ram,0x00469088) */
/* WARNING: Removing unreachable block (ram,0x00469074) */
/* WARNING: Removing unreachable block (ram,0x0046904c) */
/* WARNING: Removing unreachable block (ram,0x00469024) */
/* WARNING: Removing unreachable block (ram,0x0046900c) */
/* WARNING: Removing unreachable block (ram,0x00468ff8) */
/* WARNING: Removing unreachable block (ram,0x00468fdc) */
/* WARNING: Removing unreachable block (ram,0x00468fac) */
/* WARNING: Removing unreachable block (ram,0x00468f0c) */
/* WARNING: Removing unreachable block (ram,0x00468ef0) */
/* WARNING: Removing unreachable block (ram,0x00468ee4) */

ulonglong __divhc3(undefined8 param_1,uint param_2,ulonglong param_3,ulonglong param_4,
                  ulonglong param_5)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  ulonglong uVar4;
  longlong lVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  undefined2 *puVar9;
  uint uVar11;
  ulonglong uVar10;
  ulonglong uVar12;
  float fVar13;
  float fVar14;
  float fVar15;
  float fVar16;
  float fVar17;
  char cVar18;
  float local_res7ef;
  float local_res7f3;
  undefined2 uStackX_7f7;
  undefined2 local_res7f9;
  undefined2 uStackX_7fb;
  undefined2 auStackX_7fd [339];
  
  fVar13 = (float)((ulonglong)param_1 >> 0x20);
  __gnu_h2f_ieee(param_4 & 0x7fff);
  uVar4 = param_5 & 0x7fff;
  local_res7f3 = fVar13;
  __gnu_h2f_ieee();
  fmaxf(local_res7f3,fVar13);
  __gnu_f2h_ieee(fVar13);
  uVar12 = (uVar4 & 0xfc00) >> 10;
  iVar1 = (int)uVar12;
  if (iVar1 == 0x1f) {
    lVar5 = 0x7fffffff;
    if (0x7c00 < ((uint)uVar4 & 0xffff)) {
      lVar5 = 0x80000000;
    }
  }
  else if (iVar1 == 0) {
    if ((uVar4 & 0xffff) == 0) {
      lVar5 = 0x80000000;
      goto LAB_00468fd8;
    }
    lVar5 = uVar4 << 0x30;
    __clzdi2();
    lVar5 = -9 - lVar5;
  }
  else {
    lVar5 = uVar12 - 0xf;
  }
  if (1 < (int)lVar5 + 0x80000001U) {
    FUN_0046a1e8(param_4,-lVar5);
    FUN_0046a1e8(param_5,-lVar5);
  }
LAB_00468fd8:
  uVar4 = param_4 & 0xffffffff;
  uVar10 = uVar4;
  __gnu_h2f_ieee();
  local_res7f3 = fVar13;
  __gnu_f2h_ieee(fVar13 * fVar13);
  __gnu_h2f_ieee(param_5 & 0xffffffff);
  local_res7ef = fVar13;
  __gnu_f2h_ieee(fVar13 * fVar13);
  __gnu_h2f_ieee();
  fVar14 = fVar13;
  __gnu_h2f_ieee();
  __gnu_f2h_ieee(fVar14 + fVar13);
  uVar12 = (ulonglong)param_2;
  uVar6 = uVar12;
  __gnu_h2f_ieee(uVar12);
  fVar13 = local_res7f3;
  __gnu_f2h_ieee(fVar14 * local_res7f3);
  uVar8 = param_3 & 0xffffffff;
  __gnu_h2f_ieee(uVar8);
  fVar15 = local_res7ef;
  __gnu_f2h_ieee(fVar13 * local_res7ef);
  __gnu_h2f_ieee();
  fVar16 = fVar15;
  __gnu_h2f_ieee(uVar6);
  __gnu_f2h_ieee(fVar16 + fVar15);
  __gnu_h2f_ieee();
  uVar6 = uVar10;
  fVar15 = fVar16;
  __gnu_h2f_ieee();
  __gnu_f2h_ieee(fVar16 / fVar15);
  FUN_0046a1e8();
  uVar7 = uVar6;
  __gnu_f2h_ieee(fVar13 * local_res7f3);
  __gnu_f2h_ieee(fVar14 * local_res7ef);
  __gnu_h2f_ieee();
  local_res7f3 = local_res7ef;
  __gnu_h2f_ieee();
  __gnu_f2h_ieee(local_res7ef - local_res7f3);
  __gnu_h2f_ieee();
  __gnu_f2h_ieee(local_res7ef / fVar15);
  FUN_0046a1e8();
  __gnu_h2f_ieee(uVar6 & 0xffffffff);
  puVar9 = auStackX_7fd;
  if ((2 < (byte)(NAN(local_res7ef) * '\x03')) &&
     (__gnu_h2f_ieee(uVar7 & 0xffffffff), 2 < (byte)(NAN(local_res7ef) * '\x03'))) {
    __gnu_h2f_ieee(uVar10 & 0xffffffff);
    local_res7f3 = (float)fzeros();
    cVar18 = (local_res7ef < local_res7f3) + (local_res7f3 < local_res7ef) * '\x02' +
             (NAN(local_res7ef) || NAN(local_res7f3)) * '\x03';
    fVar13 = local_res7ef;
    if (((cVar18 == '\x01' || cVar18 == '\x02') || cVar18 == '\x03') ||
       ((__gnu_h2f_ieee(uVar12), fVar13 = local_res7ef, 2 < (byte)(NAN(local_res7ef) * '\x03') &&
        (__gnu_h2f_ieee(uVar8), fVar13 = local_res7ef, 2 < (byte)(NAN(local_res7ef) * '\x03'))))) {
      uVar3 = param_2 & 0x7fff;
      uVar2 = (uint)param_3 & 0x7fff;
      if (((uVar3 == 0x7c00) || (uVar2 == 0x7c00)) &&
         ((((uint)param_4 & 0x7fff) < 0x7c00 && (((uint)param_5 & 0x7fff) < 0x7c00)))) {
        uVar11 = 0;
        uVar12 = 0;
        if (uVar3 == 0x7c00) {
          uVar11 = 0x3c00;
        }
        if (uVar2 == 0x7c00) {
          uVar12 = 0x3c00;
        }
        __gnu_h2f_ieee(uVar11 | param_2 & 0x8000);
        local_res7f3 = fVar13;
        __gnu_h2f_ieee();
        fVar14 = local_res7f3;
        __gnu_f2h_ieee(local_res7f3 * fVar13);
        __gnu_h2f_ieee(param_5 & 0xffffffff);
        local_res7ef = fVar14;
        __gnu_h2f_ieee(uVar12 | param_3 & 0x8000);
        fVar15 = local_res7ef;
        __gnu_f2h_ieee(fVar14 * local_res7ef);
        __gnu_h2f_ieee();
        fVar16 = fVar15;
        __gnu_h2f_ieee();
        __gnu_f2h_ieee(fVar16 - fVar15);
        __gnu_h2f_ieee();
        __gnu_f2h_ieee(fVar16 * INFINITY);
        uVar7 = uVar4;
        __gnu_f2h_ieee(fVar14 * fVar13);
        __gnu_f2h_ieee(local_res7f3 * local_res7ef);
        __gnu_h2f_ieee();
        fVar13 = local_res7f3;
        __gnu_h2f_ieee();
        __gnu_f2h_ieee(fVar13 - local_res7f3);
        __gnu_h2f_ieee();
        __gnu_f2h_ieee(fVar13 * INFINITY);
        puVar9 = &local_res7f9;
        uVar6 = uVar4;
      }
      else if (((int)lVar5 == 0x7fffffff) && ((uVar3 < 0x7c00 && (uVar2 < 0x7c00)))) {
        uVar4 = 0;
        uVar10 = 0;
        if (((uint)param_4 & 0x7fff) == 0x7c00) {
          uVar4 = 0x3c00;
        }
        if (((uint)param_5 & 0x7fff) == 0x7c00) {
          uVar10 = 0x3c00;
        }
        __gnu_h2f_ieee(uVar4 | param_4 & 0x8000);
        local_res7ef = fVar13;
        __gnu_h2f_ieee();
        fVar14 = fVar13;
        __gnu_f2h_ieee(fVar13 * local_res7ef);
        __gnu_h2f_ieee(uVar8);
        fVar15 = fVar14;
        __gnu_h2f_ieee(uVar10 | param_5 & 0x8000);
        fVar16 = fVar14;
        __gnu_f2h_ieee(fVar14 * fVar15);
        __gnu_h2f_ieee();
        fVar17 = fVar16;
        __gnu_h2f_ieee();
        __gnu_f2h_ieee(fVar17 + fVar16);
        __gnu_h2f_ieee();
        __gnu_f2h_ieee(fVar17 * local_res7f3);
        uVar7 = uVar12;
        __gnu_f2h_ieee(fVar14 * local_res7ef);
        __gnu_f2h_ieee(fVar13 * fVar15);
        __gnu_h2f_ieee();
        local_res7ef = fVar13;
        __gnu_h2f_ieee();
        __gnu_f2h_ieee(fVar13 - local_res7ef);
        __gnu_h2f_ieee();
        __gnu_f2h_ieee(fVar13 * local_res7f3);
        puVar9 = &uStackX_7fb;
        uVar6 = uVar12;
      }
    }
    else {
      __gnu_h2f_ieee(param_4 & 0xfc00 | 0x7c00);
      local_res7f3 = fVar13;
      __gnu_h2f_ieee(uVar12);
      __gnu_f2h_ieee(fVar13 * local_res7f3);
      __gnu_h2f_ieee();
      __gnu_f2h_ieee(fVar13 * local_res7f3);
      puVar9 = &uStackX_7f7;
      uVar7 = uVar8;
      uVar6 = uVar12;
    }
  }
  *puVar9 = (short)uVar7;
  return uVar6;
}

