
/* WARNING: Removing unreachable block (ram,0x00266060) */
/* WARNING: Removing unreachable block (ram,0x002660ac) */
/* WARNING: Removing unreachable block (ram,0x0026611c) */
/* WARNING: Removing unreachable block (ram,0x00266148) */
/* WARNING: Removing unreachable block (ram,0x00266164) */
/* WARNING: Removing unreachable block (ram,0x00266178) */
/* WARNING: Removing unreachable block (ram,0x00266198) */
/* WARNING: Removing unreachable block (ram,0x002661c0) */
/* WARNING: Removing unreachable block (ram,0x002661dc) */
/* WARNING: Removing unreachable block (ram,0x002661f4) */
/* WARNING: Removing unreachable block (ram,0x00266208) */
/* WARNING: Removing unreachable block (ram,0x00266224) */
/* WARNING: Removing unreachable block (ram,0x0026624c) */
/* WARNING: Removing unreachable block (ram,0x00266260) */
/* WARNING: Removing unreachable block (ram,0x00266274) */
/* WARNING: Removing unreachable block (ram,0x00266288) */
/* WARNING: Removing unreachable block (ram,0x002662a8) */
/* WARNING: Removing unreachable block (ram,0x002662d4) */
/* WARNING: Removing unreachable block (ram,0x002664fc) */
/* WARNING: Removing unreachable block (ram,0x00266518) */
/* WARNING: Removing unreachable block (ram,0x00266530) */
/* WARNING: Removing unreachable block (ram,0x0026654c) */
/* WARNING: Removing unreachable block (ram,0x00266564) */
/* WARNING: Removing unreachable block (ram,0x00266578) */
/* WARNING: Removing unreachable block (ram,0x002665a0) */
/* WARNING: Removing unreachable block (ram,0x002665b4) */
/* WARNING: Removing unreachable block (ram,0x002665c8) */
/* WARNING: Removing unreachable block (ram,0x00266390) */
/* WARNING: Removing unreachable block (ram,0x002663b0) */
/* WARNING: Removing unreachable block (ram,0x002663c8) */
/* WARNING: Removing unreachable block (ram,0x002663e4) */
/* WARNING: Removing unreachable block (ram,0x002663fc) */
/* WARNING: Removing unreachable block (ram,0x00266424) */
/* WARNING: Removing unreachable block (ram,0x0026644c) */
/* WARNING: Removing unreachable block (ram,0x00266460) */
/* WARNING: Removing unreachable block (ram,0x00266474) */
/* WARNING: Removing unreachable block (ram,0x002665f4) */
/* WARNING: Removing unreachable block (ram,0x0026660c) */
/* WARNING: Removing unreachable block (ram,0x00266624) */
/* WARNING: Removing unreachable block (ram,0x00266028) */
/* WARNING: Removing unreachable block (ram,0x00266618) */
/* WARNING: Removing unreachable block (ram,0x00266600) */
/* WARNING: Removing unreachable block (ram,0x00266480) */
/* WARNING: Removing unreachable block (ram,0x0026646c) */
/* WARNING: Removing unreachable block (ram,0x00266454) */
/* WARNING: Removing unreachable block (ram,0x00266438) */
/* WARNING: Removing unreachable block (ram,0x00266404) */
/* WARNING: Removing unreachable block (ram,0x002663f0) */
/* WARNING: Removing unreachable block (ram,0x002663dc) */
/* WARNING: Removing unreachable block (ram,0x002663bc) */
/* WARNING: Removing unreachable block (ram,0x0026639c) */
/* WARNING: Removing unreachable block (ram,0x002665d4) */
/* WARNING: Removing unreachable block (ram,0x002665c0) */
/* WARNING: Removing unreachable block (ram,0x002665a8) */
/* WARNING: Removing unreachable block (ram,0x0026658c) */
/* WARNING: Removing unreachable block (ram,0x0026656c) */
/* WARNING: Removing unreachable block (ram,0x00266558) */
/* WARNING: Removing unreachable block (ram,0x00266544) */
/* WARNING: Removing unreachable block (ram,0x00266524) */
/* WARNING: Removing unreachable block (ram,0x00266508) */
/* WARNING: Removing unreachable block (ram,0x002662e8) */
/* WARNING: Removing unreachable block (ram,0x002662bc) */
/* WARNING: Removing unreachable block (ram,0x00266294) */
/* WARNING: Removing unreachable block (ram,0x00266280) */
/* WARNING: Removing unreachable block (ram,0x0026626c) */
/* WARNING: Removing unreachable block (ram,0x00266254) */
/* WARNING: Removing unreachable block (ram,0x00266238) */
/* WARNING: Removing unreachable block (ram,0x00266218) */
/* WARNING: Removing unreachable block (ram,0x002661fc) */
/* WARNING: Removing unreachable block (ram,0x002661e8) */
/* WARNING: Removing unreachable block (ram,0x002661d4) */
/* WARNING: Removing unreachable block (ram,0x002661ac) */
/* WARNING: Removing unreachable block (ram,0x00266184) */
/* WARNING: Removing unreachable block (ram,0x0026616c) */
/* WARNING: Removing unreachable block (ram,0x00266158) */
/* WARNING: Removing unreachable block (ram,0x0026613c) */
/* WARNING: Removing unreachable block (ram,0x0026610c) */
/* WARNING: Removing unreachable block (ram,0x0026606c) */
/* WARNING: Removing unreachable block (ram,0x00266050) */
/* WARNING: Removing unreachable block (ram,0x00266044) */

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
      goto LAB_00266138;
    }
    lVar5 = uVar4 << 0x30;
    __clzdi2();
    lVar5 = -9 - lVar5;
  }
  else {
    lVar5 = uVar12 - 0xf;
  }
  if (1 < (int)lVar5 + 0x80000001U) {
    FUN_00267348(param_4,-lVar5);
    FUN_00267348(param_5,-lVar5);
  }
LAB_00266138:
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
  FUN_00267348();
  uVar7 = uVar6;
  __gnu_f2h_ieee(fVar13 * local_res7f3);
  __gnu_f2h_ieee(fVar14 * local_res7ef);
  __gnu_h2f_ieee();
  local_res7f3 = local_res7ef;
  __gnu_h2f_ieee();
  __gnu_f2h_ieee(local_res7ef - local_res7f3);
  __gnu_h2f_ieee();
  __gnu_f2h_ieee(local_res7ef / fVar15);
  FUN_00267348();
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

