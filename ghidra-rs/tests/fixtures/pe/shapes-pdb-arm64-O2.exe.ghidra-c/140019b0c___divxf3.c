
compiler_rt_f80__struct_2_Abi
__divxf3(compiler_rt_f80__struct_2_Abi *param_1,compiler_rt_f80__struct_2_Abi *param_2)

{
  uint uVar1;
  uint uVar2;
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  undefined1 auVar21 [16];
  undefined1 auVar22 [16];
  bool bVar23;
  uint uVar24;
  ulonglong uVar25;
  ulonglong uVar26;
  ulonglong in_x2;
  uint in_w3;
  ulonglong uVar27;
  ulonglong uVar28;
  ulonglong uVar29;
  ulonglong uVar30;
  ulonglong uVar31;
  int iVar32;
  compiler_rt_f80__struct_2_Abi *pcVar33;
  ulonglong uVar34;
  ulonglong uVar35;
  int iVar36;
  ulonglong uVar37;
  ulonglong uVar38;
  longlong lVar39;
  ulonglong uVar40;
  ulonglong uVar41;
  ulonglong uVar42;
  ulonglong uVar43;
  compiler_rt_f80__struct_2_Abi cVar44;
  
  uVar24 = (uint)param_2;
  uVar2 = in_w3 ^ uVar24;
  uVar1 = (uint)(short)uVar2;
  if ((((uVar24 & 0x7fff) - 0x7fff & 0xffff) < 0x8002) ||
     (((in_w3 & 0x7fff) - 0x7fff & 0xffff) < 0x8002)) {
    uVar31 = (ulonglong)(uVar24 & 0x7fff);
    if (0x7fff < uVar31 ||
        CARRY8(uVar31 - 0x8000,
               (ulonglong)((compiler_rt_f80__struct_2_Abi *)0x8000000000000000 < param_1))) {
      uVar31 = (ulonglong)param_1 | 0x4000000000000000;
      goto LAB_140019e90;
    }
    uVar37 = (ulonglong)(in_w3 & 0x7fff);
    if (0x7fff < uVar37 || CARRY8(uVar37 - 0x8000,(ulonglong)(0x8000000000000000 < in_x2))) {
      uVar31 = in_x2 | 0x4000000000000000;
      param_2 = (compiler_rt_f80__struct_2_Abi *)(ulonglong)in_w3;
      goto LAB_140019e90;
    }
    if (uVar31 == 0x7fff && param_1 == (compiler_rt_f80__struct_2_Abi *)0x8000000000000000) {
      uVar31 = 0xc000000000000000;
      if (in_x2 != 0x8000000000000000 || uVar37 != 0x7fff) {
        uVar31 = 0x8000000000000000;
      }
      uVar1 = 0x7fff;
      if (in_x2 != 0x8000000000000000 || uVar37 != 0x7fff) {
        uVar1 = uVar2 | 0x7fff;
      }
      param_2 = (compiler_rt_f80__struct_2_Abi *)(ulonglong)uVar1;
      goto LAB_140019e90;
    }
    if (uVar37 != 0x7fff || in_x2 != 0x8000000000000000) {
      if (param_1 != (compiler_rt_f80__struct_2_Abi *)0x0 || uVar31 != 0) {
        if (in_x2 != 0 || uVar37 != 0) {
          if (uVar31 != 0 ||
              CARRY8(uVar31 - 1,
                     (ulonglong)((compiler_rt_f80__struct_2_Abi *)0x7fffffffffffffff < param_1))) {
            pcVar33 = (compiler_rt_f80__struct_2_Abi *)0x0;
            iVar36 = 0;
          }
          else {
            uVar35 = LZCOUNT(param_1);
            uVar31 = (ulonglong)param_1 >> 1;
            pcVar33 = (compiler_rt_f80__struct_2_Abi *)((longlong)param_1 << (uVar35 & 0x3f));
            bVar23 = (uVar35 & 0x40) == 0;
            param_1 = (compiler_rt_f80__struct_2_Abi *)0x0;
            if (bVar23) {
              param_1 = pcVar33;
            }
            iVar36 = 1 - (uint)uVar35;
            if (bVar23) {
              pcVar33 = (compiler_rt_f80__struct_2_Abi *)
                        (uVar31 >> ((ulonglong)~(uint)uVar35 & 0x3f));
            }
          }
          uVar25 = LZCOUNT(in_x2);
          uVar35 = in_x2 << (uVar25 & 0x3f);
          bVar23 = (uVar25 & 0x40) == 0;
          uVar31 = uVar35;
          if (bVar23) {
            uVar31 = (in_x2 >> 1) >> ((ulonglong)~(uint)uVar25 & 0x3f);
          }
          uVar27 = 0;
          if (bVar23) {
            uVar27 = uVar35;
          }
          uVar31 = uVar31 & 0xffff;
          iVar32 = (uint)uVar25 + iVar36 + -1;
          if (uVar37 != 0 || CARRY8(uVar37 - 1,(ulonglong)(0x7fffffffffffffff < in_x2))) {
            uVar31 = 0;
            iVar32 = iVar36;
            uVar27 = in_x2;
          }
          in_x2 = uVar27;
          goto LAB_140019b58;
        }
        goto LAB_140019d70;
      }
      if (in_x2 == 0 && uVar37 == 0) {
        param_2 = (compiler_rt_f80__struct_2_Abi *)0x7fff;
        uVar31 = 0xc000000000000000;
        goto LAB_140019e90;
      }
    }
LAB_140019e88:
    uVar31 = 0;
    param_2 = (compiler_rt_f80__struct_2_Abi *)(ulonglong)(uVar1 & 0x8000);
  }
  else {
    uVar31 = 0;
    pcVar33 = (compiler_rt_f80__struct_2_Abi *)0x0;
    iVar32 = 0;
LAB_140019b58:
    uVar34 = (ulonglong)param_1 >> 0x3e | ((ulonglong)pcVar33 & 0x3fff) << 2;
    iVar32 = iVar32 + ((uVar24 & 0x7fff) - (in_w3 & 0x7fff));
    uVar37 = 0x7504f333f9de6484 - in_x2;
    auVar3._8_8_ = 0;
    auVar3._0_8_ = in_x2;
    auVar13._8_8_ = 0;
    auVar13._0_8_ = uVar37;
    lVar39 = SUB168(auVar3 * auVar13,8) + uVar31 * uVar37;
    auVar4._8_8_ = 0;
    auVar4._0_8_ = -lVar39;
    auVar14._8_8_ = 0;
    auVar14._0_8_ = uVar37;
    uVar37 = -(lVar39 * uVar37) >> 0x3f | SUB168(auVar4 * auVar14,8) << 1;
    auVar5._8_8_ = 0;
    auVar5._0_8_ = uVar37;
    auVar15._8_8_ = 0;
    auVar15._0_8_ = in_x2;
    lVar39 = SUB168(auVar5 * auVar15,8) + uVar37 * uVar31;
    auVar6._8_8_ = 0;
    auVar6._0_8_ = uVar37;
    auVar16._8_8_ = 0;
    auVar16._0_8_ = -lVar39;
    uVar37 = -(lVar39 * uVar37) >> 0x3f | SUB168(auVar6 * auVar16,8) << 1;
    auVar7._8_8_ = 0;
    auVar7._0_8_ = uVar37;
    auVar17._8_8_ = 0;
    auVar17._0_8_ = in_x2;
    lVar39 = SUB168(auVar7 * auVar17,8) + uVar37 * uVar31;
    auVar8._8_8_ = 0;
    auVar8._0_8_ = uVar37;
    auVar18._8_8_ = 0;
    auVar18._0_8_ = -lVar39;
    uVar37 = -(lVar39 * uVar37) >> 0x3f | SUB168(auVar8 * auVar18,8) << 1;
    auVar9._8_8_ = 0;
    auVar9._0_8_ = uVar37;
    auVar19._8_8_ = 0;
    auVar19._0_8_ = in_x2;
    lVar39 = SUB168(auVar9 * auVar19,8) + uVar37 * uVar31;
    auVar10._8_8_ = 0;
    auVar10._0_8_ = uVar37;
    auVar20._8_8_ = 0;
    auVar20._0_8_ = -lVar39;
    uVar37 = -(lVar39 * uVar37) >> 0x3f | SUB168(auVar10 * auVar20,8) << 1;
    auVar11._8_8_ = 0;
    auVar11._0_8_ = uVar37;
    auVar21._8_8_ = 0;
    auVar21._0_8_ = in_x2;
    lVar39 = SUB168(auVar11 * auVar21,8) + uVar37 * uVar31;
    auVar12._8_8_ = 0;
    auVar12._0_8_ = uVar37;
    auVar22._8_8_ = 0;
    auVar22._0_8_ = -lVar39;
    uVar40 = (-(lVar39 * uVar37) >> 0x3f | SUB168(auVar12 * auVar22,8) << 1) - 1;
    uVar38 = uVar40 >> 0x20;
    uVar25 = uVar40 & 0xffffffff;
    uVar29 = (uVar40 & 0xffffffff) * (in_x2 & 0xffffffff);
    uVar28 = uVar25 * (in_x2 >> 0x20);
    uVar27 = uVar38 * (in_x2 & 0xffffffff);
    uVar35 = uVar27 + uVar28;
    uVar37 = uVar35 << 0x20;
    lVar39 = uVar29 + uVar37;
    uVar26 = -lVar39;
    uVar41 = -((uVar35 >> 0x20 | (ulonglong)CARRY8(uVar27,uVar28) << 0x20) +
               uVar38 * (in_x2 >> 0x20) + (ulonglong)CARRY8(uVar29,uVar37) +
              (ulonglong)(lVar39 != 0));
    uVar27 = (uVar26 & 0xffffffff) * uVar38;
    uVar30 = (uVar41 & 0xffffffff) * uVar38;
    uVar43 = (uVar41 >> 0x20) * uVar25;
    uVar25 = (uVar26 >> 0x20) * uVar25;
    uVar42 = (uVar41 & 0xffffffff) * (uVar40 & 0xffffffff);
    uVar37 = uVar30 + uVar43;
    uVar28 = (uVar26 >> 0x20) * uVar38;
    uVar35 = uVar27 + uVar25;
    uVar29 = uVar35 >> 0x20 | (ulonglong)CARRY8(uVar27,uVar25) << 0x20;
    uVar25 = uVar28 + uVar42;
    uVar28 = (ulonglong)CARRY8(uVar28,uVar42);
    uVar27 = uVar25 + uVar29;
    if (CARRY8(uVar25,uVar29)) {
      uVar28 = uVar28 + 1;
    }
    uVar25 = uVar37 << 0x20;
    uVar29 = uVar27 + uVar25;
    if (CARRY8(uVar27,uVar25)) {
      uVar28 = uVar28 + 1;
    }
    bVar23 = CARRY8((uVar26 & 0xffffffff) * (uVar40 & 0xffffffff),uVar35 << 0x20);
    uVar26 = (ulonglong)param_1 >> 0x1e & 0xffffffff;
    uVar27 = uVar29 + bVar23;
    uVar35 = uVar27 - 2;
    uVar25 = uVar35 >> 0x20;
    uVar40 = uVar28 + (uVar37 >> 0x20 | (ulonglong)CARRY8(uVar30,uVar43) << 0x20) +
                      (uVar41 >> 0x20) * uVar38 + (ulonglong)CARRY8(uVar29,(ulonglong)bVar23) + -1 +
             (ulonglong)(1 < uVar27);
    uVar27 = (longlong)param_1 << 2 & 0xffffffff;
    uVar28 = (uVar35 & 0xffffffff) * uVar34;
    uVar38 = uVar40 >> 0x20;
    uVar41 = (uVar35 & 0xffffffff) * uVar26;
    uVar42 = uVar25 * uVar27;
    uVar27 = uVar27 * uVar38;
    uVar30 = (uVar40 & 0xffffffff) * uVar34;
    uVar29 = (uVar40 & 0xffffffff) * uVar26;
    uVar37 = uVar28 + uVar25 * uVar26;
    uVar28 = (ulonglong)CARRY8(uVar28,uVar25 * uVar26);
    uVar35 = uVar25 * uVar34 + uVar27;
    uVar40 = (uVar40 & 0xffffffff) * ((longlong)param_1 << 2 & 0xffffffffU);
    uVar27 = (ulonglong)CARRY8(uVar25 * uVar34,uVar27);
    uVar25 = uVar35 + uVar29;
    if (CARRY8(uVar35,uVar29)) {
      uVar27 = uVar27 + 1;
    }
    uVar29 = uVar30 + uVar26 * uVar38;
    uVar35 = uVar38 * uVar34 << 0x20;
    uVar43 = uVar29 + uVar35;
    lVar39 = (ulonglong)CARRY8(uVar30,uVar26 * uVar38) + (uVar38 * uVar34 >> 0x20) +
             (ulonglong)CARRY8(uVar29,uVar35);
    uVar26 = uVar41 + uVar42 >> 0x20 | (ulonglong)CARRY8(uVar41,uVar42) << 0x20;
    uVar35 = uVar43 + uVar28 + (ulonglong)CARRY8(uVar37,uVar40);
    uVar27 = uVar25 >> 0x20 | uVar27 << 0x20;
    if (CARRY8(uVar43,uVar28) || CARRY8(uVar43 + uVar28,(ulonglong)CARRY8(uVar37,uVar40))) {
      lVar39 = lVar39 + 1;
    }
    uVar29 = (ulonglong)CARRY8(uVar37 + uVar40,uVar26);
    uVar28 = uVar35 + uVar27;
    if (CARRY8(uVar35,uVar27)) {
      lVar39 = lVar39 + 1;
    }
    bVar23 = CARRY8(uVar37 + uVar40 + uVar26,uVar25 << 0x20);
    uVar37 = uVar28 + uVar29 + (ulonglong)bVar23;
    if (CARRY8(uVar28,uVar29) || CARRY8(uVar28 + uVar29,(ulonglong)bVar23)) {
      lVar39 = lVar39 + 1;
    }
    iVar36 = iVar32 + -1;
    if (lVar39 != 0) {
      uVar37 = uVar37 >> 1 | lVar39 << 0x3f;
      iVar36 = iVar32;
    }
    if (iVar36 < 0x4000) {
      uVar2 = iVar36 + 0x3fff;
      if (-0x3fff < iVar36) {
        uVar31 = (ulonglong)
                 (uVar31 >> 1 == 0 &&
                 !CARRY8((uVar31 >> 1) - 1,
                         (ulonglong)(-(uVar37 * in_x2) <= (in_x2 >> 1 | uVar31 << 0x3f))));
        if (CARRY8(uVar37,uVar31)) {
          uVar2 = iVar36 + 0x4000;
        }
        uVar31 = uVar37 + uVar31 | 0x8000000000000000;
        param_2 = (compiler_rt_f80__struct_2_Abi *)
                  (ulonglong)((uVar2 | uVar1 & 0xffff8000) & 0xffff);
        goto LAB_140019e90;
      }
      if (((uVar2 != 0) ||
          (uVar31 >> 1 != 0 ||
           CARRY8((uVar31 >> 1) - 1,(ulonglong)(-(uVar37 * in_x2) <= (in_x2 >> 1 | uVar31 << 0x3f)))
          )) || (uVar37 != 0x7fffffffffffffff)) goto LAB_140019e88;
      uVar2 = uVar1 & 0x8000 | 1;
    }
    else {
LAB_140019d70:
      uVar2 = uVar2 | 0x7fff;
    }
    param_2 = (compiler_rt_f80__struct_2_Abi *)(ulonglong)uVar2;
    uVar31 = 0x8000000000000000;
  }
LAB_140019e90:
  cVar44._8_8_ = (ulonglong)param_2 & 0xffff;
  cVar44.mantissa = uVar31;
  return cVar44;
}

