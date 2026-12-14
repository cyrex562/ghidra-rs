
i128 * __muloti4(i128 *__return_storage_ptr__,i128 a,c_int *overflow)

{
  bool bVar1;
  bool bVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  longlong lVar6;
  longlong lVar7;
  longlong lVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint in_a1;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  uint uVar26;
  uint uVar27;
  uint uVar28;
  uint uVar29;
  uint uVar30;
  uint uVar31;
  uint in_stack_0000001c;
  undefined4 *in_stack_00000020;
  int local_4c;
  int local_44;
  int local_3c;
  i128 *local_30;
  int local_2c;
  
  uVar31 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar30 = SUB164((undefined1  [16])a >> 0x40,0);
  uVar11 = (uint)(ZEXT48(__return_storage_ptr__) * (ulonglong)in_stack_0000001c);
  uVar15 = (uint)((ulonglong)in_a1 * ZEXT48(overflow));
  uVar13 = (uint)(ZEXT48(__return_storage_ptr__) * ZEXT48(overflow));
  lVar6 = (ulonglong)in_a1 * (ulonglong)uVar30 +
          (ZEXT48(__return_storage_ptr__) * (ulonglong)uVar30 >> 0x20);
  local_30 = (i128 *)(ZEXT48(__return_storage_ptr__) * (ulonglong)uVar30);
  uVar9 = (uint)(lVar6 + ZEXT48(__return_storage_ptr__) * (ulonglong)uVar31 >> 0x20);
  *in_stack_00000020 = 0;
  uVar20 = (uint)((ulonglong)(uint)a * (ulonglong)uVar30);
  uVar25 = uVar15 + (int)(ZEXT48(__return_storage_ptr__) * ZEXT48(overflow) >> 0x20);
  uVar23 = (uint)((ulonglong)a._4_4_ * (ulonglong)uVar30);
  lVar6 = (ulonglong)in_a1 * (ulonglong)uVar31 +
          (ulonglong)CONCAT14(uVar9 < (uint)((ulonglong)lVar6 >> 0x20),uVar9);
  uVar19 = uVar11 + uVar25;
  uVar9 = (uint)((ulonglong)(uint)a * (ulonglong)uVar31);
  uVar24 = uVar23 + (int)((ulonglong)(uint)a * (ulonglong)uVar30 >> 0x20);
  uVar10 = uVar20 + (int)lVar6;
  uVar29 = uVar9 + uVar24;
  uVar27 = (uint)(uVar10 < uVar20);
  uVar21 = uVar29 + (int)((ulonglong)lVar6 >> 0x20) + uVar27;
  uVar20 = (uint)(uVar13 + uVar10 < uVar13);
  uVar13 = uVar19 + uVar21 + uVar20;
  if ((-1 < (int)a._4_4_) ||
     ((uVar30 != 0 || overflow != (c_int *)0x0) || (uVar31 != 0 || in_stack_0000001c != 0x80000000))
     ) {
    uVar26 = (int)a._4_4_ >> 0x1f;
    uVar16 = (int)in_stack_0000001c >> 0x1f;
    iVar3 = (int)(ZEXT48(overflow) * (ulonglong)uVar26);
    uVar10 = (uint)((ulonglong)uVar16 * (ulonglong)(uint)a);
    local_3c = (int)(ZEXT48(__return_storage_ptr__) * (ulonglong)in_stack_0000001c >> 0x20);
    local_44 = (int)((ulonglong)in_a1 * ZEXT48(overflow) >> 0x20);
    uVar12 = local_44 + (uint)(uVar25 < uVar15);
    uVar25 = uVar12 + local_3c + (uint)(uVar19 < uVar11);
    local_4c = (int)((ulonglong)a._4_4_ * (ulonglong)uVar30 >> 0x20);
    uVar22 = uVar10 + iVar3;
    iVar4 = (int)((ulonglong)uVar16 * ZEXT48(__return_storage_ptr__));
    uVar11 = (uint)((ulonglong)(uint)a * ZEXT48(overflow));
    uVar23 = local_4c + (uint)(uVar24 < uVar23);
    uVar15 = (uint)(uVar21 < uVar29);
    if (uVar21 == uVar29) {
      uVar15 = uVar27;
    }
    uVar21 = (uint)((ulonglong)a._4_4_ * ZEXT48(overflow));
    uVar17 = uVar21 + (int)((ulonglong)(uint)a * ZEXT48(overflow) >> 0x20);
    local_2c = (int)((ulonglong)(uint)a * (ulonglong)uVar31 >> 0x20);
    iVar5 = (int)((ulonglong)uVar30 * (ulonglong)uVar26);
    uVar24 = (uint)((ulonglong)a._4_4_ * (ulonglong)uVar31);
    uVar27 = (uint)((ulonglong)a._4_4_ * (ulonglong)in_stack_0000001c);
    uVar14 = uVar23 + local_2c + (uint)(uVar29 < uVar9);
    uVar9 = (uint)((ulonglong)(uint)a * (ulonglong)in_stack_0000001c);
    uVar28 = uVar24 + uVar14;
    local_44 = (int)((ulonglong)a._4_4_ * ZEXT48(overflow) >> 0x20);
    uVar18 = uVar9 + uVar17;
    uVar29 = (uint)(uVar13 < uVar19);
    if (uVar13 == uVar19) {
      uVar29 = uVar20;
    }
    uVar19 = uVar28 + iVar5;
    uVar15 = uVar19 + uVar15;
    uVar20 = local_44 + (uint)(uVar17 < uVar21);
    uVar9 = uVar20 + (int)((ulonglong)(uint)a * (ulonglong)in_stack_0000001c >> 0x20) +
                     (uint)(uVar18 < uVar9);
    uVar19 = (int)((ulonglong)a._4_4_ * (ulonglong)uVar31 >> 0x20) + (uint)(uVar14 < uVar23) +
             (uint)(uVar28 < uVar24) +
             (int)((ulonglong)uVar30 * (ulonglong)uVar26 >> 0x20) + iVar5 + uVar31 * uVar26 +
             (uint)(uVar19 < uVar28) + (uint)(uVar15 < uVar19);
    uVar21 = uVar27 + uVar9;
    lVar6 = (ulonglong)in_a1 * (ulonglong)in_stack_0000001c +
            (ulonglong)CONCAT14(uVar25 < uVar12,uVar25) +
            CONCAT44((int)((ulonglong)uVar16 * ZEXT48(__return_storage_ptr__) >> 0x20) +
                     uVar16 * in_a1 + iVar4,iVar4) + (ulonglong)uVar29;
    uVar29 = uVar21 + uVar22;
    lVar7 = lVar6 + CONCAT44(uVar19,uVar15);
    lVar8 = lVar7 + CONCAT44(uVar18,uVar11);
    uVar24 = (uint)lVar8;
    uVar13 = (int)uVar13 >> 0x1f;
    uVar23 = (uint)((ulonglong)lVar7 >> 0x20);
    uVar25 = (uint)((ulonglong)lVar8 >> 0x20);
    bVar1 = uVar25 < uVar18;
    if (uVar25 == uVar18) {
      bVar1 = uVar24 < uVar11;
    }
    bVar2 = uVar23 < uVar19;
    if (uVar23 == uVar19) {
      bVar2 = (uint)lVar7 < uVar15;
    }
    uVar11 = ((int)uVar19 >> 0x1f) + (int)(lVar6 >> 0x3f);
    uVar15 = uVar29 + uVar11 + bVar2;
    if ((uVar24 == uVar13 && uVar15 + bVar1 == uVar13) &&
        (uVar25 == uVar13 &&
        (int)((ulonglong)a._4_4_ * (ulonglong)in_stack_0000001c >> 0x20) + (uint)(uVar9 < uVar20) +
        (uint)(uVar21 < uVar27) +
        (int)((ulonglong)uVar16 * (ulonglong)(uint)a >> 0x20) + uVar16 * a._4_4_ + uVar10 +
        (int)(ZEXT48(overflow) * (ulonglong)uVar26 >> 0x20) + iVar3 + in_stack_0000001c * uVar26 +
        (uint)(uVar22 < uVar10) + (uint)(uVar29 < uVar21) +
        uVar11 + (uVar11 < (uint)((int)uVar19 >> 0x1f)) + (uint)(uVar11 + bVar2 < uVar11) +
        (uint)(uVar15 < uVar29) + (uint)(uVar15 + bVar1 < uVar15) == uVar13)) {
      return local_30;
    }
  }
  *in_stack_00000020 = 1;
  return local_30;
}

