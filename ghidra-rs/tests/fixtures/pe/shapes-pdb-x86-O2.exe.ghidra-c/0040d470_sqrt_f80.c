
float10 * __cdecl sqrt_f80(float10 *__return_storage_ptr__,float10 param_1)

{
  ushort uVar1;
  longlong lVar2;
  longlong lVar3;
  ulonglong uVar4;
  float10 *pfVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  int iVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  int iVar26;
  bool bVar27;
  float10 fVar28;
  uint in_stack_00000008;
  uint local_84;
  int local_80;
  uint local_74;
  float10 *local_40;
  uint uStack_3c;
  ushort uStack_38;
  
  local_74 = (uint)param_1._0_2_;
  bVar27 = 0x7ffe < local_74;
  pfVar5 = (float10 *)(local_74 - 0x7fff);
  local_40 = __return_storage_ptr__;
  uStack_3c = in_stack_00000008;
  if (bVar27 || bVar27 < (bVar27 || bVar27 < (bVar27 || bVar27 < (pfVar5 < (float10 *)0xffff8002))))
  {
    if (in_stack_00000008 == 0x80000000 &&
        (local_74 == 0x7fff && __return_storage_ptr__ == (float10 *)0x0)) {
      return pfVar5;
    }
    if (((param_1._0_2_ & 0x7fff) == 0 && __return_storage_ptr__ == (float10 *)0x0) &&
        in_stack_00000008 == 0) {
      return pfVar5;
    }
    uVar9 = (uint)(0x7fff < local_74 ||
                  0x7fff - local_74 <
                  (uint)(0x80000000 < in_stack_00000008 ||
                        0x80000000 - in_stack_00000008 <
                        (uint)(__return_storage_ptr__ != (float10 *)0x0)));
    if (uVar9 != 0) {
      return (float10 *)-uVar9;
    }
    fVar28 = (float10)CONCAT28(param_1._0_2_,CONCAT44(in_stack_00000008,__return_storage_ptr__)) *
             (float10)9.223372e+18;
    uStack_38 = (ushort)((unkuint10)fVar28 >> 0x40);
    local_40 = SUB104(fVar28,0);
    uStack_3c = (uint)((unkuint10)fVar28 >> 0x20);
    local_74 = uStack_38 - 0x3f;
  }
  uVar6 = uStack_3c << 0xf | (uint)local_40 >> 0x11;
  uVar11 = uStack_3c >> 0x11;
  uVar7 = (int)local_40 << 0xf;
  uVar23 = uStack_3c >> 0x19 & 0x3f;
  uVar9 = uVar23 + 0x40;
  if ((local_74 & 1) == 0) {
    uVar9 = uVar23;
    uVar11 = uStack_3c >> 0x10;
    uVar6 = uStack_3c << 0x10 | (uint)local_40 >> 0x10;
    uVar7 = (int)local_40 << 0x10;
  }
  uVar1 = *(ushort *)(&DAT_00439938 + uVar9 * 2);
  uVar23 = uVar11 << 0x10 | uVar6 >> 0x10;
  uVar9 = (int)((ulonglong)uVar1 * 0x10000 *
                (ulonglong)
                (0xc0000000 -
                (int)(((ulonglong)uVar23 * (ulonglong)uVar1 * 0x10000 >> 0x20) *
                      (ulonglong)uVar1 * 0x10000 >> 0x20)) >> 0x20) * 2;
  uVar12 = uVar6 << 0x10 | uVar7 >> 0x10;
  uVar4 = (ulonglong)uVar9 * (ulonglong)uVar23 + ((ulonglong)uVar9 * (ulonglong)uVar12 >> 0x20);
  uVar15 = (uint)(uVar4 >> 0x20);
  lVar2 = (ulonglong)uVar15 * (ulonglong)uVar9 + ((uVar4 & 0xffffffff) * (ulonglong)uVar9 >> 0x20);
  iVar16 = (int)lVar2;
  uVar23 = -iVar16;
  uVar8 = (-0x40000000 - (int)((ulonglong)lVar2 >> 0x20)) - (uint)(iVar16 != 0);
  lVar2 = (ulonglong)uVar8 * (ulonglong)uVar9 + ((ulonglong)uVar23 * (ulonglong)uVar9 >> 0x20);
  uVar19 = (uint)lVar2;
  uVar13 = (int)((ulonglong)lVar2 >> 0x20) * 2 | uVar19 >> 0x1f;
  uVar19 = uVar19 * 2;
  lVar3 = (ulonglong)uVar15 * (ulonglong)uVar23 + ((uVar4 & 0xffffffff) * (ulonglong)uVar23 >> 0x20)
  ;
  uVar17 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar2 = (uVar4 & 0xffffffff) * (ulonglong)uVar8;
  uVar14 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar9 = (uint)CARRY4((uint)lVar2,(uint)lVar3);
  uVar23 = uVar17 + uVar14;
  lVar2 = (ulonglong)uVar15 * (ulonglong)uVar8 +
          (ulonglong)CONCAT14(CARRY4(uVar17,uVar14) || CARRY4(uVar23,uVar9),uVar23 + uVar9);
  uVar9 = (uint)lVar2;
  uVar15 = (int)((ulonglong)lVar2 >> 0x20) * 2 | uVar9 >> 0x1f;
  uVar9 = uVar9 * 2;
  lVar3 = (ulonglong)uVar15 * (ulonglong)uVar19 + ((ulonglong)uVar9 * (ulonglong)uVar19 >> 0x20);
  uVar14 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar2 = (ulonglong)uVar9 * (ulonglong)uVar13;
  uVar8 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar9 = (uint)CARRY4((uint)lVar2,(uint)lVar3);
  uVar23 = uVar8 + uVar14;
  lVar2 = (ulonglong)uVar15 * (ulonglong)uVar13 +
          (ulonglong)CONCAT14(CARRY4(uVar8,uVar14) || CARRY4(uVar23,uVar9),uVar23 + uVar9);
  iVar16 = (int)lVar2;
  uVar9 = -iVar16;
  uVar14 = (-0x40000000 - (int)((ulonglong)lVar2 >> 0x20)) - (uint)(iVar16 != 0);
  lVar3 = (ulonglong)uVar13 * (ulonglong)uVar9 + ((ulonglong)uVar19 * (ulonglong)uVar9 >> 0x20);
  uVar8 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar2 = (ulonglong)uVar19 * (ulonglong)uVar14;
  uVar19 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar9 = (uint)CARRY4((uint)lVar2,(uint)lVar3);
  uVar23 = uVar19 + uVar8;
  lVar2 = (ulonglong)uVar13 * (ulonglong)uVar14 +
          (ulonglong)CONCAT14(CARRY4(uVar19,uVar8) || CARRY4(uVar23,uVar9),uVar23 + uVar9);
  uVar23 = (uint)lVar2;
  uVar9 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar17 = (uVar23 & 0x7fffffff) >> 0x17 | (uVar9 * 2 | uVar23 >> 0x1f) << 8;
  uVar24 = uVar11 >> 8;
  uVar20 = uVar23 * 0x20000;
  uVar11 = uVar11 << 0x18 | uVar6 >> 8;
  uVar21 = uVar9 >> 0x17 & 0xff;
  uVar9 = (uint)((ulonglong)uVar17 * (ulonglong)uVar11);
  lVar2 = (ulonglong)uVar17 * (ulonglong)uVar24 +
          (ulonglong)uVar21 * (ulonglong)uVar11 + ((ulonglong)uVar17 * (ulonglong)uVar11 >> 0x20);
  uVar19 = (uint)lVar2;
  uVar8 = uVar23 >> 0xf & 0xff;
  lVar3 = (ulonglong)uVar20 * (ulonglong)uVar24 +
          (ulonglong)uVar8 * (ulonglong)uVar11 + ((ulonglong)uVar20 * (ulonglong)uVar11 >> 0x20);
  uVar11 = uVar24 * uVar8 + (int)((ulonglong)lVar3 >> 0x20);
  uVar15 = uVar11 >> 8 & 0xff;
  uVar11 = uVar11 * 0x1000000 | (uint)lVar3 >> 8;
  lVar3 = (ulonglong)uVar17 * (ulonglong)(uVar6 & 0xff) +
          (ulonglong)uVar21 * (ulonglong)uVar7 + ((ulonglong)uVar17 * (ulonglong)uVar7 >> 0x20);
  uVar6 = (uVar6 & 0xff) * uVar21 + (int)((ulonglong)lVar3 >> 0x20);
  uVar13 = uVar6 >> 8 & 0xff;
  uVar6 = uVar6 * 0x1000000 | (uint)lVar3 >> 8;
  uVar23 = uVar6 + uVar9;
  uVar9 = (uint)CARRY4(uVar6,uVar9);
  uVar6 = uVar13 + uVar19;
  uVar14 = uVar6 + uVar9;
  uVar18 = uVar23 + uVar11;
  uVar11 = (uint)CARRY4(uVar23,uVar11);
  uVar23 = uVar14 + uVar15;
  uVar10 = uVar23 + uVar11;
  uVar9 = uVar21 * uVar24 + (int)((ulonglong)lVar2 >> 0x20) +
          (uint)(CARRY4(uVar13,uVar19) || CARRY4(uVar6,uVar9)) +
          (uint)(CARRY4(uVar14,uVar15) || CARRY4(uVar23,uVar11));
  uVar22 = uVar9 >> 8 & 0xff;
  uVar13 = uVar9 * 0x1000000 | uVar10 >> 8;
  uVar10 = uVar10 & 0xff;
  uVar9 = (uint)((ulonglong)uVar13 * (ulonglong)uVar17);
  lVar2 = (ulonglong)uVar13 * (ulonglong)uVar21 +
          (ulonglong)uVar22 * (ulonglong)uVar17 + ((ulonglong)uVar13 * (ulonglong)uVar17 >> 0x20);
  uVar14 = (uint)lVar2;
  lVar3 = (ulonglong)uVar13 * (ulonglong)uVar8 +
          (ulonglong)uVar22 * (ulonglong)uVar20 + ((ulonglong)uVar13 * (ulonglong)uVar20 >> 0x20);
  uVar11 = uVar8 * uVar22 + (int)((ulonglong)lVar3 >> 0x20);
  uVar20 = uVar11 >> 8 & 0xff;
  uVar23 = (uint)lVar3 >> 8 | uVar11 * 0x1000000;
  lVar3 = (ulonglong)uVar18 * (ulonglong)uVar21 +
          (ulonglong)uVar10 * (ulonglong)uVar17 + ((ulonglong)uVar18 * (ulonglong)uVar17 >> 0x20);
  uVar6 = uVar21 * uVar10 + (int)((ulonglong)lVar3 >> 0x20);
  uVar11 = (uint)lVar3 >> 8 | uVar6 * 0x1000000;
  uVar19 = uVar23 + uVar9;
  uVar24 = uVar6 >> 8 & 0xff;
  uVar9 = (uint)CARRY4(uVar23,uVar9);
  uVar6 = uVar20 + uVar14;
  uVar25 = uVar6 + uVar9;
  iVar16 = uVar11 + uVar19;
  uVar11 = (uint)CARRY4(uVar11,uVar19);
  uVar23 = uVar25 + uVar24;
  iVar26 = uVar23 + uVar11;
  uVar15 = -iVar16;
  uVar19 = (uint)(iVar16 != 0);
  uVar8 = -iVar26;
  uVar17 = uVar8 - uVar19;
  uVar9 = (-0x4000 -
          (uVar22 * uVar21 + (int)((ulonglong)lVar2 >> 0x20) +
           (uint)(CARRY4(uVar20,uVar14) || CARRY4(uVar6,uVar9)) +
          (uint)(CARRY4(uVar25,uVar24) || CARRY4(uVar23,uVar11)))) -
          (uint)(iVar26 != 0 || uVar8 < uVar19);
  uVar24 = uVar9 >> 8 & 0xff;
  uVar11 = uVar9 * 0x1000000 | uVar17 >> 8;
  uVar9 = (uint)((ulonglong)uVar11 * (ulonglong)uVar13);
  lVar2 = (ulonglong)uVar11 * (ulonglong)uVar22 +
          (ulonglong)uVar24 * (ulonglong)uVar13 + ((ulonglong)uVar11 * (ulonglong)uVar13 >> 0x20);
  uVar14 = (uint)lVar2;
  uVar17 = uVar17 & 0xff;
  lVar3 = (ulonglong)uVar11 * (ulonglong)uVar10 +
          (ulonglong)uVar24 * (ulonglong)uVar18 + ((ulonglong)uVar11 * (ulonglong)uVar18 >> 0x20);
  local_80 = (int)((ulonglong)lVar3 >> 0x20);
  uVar11 = uVar24 * uVar10 + local_80;
  local_84 = (uint)lVar3;
  uVar10 = uVar11 >> 8 & 0xff;
  uVar6 = uVar11 * 0x1000000 | local_84 >> 8;
  lVar3 = (ulonglong)uVar17 * (ulonglong)uVar13 + ((ulonglong)uVar15 * (ulonglong)uVar13 >> 0x20) +
          (ulonglong)uVar15 * (ulonglong)uVar22;
  uVar11 = uVar17 * uVar22 + (int)((ulonglong)lVar3 >> 0x20);
  uVar13 = uVar11 >> 8 & 0xff;
  uVar11 = uVar11 * 0x1000000 | (uint)lVar3 >> 8;
  uVar19 = uVar6 + uVar9;
  uVar9 = (uint)CARRY4(uVar6,uVar9);
  uVar23 = uVar10 + uVar14;
  uVar17 = uVar23 + uVar9;
  uVar15 = uVar19 + uVar11;
  uVar11 = (uint)CARRY4(uVar19,uVar11);
  uVar19 = uVar17 + uVar13;
  iVar16 = uVar19 + uVar11;
  uVar6 = (uint)(3 < uVar15);
  uVar8 = iVar16 - 1;
  uVar20 = uVar8 + uVar6;
  uVar9 = uVar24 * uVar22 + (int)((ulonglong)lVar2 >> 0x20) +
          (uint)(CARRY4(uVar10,uVar14) || CARRY4(uVar23,uVar9)) +
          (uint)(CARRY4(uVar17,uVar13) || CARRY4(uVar19,uVar11)) + -1 +
          (uint)(iVar16 != 0 || CARRY4(uVar8,uVar6));
  uVar22 = uVar15 - 4 >> 0xe | uVar20 * 0x40000;
  uVar23 = uVar9 & 0xffff;
  uVar13 = uVar9 * 0x40000 | uVar20 >> 0xe;
  uVar24 = uVar20 >> 0x16 | uVar23 << 10;
  uVar23 = uVar23 >> 0xe;
  uVar6 = uVar20 >> 0xe & 0xff;
  uVar19 = (uint)((ulonglong)uVar6 * (ulonglong)uVar22);
  uVar14 = (uint)((ulonglong)uVar22 * (ulonglong)uVar22 >> 0x20);
  uVar9 = (uint)((ulonglong)uVar22 * (ulonglong)uVar22);
  uVar15 = uVar14 + uVar19;
  uVar17 = uVar15 + uVar19;
  lVar2 = (ulonglong)uVar22 * (ulonglong)uVar24;
  uVar8 = (uint)lVar2;
  uVar25 = uVar8 * 0x200;
  uVar20 = uVar13 + uVar7 * -0x10000;
  uVar18 = uVar20 + uVar25;
  uVar10 = uVar9 + uVar22;
  uVar9 = (uint)CARRY4(uVar9,uVar22);
  uVar11 = uVar18 + uVar17;
  uVar21 = uVar11 + uVar9;
  uVar7 = ((uVar23 - uVar12) - (uint)(uVar13 < uVar7 * 0x10000)) +
          (((int)((ulonglong)lVar2 >> 0x20) + uVar13 * uVar24) * 0x200 | uVar8 >> 0x17) +
          (uint)CARRY4(uVar20,uVar25) +
          uVar6 * uVar6 +
          (int)((ulonglong)uVar6 * (ulonglong)uVar22 >> 0x20) * 2 + (uint)CARRY4(uVar14,uVar19) +
          (uint)CARRY4(uVar15,uVar19) + (uint)(CARRY4(uVar18,uVar17) || CARRY4(uVar11,uVar9));
  uVar19 = uVar10 + uVar22;
  uVar9 = (uint)CARRY4(uVar10,uVar22);
  uVar6 = uVar21 + uVar13;
  uVar8 = uVar6 + uVar9;
  uVar11 = (uint)(0xfffffffe < uVar19);
  pfVar5 = (float10 *)
           (uVar7 + uVar23 + (uint)(CARRY4(uVar21,uVar13) || CARRY4(uVar6,uVar9)) +
            (uint)CARRY4(uVar8,uVar11) & 0xffff);
  if ((uVar19 != 0xffffffff || pfVar5 != (float10 *)0x0) || uVar8 + uVar11 != 0) {
    pfVar5 = (float10 *)((((uint)pfVar5 ^ uVar7 & 0xffff) & 0x8000) + 1);
  }
  return pfVar5;
}

