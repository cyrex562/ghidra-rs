
float10 * __cdecl __divxf3(float10 *__return_storage_ptr__,float10 param_1,float10 param_2)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  ulonglong uVar4;
  float10 *pfVar5;
  byte bVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  int iVar18;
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
  int iVar29;
  uint uVar30;
  uint uVar31;
  uint uVar32;
  uint uVar33;
  bool bVar34;
  uint in_stack_00000008;
  uint in_stack_00000016;
  uint local_194;
  int local_190;
  uint local_18c;
  uint local_188;
  uint local_184;
  float10 *local_180;
  uint local_16c;
  uint local_164;
  uint local_158;
  uint local_154;
  int local_14c;
  uint local_80;
  uint uStack_7c;
  ushort uStack_78;
  uint local_50 [8];
  float10 *local_30;
  uint local_2c [7];
  
  uStack_78 = (ushort)(in_stack_00000016 >> 0x10);
  local_16c = 0;
  pfVar5 = (float10 *)((uStack_78 ^ param_1._0_2_) & 0x8000);
  local_180 = __return_storage_ptr__;
  local_184 = in_stack_00000008;
  local_80 = (uint)((unkuint10)param_1 >> 0x20);
  local_188 = local_80;
  uStack_7c = (uint)(CONCAT46(in_stack_00000016,param_1._4_6_) >> 0x20);
  local_18c = uStack_7c;
  if (((param_1._0_2_ & 0x7fff) - 0x7fff < 0xffff8002) ||
     ((uStack_78 & 0x7fff) - 0x7fff < 0xffff8002)) {
    uVar19 = param_1._0_2_ & 0x7fff;
    if (0x7fff < uVar19 ||
        0x7fff - uVar19 <
        (uint)(0x80000000 < in_stack_00000008 ||
              0x80000000 - in_stack_00000008 < (uint)(__return_storage_ptr__ != (float10 *)0x0))) {
      return (float10 *)(in_stack_00000008 | 0x40000000);
    }
    uVar20 = uStack_78 & 0x7fff;
    if (0x7fff < uVar20 ||
        0x7fff - uVar20 <
        (uint)(0x80000000 < uStack_7c || 0x80000000 - uStack_7c < (uint)(local_80 != 0))) {
      return (float10 *)(uStack_7c | 0x40000000);
    }
    if ((uVar19 == 0x7fff && __return_storage_ptr__ == (float10 *)0x0) &&
        in_stack_00000008 == 0x80000000) {
      if ((local_80 == 0 && uVar20 == 0x7fff) &&
          (float10 *)(uStack_7c ^ 0x80000000) == (float10 *)0x0) {
        return (float10 *)(uStack_7c ^ 0x80000000);
      }
      return (float10 *)((uint)pfVar5 | 0x7fff);
    }
    if ((uVar20 == 0x7fff && local_80 == 0) && uStack_7c == 0x80000000) {
      return pfVar5;
    }
    if ((__return_storage_ptr__ == (float10 *)0x0 && (param_1._0_2_ & 0x7fff) == 0) &&
        in_stack_00000008 == 0) {
      return pfVar5;
    }
    if ((local_80 == 0 && (in_stack_00000016 & 0x7fff0000) == 0) && uStack_7c == 0) {
      return (float10 *)((uint)pfVar5 | 0x7fff);
    }
    if (uVar19 < (in_stack_00000008 < 0x80000000)) {
      local_2c[2] = 0;
      local_2c[1] = 0;
      local_50[4] = 0;
      local_50[5] = 0;
      local_50[6] = 0;
      local_50[7] = 0;
      iVar18 = 0x1f;
      if (__return_storage_ptr__ != (float10 *)0x0) {
        for (; (uint)__return_storage_ptr__ >> iVar18 == 0; iVar18 = iVar18 + -1) {
        }
      }
      local_30 = __return_storage_ptr__;
      bVar6 = 0x3f;
      if (__return_storage_ptr__ != (float10 *)0x0) {
        bVar6 = (byte)iVar18;
      }
      iVar18 = 0x1f;
      if (in_stack_00000008 != 0) {
        for (; in_stack_00000008 >> iVar18 == 0; iVar18 = iVar18 + -1) {
        }
      }
      bVar6 = (bVar6 ^ 0x1f) + 0x20;
      if (in_stack_00000008 != 0) {
        bVar6 = (byte)iVar18 ^ 0x1f;
      }
      bVar6 = bVar6 + 0x80;
      iVar18 = (int)(char)-(bVar6 >> 3 & 0xc);
      uVar19 = *(uint *)((int)local_50 + iVar18 + 0x20);
      local_184 = *(uint *)((int)local_2c + iVar18) << (bVar6 & 0x1f) |
                  uVar19 >> 0x20 - (bVar6 & 0x1f);
      local_180 = (float10 *)(uVar19 << (bVar6 & 0x1f));
      local_164 = (*(int *)((int)local_2c + iVar18 + 4) << (bVar6 & 0x1f) |
                  *(uint *)((int)local_2c + iVar18) >> 0x20 - (bVar6 & 0x1f)) & 0xffff;
      local_14c = 1 - (bVar6 & 0x7f);
    }
    else {
      local_14c = 0;
      local_164 = 0;
    }
    if (uVar20 < (uStack_7c < 0x80000000)) {
      local_50[3] = 0;
      local_50[2] = 0;
      iVar18 = 0x1f;
      if (local_80 != 0) {
        for (; local_80 >> iVar18 == 0; iVar18 = iVar18 + -1) {
        }
      }
      local_50[0] = local_80;
      local_50[1] = uStack_7c;
      bVar6 = 0x3f;
      if (local_80 != 0) {
        bVar6 = (byte)iVar18;
      }
      iVar18 = 0x1f;
      if (uStack_7c != 0) {
        for (; uStack_7c >> iVar18 == 0; iVar18 = iVar18 + -1) {
        }
      }
      bVar6 = (bVar6 ^ 0x1f) + 0x20;
      if (uStack_7c != 0) {
        bVar6 = (byte)iVar18 ^ 0x1f;
      }
      bVar6 = bVar6 + 0x80;
      local_14c = ((bVar6 & 0x7f) - 1) + local_14c;
      iVar18 = (int)(char)-(bVar6 >> 3 & 0xc);
      uVar19 = *(uint *)((int)local_50 + iVar18 + 4);
      local_18c = uVar19 << (bVar6 & 0x1f) |
                  *(uint *)((int)local_50 + iVar18) >> 0x20 - (bVar6 & 0x1f);
      local_188 = *(uint *)((int)local_50 + iVar18) << (bVar6 & 0x1f);
      local_16c = (*(int *)((int)local_50 + iVar18 + 8) << (bVar6 & 0x1f) |
                  uVar19 >> 0x20 - (bVar6 & 0x1f)) & 0xffff;
    }
  }
  else {
    local_164 = 0;
    local_14c = 0;
  }
  uVar27 = 0xf9de6484 - local_188;
  uVar23 = (0x7504f333 - local_18c) - (uint)(0xf9de6484 < local_188);
  lVar1 = (ulonglong)uVar23 * (ulonglong)local_188 +
          ((ulonglong)uVar27 * (ulonglong)local_188 >> 0x20);
  uVar7 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar11 = (uint)((ulonglong)uVar27 * (ulonglong)local_18c >> 0x20);
  uVar19 = (uint)CARRY4((uint)((ulonglong)uVar27 * (ulonglong)local_18c),(uint)lVar1);
  uVar20 = uVar7 + uVar11;
  lVar1 = (ulonglong)uVar23 * (ulonglong)local_18c +
          (ulonglong)CONCAT14(CARRY4(uVar7,uVar11) || CARRY4(uVar20,uVar19),uVar20 + uVar19) +
          CONCAT44((int)((ulonglong)local_16c * (ulonglong)uVar27 >> 0x20) + local_16c * uVar23,
                   (int)((ulonglong)local_16c * (ulonglong)uVar27));
  iVar18 = (int)lVar1;
  uVar19 = -iVar18;
  uVar24 = -(uint)(iVar18 != 0) - (int)((ulonglong)lVar1 >> 0x20);
  lVar1 = (ulonglong)uVar24 * (ulonglong)uVar27 + ((ulonglong)uVar19 * (ulonglong)uVar27 >> 0x20);
  uVar28 = (uint)lVar1;
  uVar11 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar1 = (ulonglong)uVar19 * (ulonglong)uVar23;
  uVar27 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar7 = (uint)lVar1;
  uVar19 = (uint)CARRY4(uVar7,uVar28);
  uVar20 = uVar11 + uVar27;
  lVar1 = (ulonglong)uVar24 * (ulonglong)uVar23 +
          (ulonglong)CONCAT14(CARRY4(uVar11,uVar27) || CARRY4(uVar20,uVar19),uVar20 + uVar19);
  uVar19 = (uint)lVar1;
  uVar11 = (int)((ulonglong)lVar1 >> 0x20) * 2 | uVar19 >> 0x1f;
  uVar23 = uVar19 * 2 | uVar7 + uVar28 >> 0x1f;
  lVar1 = (ulonglong)uVar11 * (ulonglong)local_188 +
          ((ulonglong)uVar23 * (ulonglong)local_188 >> 0x20);
  uVar27 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar7 = (uint)((ulonglong)uVar23 * (ulonglong)local_18c >> 0x20);
  uVar19 = (uint)CARRY4((uint)((ulonglong)uVar23 * (ulonglong)local_18c),(uint)lVar1);
  uVar20 = uVar7 + uVar27;
  lVar1 = (ulonglong)uVar11 * (ulonglong)local_18c +
          (ulonglong)CONCAT14(CARRY4(uVar7,uVar27) || CARRY4(uVar20,uVar19),uVar20 + uVar19) +
          CONCAT44((int)((ulonglong)local_16c * (ulonglong)uVar23 >> 0x20) + local_16c * uVar11,
                   (int)((ulonglong)local_16c * (ulonglong)uVar23));
  iVar18 = (int)lVar1;
  uVar19 = -iVar18;
  uVar24 = -(uint)(iVar18 != 0) - (int)((ulonglong)lVar1 >> 0x20);
  lVar1 = (ulonglong)uVar11 * (ulonglong)uVar19 + ((ulonglong)uVar23 * (ulonglong)uVar19 >> 0x20);
  uVar28 = (uint)lVar1;
  uVar27 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar1 = (ulonglong)uVar23 * (ulonglong)uVar24;
  uVar23 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar7 = (uint)lVar1;
  uVar19 = (uint)CARRY4(uVar7,uVar28);
  uVar20 = uVar27 + uVar23;
  lVar1 = (ulonglong)uVar11 * (ulonglong)uVar24 +
          (ulonglong)CONCAT14(CARRY4(uVar27,uVar23) || CARRY4(uVar20,uVar19),uVar20 + uVar19);
  uVar19 = (uint)lVar1;
  uVar27 = (int)((ulonglong)lVar1 >> 0x20) * 2 | uVar19 >> 0x1f;
  uVar23 = uVar19 * 2 | uVar7 + uVar28 >> 0x1f;
  uVar4 = (ulonglong)uVar27;
  lVar1 = (ulonglong)uVar27 * (ulonglong)local_188 +
          ((ulonglong)uVar23 * (ulonglong)local_188 >> 0x20);
  uVar7 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar11 = (uint)((ulonglong)uVar23 * (ulonglong)local_18c >> 0x20);
  uVar19 = (uint)CARRY4((uint)((ulonglong)uVar23 * (ulonglong)local_18c),(uint)lVar1);
  uVar20 = uVar11 + uVar7;
  lVar1 = uVar4 * local_18c +
          (ulonglong)CONCAT14(CARRY4(uVar11,uVar7) || CARRY4(uVar20,uVar19),uVar20 + uVar19) +
          CONCAT44(local_16c * uVar27 + (int)((ulonglong)local_16c * (ulonglong)uVar23 >> 0x20),
                   (int)((ulonglong)local_16c * (ulonglong)uVar23));
  iVar18 = (int)lVar1;
  uVar19 = -iVar18;
  uVar11 = -(uint)(iVar18 != 0) - (int)((ulonglong)lVar1 >> 0x20);
  lVar1 = uVar4 * uVar19 + ((ulonglong)uVar23 * (ulonglong)uVar19 >> 0x20);
  uVar24 = (uint)lVar1;
  uVar27 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar1 = (ulonglong)uVar23 * (ulonglong)uVar11;
  uVar23 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar7 = (uint)lVar1;
  uVar19 = (uint)CARRY4(uVar7,uVar24);
  uVar20 = uVar27 + uVar23;
  lVar1 = uVar4 * uVar11 +
          (ulonglong)CONCAT14(CARRY4(uVar27,uVar23) || CARRY4(uVar20,uVar19),uVar20 + uVar19);
  uVar19 = (uint)lVar1;
  uVar27 = (int)((ulonglong)lVar1 >> 0x20) * 2 | uVar19 >> 0x1f;
  uVar23 = uVar19 * 2 | uVar7 + uVar24 >> 0x1f;
  uVar4 = (ulonglong)uVar27;
  lVar1 = (ulonglong)uVar27 * (ulonglong)local_188 +
          ((ulonglong)uVar23 * (ulonglong)local_188 >> 0x20);
  uVar7 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar11 = (uint)((ulonglong)uVar23 * (ulonglong)local_18c >> 0x20);
  uVar19 = (uint)CARRY4((uint)((ulonglong)uVar23 * (ulonglong)local_18c),(uint)lVar1);
  uVar20 = uVar11 + uVar7;
  lVar1 = uVar4 * local_18c +
          (ulonglong)CONCAT14(CARRY4(uVar11,uVar7) || CARRY4(uVar20,uVar19),uVar20 + uVar19) +
          CONCAT44(local_16c * uVar27 + (int)((ulonglong)local_16c * (ulonglong)uVar23 >> 0x20),
                   (int)((ulonglong)local_16c * (ulonglong)uVar23));
  iVar18 = (int)lVar1;
  uVar19 = -iVar18;
  uVar11 = -(uint)(iVar18 != 0) - (int)((ulonglong)lVar1 >> 0x20);
  lVar1 = uVar4 * uVar19 + ((ulonglong)uVar23 * (ulonglong)uVar19 >> 0x20);
  uVar24 = (uint)lVar1;
  uVar27 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar1 = (ulonglong)uVar23 * (ulonglong)uVar11;
  uVar23 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar7 = (uint)lVar1;
  uVar19 = (uint)CARRY4(uVar7,uVar24);
  uVar20 = uVar27 + uVar23;
  lVar1 = uVar4 * uVar11 +
          (ulonglong)CONCAT14(CARRY4(uVar27,uVar23) || CARRY4(uVar20,uVar19),uVar20 + uVar19);
  uVar19 = (uint)lVar1;
  uVar27 = (int)((ulonglong)lVar1 >> 0x20) * 2 | uVar19 >> 0x1f;
  uVar28 = uVar19 * 2 | uVar7 + uVar24 >> 0x1f;
  uVar4 = (ulonglong)uVar27;
  lVar1 = (ulonglong)uVar27 * (ulonglong)local_188 +
          ((ulonglong)uVar28 * (ulonglong)local_188 >> 0x20);
  uVar7 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar11 = (uint)((ulonglong)uVar28 * (ulonglong)local_18c >> 0x20);
  uVar19 = (uint)CARRY4((uint)((ulonglong)uVar28 * (ulonglong)local_18c),(uint)lVar1);
  uVar20 = uVar11 + uVar7;
  lVar1 = uVar4 * local_18c +
          (ulonglong)CONCAT14(CARRY4(uVar11,uVar7) || CARRY4(uVar20,uVar19),uVar20 + uVar19) +
          CONCAT44(local_16c * uVar27 + (int)((ulonglong)local_16c * (ulonglong)uVar28 >> 0x20),
                   (int)((ulonglong)local_16c * (ulonglong)uVar28));
  iVar18 = (int)lVar1;
  uVar19 = -iVar18;
  uVar11 = -(uint)(iVar18 != 0) - (int)((ulonglong)lVar1 >> 0x20);
  lVar1 = uVar4 * uVar19 + ((ulonglong)uVar28 * (ulonglong)uVar19 >> 0x20);
  uVar24 = (uint)lVar1;
  uVar23 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar1 = (ulonglong)uVar28 * (ulonglong)uVar11;
  uVar27 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar7 = (uint)lVar1;
  uVar19 = (uint)CARRY4(uVar7,uVar24);
  uVar20 = uVar27 + uVar23;
  lVar1 = uVar4 * uVar11 +
          (ulonglong)CONCAT14(CARRY4(uVar27,uVar23) || CARRY4(uVar20,uVar19),uVar20 + uVar19);
  uVar19 = (uint)lVar1;
  uVar20 = uVar19 * 2 | uVar7 + uVar24 >> 0x1f;
  uVar21 = uVar20 - 1;
  uVar25 = (((int)((ulonglong)lVar1 >> 0x20) * 2 | uVar19 >> 0x1f) - 1) + (uint)(uVar20 != 0);
  uVar12 = (uint)((ulonglong)uVar25 * (ulonglong)local_188 >> 0x20);
  uVar19 = (uint)((ulonglong)uVar25 * (ulonglong)local_188);
  uVar13 = (uint)((ulonglong)uVar21 * (ulonglong)local_18c >> 0x20);
  uVar20 = (uint)((ulonglong)uVar21 * (ulonglong)local_18c);
  uVar7 = (uint)((ulonglong)uVar21 * (ulonglong)local_188 >> 0x20);
  iVar18 = (int)((ulonglong)uVar21 * (ulonglong)local_188);
  uVar27 = uVar20 + uVar19;
  uVar20 = (uint)CARRY4(uVar20,uVar19);
  uVar11 = uVar13 + uVar12;
  uVar24 = uVar11 + uVar20;
  local_194 = (uint)((ulonglong)uVar25 * (ulonglong)local_18c);
  uVar28 = uVar24 + local_194;
  local_190 = (int)((ulonglong)uVar25 * (ulonglong)local_18c >> 0x20);
  iVar29 = uVar27 + uVar7;
  uVar7 = (uint)CARRY4(uVar27,uVar7);
  iVar8 = uVar28 + uVar7;
  uVar19 = -iVar18;
  uVar27 = (uint)(iVar18 != 0);
  uVar23 = -iVar29;
  uVar14 = uVar23 - uVar27;
  uVar27 = (uint)(iVar29 != 0 || uVar23 < uVar27);
  uVar23 = -iVar8;
  uVar30 = uVar23 - uVar27;
  uVar7 = -(uint)(iVar8 != 0 || uVar23 < uVar27) -
          ((uint)(CARRY4(uVar13,uVar12) || CARRY4(uVar11,uVar20)) + local_190 +
           (uint)CARRY4(uVar24,local_194) + (uint)CARRY4(uVar28,uVar7));
  lVar1 = (ulonglong)uVar7 * (ulonglong)uVar25;
  uVar28 = (uint)lVar1;
  lVar2 = (ulonglong)uVar30 * (ulonglong)uVar25;
  uVar15 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar20 = (uint)lVar2;
  lVar2 = (ulonglong)uVar7 * (ulonglong)uVar21;
  uVar16 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar7 = (uint)lVar2;
  lVar2 = (ulonglong)uVar30 * (ulonglong)uVar21;
  uVar30 = uVar7 + uVar20;
  uVar20 = (uint)CARRY4(uVar7,uVar20);
  uVar27 = uVar16 + uVar15;
  uVar9 = uVar27 + uVar20;
  uVar10 = uVar9 + uVar28;
  lVar3 = (ulonglong)uVar14 * (ulonglong)uVar25;
  uVar17 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar23 = (uint)lVar3;
  lVar3 = (ulonglong)uVar19 * (ulonglong)uVar25;
  uVar24 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar12 = (uint)lVar3;
  lVar3 = (ulonglong)uVar14 * (ulonglong)uVar21;
  uVar14 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar13 = (uint)lVar3;
  uVar7 = (uint)CARRY4(uVar13,uVar12);
  uVar11 = uVar24 + uVar14;
  uVar26 = uVar11 + uVar7;
  local_158 = (uint)lVar2;
  uVar25 = uVar23 + local_158;
  uVar14 = (uint)(CARRY4(uVar24,uVar14) || CARRY4(uVar11,uVar7));
  uVar7 = (uint)CARRY4(uVar23,local_158);
  local_154 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar23 = uVar17 + local_154;
  uVar31 = uVar23 + uVar7;
  uVar22 = uVar25 + uVar26;
  uVar11 = (uint)CARRY4(uVar25,uVar26);
  uVar24 = uVar31 + uVar14;
  uVar32 = uVar24 + uVar11;
  uVar17 = (uint)(CARRY4(uVar17,local_154) || CARRY4(uVar23,uVar7));
  uVar7 = (uint)(CARRY4(uVar31,uVar14) || CARRY4(uVar24,uVar11));
  uVar14 = uVar17 + uVar7;
  uVar23 = uVar14 + uVar10;
  uVar26 = uVar23 + CARRY4(uVar32,uVar30);
  uVar19 = (uint)CARRY4((uint)((ulonglong)uVar19 * (ulonglong)uVar21 >> 0x20),uVar13 + uVar12);
  uVar11 = uVar22 + uVar19;
  uVar19 = (uint)CARRY4(uVar22,uVar19);
  iVar8 = uVar32 + uVar30 + uVar19;
  uVar19 = (uint)CARRY4(uVar32 + uVar30,uVar19);
  iVar18 = uVar26 + uVar19;
  uVar25 = uVar11 - 2;
  uVar11 = (uint)(1 < uVar11);
  uVar24 = iVar8 - 1;
  uVar4 = (ulonglong)(uVar24 + uVar11);
  uVar11 = (uint)(iVar8 != 0 || CARRY4(uVar24,uVar11));
  uVar24 = iVar18 - 1;
  uVar22 = uVar24 + uVar11;
  uVar24 = (uint)CARRY4(uVar17,uVar7) + (uint)CARRY4(uVar14,(uint)CARRY4(uVar32,uVar30)) +
           (uint)(CARRY4(uVar16,uVar15) || CARRY4(uVar27,uVar20)) + (int)((ulonglong)lVar1 >> 0x20)
           + (uint)CARRY4(uVar9,uVar28) +
           (uint)(CARRY4(uVar14,uVar10) || CARRY4(uVar23,(uint)CARRY4(uVar32,uVar30))) +
           (uint)CARRY4(uVar26,uVar19) + -1 + (uint)(iVar18 != 0 || CARRY4(uVar24,uVar11));
  uVar16 = local_184 << 2 | (uint)local_180 >> 0x1e;
  uVar30 = (local_164 & 0x3fff) << 2 | local_184 >> 0x1e;
  uVar26 = (int)local_180 << 2;
  uVar17 = (uint)((ulonglong)uVar24 * (ulonglong)uVar30 >> 0x20);
  uVar11 = (uint)((ulonglong)uVar24 * (ulonglong)uVar30);
  lVar1 = (ulonglong)uVar25 * (ulonglong)uVar30;
  uVar13 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar19 = (uint)lVar1;
  uVar14 = (uint)((ulonglong)uVar16 * (ulonglong)uVar24 >> 0x20);
  uVar23 = (uint)((ulonglong)uVar16 * (ulonglong)uVar24);
  uVar9 = (uint)(uVar4 * uVar16 >> 0x20);
  uVar20 = (uint)(uVar4 * uVar16);
  uVar10 = (uint)((ulonglong)uVar22 * (ulonglong)uVar26 >> 0x20);
  uVar12 = (uint)((ulonglong)uVar22 * (ulonglong)uVar26);
  uVar32 = uVar20 + uVar19;
  uVar19 = (uint)CARRY4(uVar20,uVar19);
  uVar7 = uVar9 + uVar13;
  uVar28 = uVar7 + uVar19;
  uVar20 = (uint)CARRY4(uVar32,uVar12);
  uVar27 = uVar28 + uVar10;
  bVar34 = CARRY4(uVar28,uVar10) || CARRY4(uVar27,uVar20);
  uVar27 = uVar27 + uVar20;
  uVar28 = (uint)(CARRY4(uVar9,uVar13) || CARRY4(uVar7,uVar19));
  local_158 = (uint)((ulonglong)uVar22 * (ulonglong)uVar30);
  uVar9 = uVar23 + local_158;
  uVar19 = (uint)CARRY4(uVar23,local_158);
  local_154 = (uint)((ulonglong)uVar22 * (ulonglong)uVar30 >> 0x20);
  uVar20 = uVar14 + local_154;
  uVar7 = uVar20 + uVar19;
  uVar21 = uVar7 + uVar11;
  uVar13 = (uint)(CARRY4(uVar14,local_154) || CARRY4(uVar20,uVar19));
  uVar19 = (uint)CARRY4(uVar7,uVar11);
  uVar23 = uVar13 + uVar17;
  uVar14 = uVar23 + uVar19;
  uVar11 = (uint)CARRY4(uVar28,(uint)bVar34);
  uVar20 = (uint)bVar34;
  uVar7 = uVar9 + uVar28;
  uVar10 = uVar7 + uVar20;
  uVar20 = (uint)(CARRY4(uVar9,uVar28) || CARRY4(uVar7,uVar20));
  uVar7 = uVar11 + uVar21;
  uVar15 = uVar7 + uVar20;
  uVar20 = (uint)(CARRY4(uVar11,uVar21) || CARRY4(uVar7,uVar20));
  uVar33 = uVar14 + uVar20;
  uVar9 = (uint)(uVar4 * uVar30 >> 0x20);
  uVar11 = (uint)(uVar4 * uVar30);
  uVar21 = (uint)((ulonglong)uVar22 * (ulonglong)uVar16 >> 0x20);
  uVar30 = (uint)((ulonglong)uVar22 * (ulonglong)uVar16);
  lVar1 = (ulonglong)uVar25 * (ulonglong)uVar16;
  uVar16 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar25 = (uint)((ulonglong)uVar26 * (ulonglong)uVar24 >> 0x20);
  uVar28 = (uint)((ulonglong)uVar26 * (ulonglong)uVar24);
  uVar22 = (uint)(uVar4 * uVar26 >> 0x20);
  uVar7 = (uint)CARRY4((uint)(uVar4 * uVar26),(uint)lVar1);
  uVar24 = uVar22 + uVar16;
  uVar26 = uVar28 + uVar11;
  uVar16 = (uint)(CARRY4(uVar22,uVar16) || CARRY4(uVar24,uVar7));
  uVar11 = (uint)CARRY4(uVar28,uVar11);
  uVar28 = uVar25 + uVar9;
  uVar31 = uVar28 + uVar11;
  uVar22 = uVar26 + uVar30;
  uVar9 = (uint)(CARRY4(uVar25,uVar9) || CARRY4(uVar28,uVar11));
  uVar11 = (uint)CARRY4(uVar26,uVar30);
  uVar28 = uVar31 + uVar21;
  uVar25 = uVar28 + uVar11;
  uVar11 = (uint)(CARRY4(uVar31,uVar21) || CARRY4(uVar28,uVar11));
  uVar28 = uVar9 + uVar11;
  uVar7 = (uint)CARRY4(uVar24 + uVar7,uVar32 + uVar12);
  uVar24 = uVar16 + uVar27;
  uVar30 = uVar24 + uVar7;
  uVar21 = (uint)(CARRY4(uVar16,uVar27) || CARRY4(uVar24,uVar7));
  uVar9 = (uint)CARRY4(uVar9,uVar11);
  uVar16 = uVar25 + uVar10;
  uVar7 = (uint)CARRY4(uVar25,uVar10);
  uVar11 = uVar28 + uVar15;
  uVar12 = uVar11 + uVar7;
  uVar7 = (uint)(CARRY4(uVar28,uVar15) || CARRY4(uVar11,uVar7));
  uVar27 = uVar9 + uVar33;
  uVar28 = uVar27 + uVar7;
  uVar11 = (uint)CARRY4(uVar30,uVar22);
  uVar24 = uVar16 + uVar21;
  uVar10 = uVar24 + uVar11;
  uVar30 = (uint)CARRY4(uVar21,(uint)CARRY4(uVar30,uVar22));
  uVar11 = (uint)(CARRY4(uVar16,uVar21) || CARRY4(uVar24,uVar11));
  uVar24 = uVar30 + uVar12;
  uVar15 = uVar24 + uVar11;
  uVar11 = (uint)(CARRY4(uVar30,uVar12) || CARRY4(uVar24,uVar11));
  iVar18 = uVar28 + uVar11;
  local_14c = ((param_1._0_2_ & 0x7fff) - (uStack_78 & 0x7fff)) + local_14c;
  if ((byte)((CARRY4(uVar13,uVar17) || CARRY4(uVar23,uVar19)) + CARRY4(uVar14,uVar20) +
             (CARRY4(uVar9,uVar33) || CARRY4(uVar27,uVar7)) + CARRY4(uVar28,uVar11)) < (iVar18 == 0)
     ) {
    local_14c = local_14c + -1;
  }
  else {
    uVar10 = uVar10 >> 1 | uVar15 * -0x80000000;
    uVar15 = uVar15 >> 1 | iVar18 * -0x80000000;
  }
  iVar18 = (int)((ulonglong)uVar10 * (ulonglong)local_188);
  uVar19 = -iVar18;
  uVar20 = -(uint)(iVar18 != 0) -
           (uVar15 * local_188 +
           uVar10 * local_18c + (int)((ulonglong)uVar10 * (ulonglong)local_188 >> 0x20));
  if (local_14c < 0x4000) {
    if (local_14c < -0x3ffe) {
      if (((local_14c == -0x3fff) &&
          (uVar7 = local_16c << 0x1f | local_18c >> 1,
          local_16c >> 1 <
          (uint)(uVar7 < uVar20 ||
                uVar7 - uVar20 < (uint)((local_188 >> 1 | local_18c << 0x1f) < uVar19)))) &&
         (uVar15 == 0x7fffffff && uVar10 == 0xffffffff)) {
        pfVar5 = (float10 *)((uint)pfVar5 | 1);
      }
    }
    else {
      uVar7 = local_16c << 0x1f | local_18c >> 1;
      pfVar5 = (float10 *)
               (uVar15 + CARRY4(uVar10,(uint)(local_16c >> 1 <
                                             (uint)(uVar7 < uVar20 ||
                                                   uVar7 - uVar20 <
                                                   (uint)((local_188 >> 1 | local_18c << 0x1f) <
                                                         uVar19)))) | 0x80000000);
    }
  }
  else {
    pfVar5 = (float10 *)((uint)pfVar5 | 0x7fff);
  }
  return pfVar5;
}

