
float10 * __cdecl __mulxf3(float10 *__return_storage_ptr__,float10 param_1,float10 param_2)

{
  longlong lVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  byte bVar8;
  float10 *pfVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  float10 *pfVar17;
  float10 *in_stack_00000008;
  uint in_stack_00000016;
  float10 *local_10c;
  int local_108;
  uint local_100;
  uint local_30;
  uint uStack_2c;
  ushort uStack_28;
  
  uStack_28 = (ushort)(in_stack_00000016 >> 0x10);
  local_108 = 0;
  uVar15 = uStack_28 & 0x7fff;
  pfVar9 = (float10 *)((uStack_28 ^ param_1._0_2_) & 0x8000);
  local_10c = __return_storage_ptr__;
  local_30 = (uint)((unkuint10)param_1 >> 0x20);
  local_100 = local_30;
  uStack_2c = (uint)(CONCAT46(in_stack_00000016,param_1._4_6_) >> 0x20);
  if (((param_1._0_2_ & 0x7fff) - 0x7fff < 0xffff8002) || (uVar15 - 0x7fff < 0xffff8002)) {
    uVar3 = param_1._0_2_ & 0x7fff;
    if (0x7fff < uVar3 ||
        0x7fff - uVar3 <
        (uint)((float10 *)0x80000000 < in_stack_00000008 ||
              0x80000000U - (int)in_stack_00000008 <
              (uint)(__return_storage_ptr__ != (float10 *)0x0))) {
      return (float10 *)((uint)in_stack_00000008 | 0x40000000);
    }
    uVar4 = uStack_28 & 0x7fff;
    if (0x7fff < uVar4 ||
        0x7fff - uVar4 <
        (uint)(0x80000000 < uStack_2c || 0x80000000 - uStack_2c < (uint)(local_30 != 0))) {
      return (float10 *)(uint)uStack_28;
    }
    if ((uVar3 == 0x7fff && __return_storage_ptr__ == (float10 *)0x0) &&
        in_stack_00000008 == (float10 *)0x80000000) {
      if ((local_30 == 0 && (in_stack_00000016 & 0x7fff0000) == 0) && uStack_2c == 0) {
        return (float10 *)0x80000000;
      }
      return (float10 *)((uint)pfVar9 | 0x7fff);
    }
    if ((uVar4 == 0x7fff && local_30 == 0) && uStack_2c == 0x80000000) {
      if ((__return_storage_ptr__ == (float10 *)0x0 && (param_1._0_2_ & 0x7fff) == 0) &&
          in_stack_00000008 == (float10 *)0x0) {
        return (float10 *)0x0;
      }
      return (float10 *)((uint)pfVar9 | 0x7fff);
    }
    if ((__return_storage_ptr__ == (float10 *)0x0 && (param_1._0_2_ & 0x7fff) == 0) &&
        in_stack_00000008 == (float10 *)0x0) {
      return pfVar9;
    }
    if ((local_30 == 0 && (in_stack_00000016 & 0x7fff0000) == 0) && uStack_2c == 0) {
      return pfVar9;
    }
    local_108 = 0;
    if ((param_1._0_2_ & 0x7fff) == 0 ||
        uVar3 - 1 < (uint)(in_stack_00000008 < (float10 *)0x80000000)) {
      uVar3 = 0x1f;
      if (in_stack_00000008 != (float10 *)0x0) {
        for (; (uint)in_stack_00000008 >> uVar3 == 0; uVar3 = uVar3 - 1) {
        }
      }
      uVar2 = 0x1f;
      if (__return_storage_ptr__ != (float10 *)0x0) {
        for (; (uint)__return_storage_ptr__ >> uVar2 == 0; uVar2 = uVar2 - 1) {
        }
      }
      uVar2 = uVar2 ^ 0x1f | 0x20;
      if (in_stack_00000008 != (float10 *)0x0) {
        uVar2 = uVar3 ^ 0x1f;
      }
      bVar8 = (byte)uVar2 & 0x1f;
      pfVar17 = (float10 *)((int)__return_storage_ptr__ << ((byte)uVar2 & 0x1f));
      local_10c = (float10 *)0x0;
      if ((uVar2 & 0x20) == 0) {
        in_stack_00000008 =
             (float10 *)
             ((int)in_stack_00000008 << bVar8 | (uint)__return_storage_ptr__ >> 0x20 - bVar8);
        local_10c = pfVar17;
      }
      else {
        in_stack_00000008 = pfVar17;
      }
      local_108 = 1 - uVar2;
    }
    if ((in_stack_00000016 & 0x7fff0000) == 0 || uVar4 - 1 < (uint)(uStack_2c < 0x80000000)) {
      uVar3 = 0x1f;
      if (local_30 != 0) {
        for (; local_30 >> uVar3 == 0; uVar3 = uVar3 - 1) {
        }
      }
      uVar4 = 0x1f;
      if (uStack_2c != 0) {
        for (; uStack_2c >> uVar4 == 0; uVar4 = uVar4 - 1) {
        }
      }
      uVar3 = uVar3 ^ 0x1f | 0x20;
      if (uStack_2c != 0) {
        uVar3 = uVar4 ^ 0x1f;
      }
      bVar8 = (byte)uVar3 & 0x1f;
      uVar4 = local_30 << ((byte)uVar3 & 0x1f);
      local_100 = uVar4;
      uStack_2c = uStack_2c << bVar8 | local_30 >> 0x20 - bVar8;
      if ((uVar3 & 0x20) != 0) {
        local_100 = 0;
        uStack_2c = uVar4;
      }
      local_108 = (local_108 - uVar3) + 1;
    }
  }
  uVar11 = (uint)(ZEXT48(local_10c) * (ulonglong)local_100 >> 0x20);
  uVar2 = (uint)(ZEXT48(local_10c) * (ulonglong)local_100);
  lVar1 = (ulonglong)(uStack_2c | 0x80000000) * ZEXT48(local_10c);
  uVar12 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar3 = (uint)lVar1;
  lVar1 = (ulonglong)((uint)in_stack_00000008 | 0x80000000) * (ulonglong)local_100;
  uVar13 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar4 = (uint)lVar1;
  lVar1 = (ulonglong)((uint)in_stack_00000008 | 0x80000000) * (ulonglong)(uStack_2c | 0x80000000);
  uVar5 = (uint)lVar1;
  uVar16 = uVar3 + uVar11;
  uVar14 = (uint)CARRY4(uVar3,uVar11);
  uVar6 = uVar5 + uVar12;
  uVar7 = uVar6 + uVar13;
  uVar11 = uVar16 + uVar4;
  uVar3 = (uint)CARRY4(uVar16,uVar4);
  uVar4 = uVar7 + uVar14;
  uVar16 = uVar4 + uVar3;
  uVar3 = (int)((ulonglong)lVar1 >> 0x20) + (uint)CARRY4(uVar5,uVar12) + (uint)CARRY4(uVar6,uVar13)
          + (uint)(CARRY4(uVar7,uVar14) || CARRY4(uVar4,uVar3));
  iVar10 = local_108 + -0x3fff + (param_1._0_2_ & 0x7fff) + uVar15;
  if ((int)uVar3 < 0) {
    iVar10 = iVar10 + 1;
  }
  else {
    uVar3 = uVar3 * 2 | uVar16 >> 0x1f;
    uVar16 = uVar16 * 2 | uVar11 >> 0x1f;
    uVar11 = uVar11 * 2 | uVar2 >> 0x1f;
    uVar2 = uVar2 * 2;
  }
  if (iVar10 < 0x7fff) {
    if (iVar10 < 1) {
      uVar15 = 1 - iVar10;
      if (0x3f < uVar15) {
        return pfVar9;
      }
      bVar8 = (char)iVar10 - 1;
      uVar5 = uVar2 << (bVar8 & 0x1f);
      uVar4 = uVar5;
      if ((bVar8 & 0x20) != 0) {
        uVar4 = 0;
      }
      uVar6 = uVar11 << (bVar8 & 0x1f) | uVar2 >> 0x20 - (bVar8 & 0x1f);
      if ((bVar8 & 0x20) != 0) {
        uVar6 = uVar5;
      }
      uVar7 = uVar16 << (bVar8 & 0x1f);
      uVar5 = uVar7;
      if ((bVar8 & 0x20) != 0) {
        uVar5 = 0;
      }
      uVar12 = uVar3 << (bVar8 & 0x1f) | uVar16 >> 0x20 - (bVar8 & 0x1f);
      if ((bVar8 & 0x20) != 0) {
        uVar12 = uVar7;
      }
      bVar8 = (byte)uVar15;
      uVar13 = uVar3 >> (bVar8 & 0x1f);
      uVar7 = uVar13;
      if ((uVar15 & 0x20) != 0) {
        uVar7 = 0;
      }
      uVar16 = uVar16 >> (bVar8 & 0x1f) | uVar3 << 0x20 - (bVar8 & 0x1f);
      if ((uVar15 & 0x20) != 0) {
        uVar16 = uVar13;
      }
      uVar13 = uVar11 >> (bVar8 & 0x1f);
      uVar3 = uVar13;
      if ((uVar15 & 0x20) != 0) {
        uVar3 = 0;
      }
      uVar2 = uVar2 >> (bVar8 & 0x1f) | uVar11 << 0x20 - (bVar8 & 0x1f);
      if ((uVar15 & 0x20) != 0) {
        uVar2 = uVar13;
      }
      uVar11 = uVar3 | uVar12;
      uVar3 = uVar7 | 0x80000000;
      uVar2 = uVar2 | uVar5 | (uint)(uVar6 != 0 || uVar4 != 0);
    }
    uVar15 = (uint)(0x80000000 < uVar11 || 0x80000000 - uVar11 < (uint)(uVar2 != 0));
    uVar4 = uVar16 + uVar15;
    pfVar9 = (float10 *)
             (uVar3 + CARRY4(uVar16,uVar15) +
              (uint)CARRY4((uVar11 == 0x80000000 && uVar2 == 0) & uVar4,uVar4) | 0x80000000);
  }
  else {
    pfVar9 = (float10 *)((uint)pfVar9 | 0x7fff);
  }
  return pfVar9;
}

