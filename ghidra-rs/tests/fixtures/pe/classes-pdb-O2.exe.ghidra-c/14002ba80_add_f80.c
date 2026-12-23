
float10 * __cdecl add_f80(float10 *__return_storage_ptr__,float10 *param_1,float10 *param_2)

{
  uint uVar1;
  ushort uVar2;
  longlong lVar3;
  longlong lVar4;
  ushort uVar5;
  byte bVar6;
  byte bVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  uint uVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  uint uVar17;
  bool bVar18;
  float10 fVar19;
  float10 fVar20;
  ulonglong local_c8;
  ushort uStack_c0;
  ulonglong local_b8;
  ushort uStack_b0;
  
  fVar19 = *param_2;
  fVar20 = *param_1;
  uStack_b0 = (ushort)((unkuint10)fVar19 >> 0x40);
  uStack_c0 = (ushort)((unkuint10)fVar20 >> 0x40);
  local_b8 = SUB108(fVar19,0);
  local_c8 = SUB108(fVar20,0);
  uVar10 = (ulonglong)(uStack_c0 & 0x7fff);
  uVar12 = (ulonglong)(uStack_b0 & 0x7fff);
  uVar8 = (ulonglong)
          (ushort)((short)(uStack_c0 & 0x7fff) + -0x8000 + (ushort)(0x7fffffffffffffff < local_c8));
  if ((uVar8 < 0x8000 ||
       uVar8 - 0x8000 < (ulonglong)(local_c8 + 0x8000000000000000 < 0x8000000000000001)) ||
     (uVar8 = (ulonglong)
              (ushort)((short)(uStack_b0 & 0x7fff) + -0x8000 +
                      (ushort)(0x7fffffffffffffff < local_b8)),
     uVar8 < 0x8000 ||
     uVar8 - 0x8000 < (ulonglong)(local_b8 + 0x8000000000000000 < 0x8000000000000001))) {
    if (uVar10 < 0x8000 && (ulonglong)(0x8000000000000000 < local_c8) <= 0x7fff - uVar10) {
      if (uVar12 < 0x8000 && (ulonglong)(0x8000000000000000 < local_b8) <= 0x7fff - uVar12) {
        if (uVar10 == 0x7fff && local_c8 == 0x8000000000000000) {
          fVar19 = fVar20;
          if ((uStack_b0 ^ uStack_c0) == 0x8000 && local_b8 == local_c8) {
            fVar19 = (float10)NAN;
          }
        }
        else if (!(uVar12 == 0x7fff && local_b8 == 0x8000000000000000)) {
          if (local_c8 != 0 || uVar10 != 0) {
            if (local_b8 == 0 && uVar12 == 0) goto LAB_14002be72;
            goto LAB_14002bb2c;
          }
          fVar20 = fVar19;
          if (uVar12 != 0 || local_b8 != 0) goto LAB_14002be72;
          fVar19 = (float10)CONCAT28(uStack_b0 & uStack_c0,local_b8 & local_c8);
        }
      }
      else {
        fVar19 = (float10)CONCAT28(uStack_b0,local_b8 | 0x4000000000000000);
      }
    }
    else {
      fVar19 = (float10)CONCAT28(uStack_c0,local_c8 | 0x4000000000000000);
    }
  }
  else {
LAB_14002bb2c:
    bVar18 = uVar10 - uVar12 < (ulonglong)(local_c8 < local_b8);
    uVar5 = uStack_c0;
    uVar8 = local_c8;
    if (uVar10 < uVar12 || bVar18) {
      uVar5 = uStack_b0;
      uVar8 = local_b8;
      local_b8 = local_c8;
    }
    uVar2 = uStack_b0;
    if (uVar10 < uVar12 || bVar18) {
      uVar2 = uStack_c0;
    }
    uVar17 = uVar2 & 0x7fff;
    uVar10 = 0;
    uVar14 = uVar5 & 0x7fff;
    if ((uVar5 & 0x7fff) == 0) {
      lVar3 = 0x3f;
      if (uVar8 != 0) {
        for (; uVar8 >> lVar3 == 0; lVar3 = lVar3 + -1) {
        }
      }
      uVar14 = (uint)lVar3 ^ 0x3f;
      uVar1 = uVar14 - 0x80;
      bVar6 = (byte)uVar1;
      bVar7 = bVar6 & 0x3f;
      uVar12 = uVar8 >> 0x40 - bVar7;
      uVar11 = uVar8 << (bVar6 & 0x3f);
      uVar8 = uVar11;
      uVar12 = 0L << bVar7 | uVar12;
      if ((uVar1 & 0x40) != 0) {
        uVar8 = 0;
        uVar12 = uVar11;
      }
      uVar14 = 1 - uVar14;
    }
    else {
      uVar12 = 0;
    }
    if ((uVar2 & 0x7fff) == 0) {
      lVar3 = 0x3f;
      if (local_b8 != 0) {
        for (; local_b8 >> lVar3 == 0; lVar3 = lVar3 + -1) {
        }
      }
      uVar17 = (uint)lVar3 ^ 0x3f;
      uVar1 = uVar17 - 0x80;
      bVar6 = (byte)uVar1;
      bVar7 = bVar6 & 0x3f;
      uVar10 = local_b8 >> 0x40 - bVar7;
      uVar11 = local_b8 << (bVar6 & 0x3f);
      local_b8 = uVar11;
      uVar10 = 0L << bVar7 | uVar10;
      if ((uVar1 & 0x40) != 0) {
        local_b8 = 0;
        uVar10 = uVar11;
      }
      uVar17 = 1 - uVar17;
    }
    uVar5 = uVar5 & 0x8000;
    uVar16 = uVar12 << 3 | uVar8 >> 0x3d;
    uVar12 = local_b8 << 3;
    uVar11 = uVar10 << 3 | local_b8 >> 0x3d | 4;
    uVar17 = uVar14 - uVar17;
    if (uVar17 == 0) {
LAB_14002bc1a:
      if (-1 < (short)(uStack_b0 ^ uStack_c0)) goto LAB_14002bc2b;
LAB_14002bd20:
      uVar16 = uVar16 | 4;
      uVar8 = uVar8 * 8;
      uVar13 = uVar8 - uVar12;
      uVar10 = (uVar16 - uVar11) - (ulonglong)(uVar8 < uVar12);
      fVar20 = (float10)0;
      if ((((uint)uVar16 ^ (uint)uVar11) & 0xffff) == 0 && uVar8 == uVar12) goto LAB_14002be72;
      if (3 < ((uint)uVar10 & 0xffff)) goto LAB_14002bd92;
      uVar12 = uVar10 << 0x30 | uVar13 >> 0x10;
      lVar3 = 0x3f;
      if (uVar12 != 0) {
        for (; uVar12 >> lVar3 == 0; lVar3 = lVar3 + -1) {
        }
      }
      lVar4 = 0x3f;
      if (uVar13 << 0x30 != 0) {
        for (; (uVar13 << 0x30) >> lVar4 == 0; lVar4 = lVar4 + -1) {
        }
      }
      uVar17 = (uint)lVar4 ^ 0x3f | 0x40;
      if (uVar12 != 0) {
        uVar17 = (uint)lVar3 ^ 0x3f;
      }
      uVar17 = uVar17 - 0xd;
      bVar7 = (byte)uVar17 & 0x3f;
      uVar12 = uVar13 >> 0x40 - bVar7;
      uVar8 = uVar13 << ((byte)uVar17 & 0x3f);
      uVar13 = uVar8;
      uVar10 = uVar10 << bVar7 | uVar12;
      if ((uVar17 & 0x40) != 0) {
        uVar13 = 0;
        uVar10 = uVar8;
      }
      uVar14 = uVar14 - uVar17;
    }
    else {
      if (uVar17 < 0x50) {
        bVar6 = (byte)uVar17;
        bVar7 = 0x50 - bVar6;
        uVar15 = uVar12 << (bVar7 & 0x3f);
        bVar18 = (bVar7 & 0x40) != 0;
        uVar13 = uVar11 << (bVar7 & 0x3f) | uVar12 >> 0x40 - (bVar7 & 0x3f);
        if (bVar18) {
          uVar13 = uVar15;
        }
        if (bVar18) {
          uVar15 = 0;
        }
        uVar10 = uVar10 << 3 & 0xffff | local_b8 >> 0x3d | 4;
        uVar9 = uVar10 >> (bVar6 & 0x3f);
        uVar11 = uVar9;
        uVar12 = uVar12 >> (bVar6 & 0x3f) | uVar10 << 0x40 - (bVar6 & 0x3f);
        if ((uVar17 & 0x40) != 0) {
          uVar11 = 0;
          uVar12 = uVar9;
        }
        uVar12 = uVar12 | (uVar15 != 0 || (uVar13 & 0xffff) != 0);
        goto LAB_14002bc1a;
      }
      uVar12 = 1;
      uVar11 = 0;
      if ((short)(uStack_b0 ^ uStack_c0) < 0) goto LAB_14002bd20;
LAB_14002bc2b:
      uVar13 = uVar8 * 8 + uVar12;
      uVar10 = uVar11 + (uVar16 | 4) + (ulonglong)CARRY8(uVar8 * 8,uVar12);
      if ((uVar10 & 8) != 0) {
        uVar13 = uVar13 >> 1 | uVar10 << 0x3f | (ulonglong)((uint)uVar12 & 1);
        uVar10 = (uVar10 & 0xffff) >> 1;
        uVar14 = uVar14 + 1;
      }
LAB_14002bd92:
      if (0x7ffe < (int)uVar14) {
        fVar19 = (float10)CONCAT28(uVar5 | 0x7fff,0x8000000000000000);
        goto LAB_14002be70;
      }
    }
    if ((int)uVar14 < 1) {
      bVar7 = 4 - (char)uVar14;
      uVar12 = uVar13 >> (bVar7 & 0x3f) | (uVar10 & 0xffff) << 0x40 - (bVar7 & 0x3f);
      uVar10 = (uVar10 & 0xffff) >> (bVar7 & 0x3f);
      if ((bVar7 & 0x40) == 0) {
        uVar8 = uVar10;
      }
      else {
        uVar8 = 0;
        uVar12 = uVar10;
      }
      fVar19 = (float10)CONCAT28(uVar5 | (ushort)uVar8,uVar12);
    }
    else {
      uVar11 = uVar10 << 0x3d | uVar13 >> 3;
      uVar17 = (uint)uVar13 & 7;
      uVar12 = (ulonglong)(4 < uVar17);
      uVar8 = uVar12 + uVar11;
      uVar10 = (ulonglong)((uint)(uVar17 == 4) & (uint)uVar8);
      fVar19 = (float10)CONCAT28(((ushort)uVar14 | uVar5) + (ushort)CARRY8(uVar12,uVar11) +
                                 (ushort)CARRY8(uVar10,uVar8),uVar10 + uVar8 | 0x8000000000000000);
    }
  }
LAB_14002be70:
  fVar20 = fVar19;
LAB_14002be72:
  *__return_storage_ptr__ = fVar20;
  return __return_storage_ptr__;
}

