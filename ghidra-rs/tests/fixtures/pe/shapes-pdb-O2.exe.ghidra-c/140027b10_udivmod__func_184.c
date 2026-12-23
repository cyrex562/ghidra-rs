
ulong128 * __cdecl
udivmod__func_184(ulong128 *__return_storage_ptr__,ulong128 *param_1,ulong128 *param_2,
                 ulong128 *param_3)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  ulong128 *puVar5;
  ulong128 *puVar6;
  sbyte sVar7;
  byte bVar8;
  ulonglong uVar9;
  byte bVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  ulong128 *puVar15;
  ulonglong uVar16;
  bool bVar17;
  ulonglong *in_stack_00000028;
  
  if (param_1 < param_3 ||
      (ulonglong)((longlong)param_1 - (longlong)param_3) <
      (ulonglong)(__return_storage_ptr__ < param_2)) {
    if (in_stack_00000028 != (ulonglong *)0x0) {
      *in_stack_00000028 = (ulonglong)__return_storage_ptr__;
      in_stack_00000028[1] = (ulonglong)param_1;
    }
    puVar15 = (ulong128 *)0x0;
  }
  else if (param_3 == (ulong128 *)0x0) {
    if (param_1 < param_2) {
      uVar9 = 0x3f;
      if (param_2 != (ulong128 *)0x0) {
        for (; (ulonglong)param_2 >> uVar9 == 0; uVar9 = uVar9 - 1) {
        }
      }
      bVar8 = (byte)(uVar9 ^ 0x3f);
      if ((uVar9 ^ 0x3f) != 0) {
        param_2 = (ulong128 *)((longlong)param_2 << (bVar8 & 0x3f));
        param_1 = (ulong128 *)
                  ((ulonglong)__return_storage_ptr__ >> (-bVar8 & 0x3f) |
                  (longlong)param_1 << (bVar8 & 0x3f));
        __return_storage_ptr__ = (ulong128 *)((longlong)__return_storage_ptr__ << (bVar8 & 0x3f));
      }
      uVar9 = (ulonglong)param_2 >> 0x20;
      if ((ulonglong)param_1 >> 0x20 == 0) {
        uVar13 = ((ulonglong)param_1 & 0xffffffff) / uVar9;
        uVar14 = ((ulonglong)param_1 & 0xffffffff) % uVar9;
      }
      else {
        uVar13 = (ulonglong)param_1 / uVar9;
        uVar14 = (ulonglong)param_1 % uVar9;
      }
      do {
        if ((uVar13 >> 0x20 == 0) &&
           (uVar13 * ((ulonglong)param_2 & 0xffffffff) <=
            (uVar14 << 0x20 | (ulonglong)__return_storage_ptr__ >> 0x20))) break;
        uVar13 = uVar13 - 1;
        uVar14 = uVar14 + uVar9;
      } while (uVar14 >> 0x20 == 0);
      uVar14 = ((longlong)param_1 << 0x20 | (ulonglong)__return_storage_ptr__ >> 0x20) -
               uVar13 * (longlong)param_2;
      if (uVar14 >> 0x20 == 0) {
        uVar16 = (uVar14 & 0xffffffff) / uVar9;
        uVar11 = (uVar14 & 0xffffffff) % uVar9;
      }
      else {
        uVar16 = uVar14 / uVar9;
        uVar11 = uVar14 % uVar9;
      }
      do {
        if ((uVar16 >> 0x20 == 0) &&
           (uVar16 * ((ulonglong)param_2 & 0xffffffff) <=
            (uVar11 << 0x20 | (ulonglong)__return_storage_ptr__ & 0xffffffff))) break;
        uVar16 = uVar16 - 1;
        uVar11 = uVar11 + uVar9;
      } while (uVar11 >> 0x20 == 0);
      uVar9 = (uVar14 << 0x20 | (ulonglong)__return_storage_ptr__ & 0xffffffff) -
              (longlong)param_2 * uVar16 >> (bVar8 & 0x3f);
      puVar15 = (ulong128 *)((uVar13 << 0x20) + uVar16);
    }
    else {
      if (((ulonglong)param_1 | (ulonglong)param_2) >> 0x20 == 0) {
        uVar13 = ((ulonglong)param_1 & 0xffffffff) % ((ulonglong)param_2 & 0xffffffff);
        uVar9 = 0x3f;
        if (param_2 != (ulong128 *)0x0) {
          for (; (ulonglong)param_2 >> uVar9 == 0; uVar9 = uVar9 - 1) {
          }
        }
      }
      else {
        uVar13 = (ulonglong)param_1 % (ulonglong)param_2;
        uVar9 = 0x3f;
        if (param_2 != (ulong128 *)0x0) {
          for (; (ulonglong)param_2 >> uVar9 == 0; uVar9 = uVar9 - 1) {
          }
        }
      }
      bVar8 = (byte)(uVar9 ^ 0x3f);
      if ((uVar9 ^ 0x3f) != 0) {
        param_2 = (ulong128 *)((longlong)param_2 << (bVar8 & 0x3f));
        uVar13 = uVar13 << (bVar8 & 0x3f) | (ulonglong)__return_storage_ptr__ >> (-bVar8 & 0x3f);
        __return_storage_ptr__ = (ulong128 *)((longlong)__return_storage_ptr__ << (bVar8 & 0x3f));
      }
      uVar9 = (ulonglong)param_2 >> 0x20;
      if (uVar13 >> 0x20 == 0) {
        uVar14 = (uVar13 & 0xffffffff) / uVar9;
        uVar16 = (uVar13 & 0xffffffff) % uVar9;
      }
      else {
        uVar14 = uVar13 / uVar9;
        uVar16 = uVar13 % uVar9;
      }
      do {
        if ((uVar14 >> 0x20 == 0) &&
           (uVar14 * ((ulonglong)param_2 & 0xffffffff) <=
            (uVar16 << 0x20 | (ulonglong)__return_storage_ptr__ >> 0x20))) break;
        uVar14 = uVar14 - 1;
        uVar16 = uVar16 + uVar9;
      } while (uVar16 >> 0x20 == 0);
      uVar16 = (uVar13 << 0x20 | (ulonglong)__return_storage_ptr__ >> 0x20) -
               uVar14 * (longlong)param_2;
      uVar13 = uVar16;
      if (uVar16 >> 0x20 == 0) {
        uVar13 = uVar16 & 0xffffffff;
      }
      uVar11 = uVar13 / uVar9;
      uVar13 = uVar13 % uVar9;
      do {
        if ((uVar11 >> 0x20 == 0) &&
           (uVar11 * ((ulonglong)param_2 & 0xffffffff) <=
            (uVar13 << 0x20 | (ulonglong)__return_storage_ptr__ & 0xffffffff))) break;
        uVar11 = uVar11 - 1;
        uVar13 = uVar13 + uVar9;
      } while (uVar13 >> 0x20 == 0);
      uVar9 = (uVar16 << 0x20 | (ulonglong)__return_storage_ptr__ & 0xffffffff) -
              (longlong)param_2 * uVar11 >> (bVar8 & 0x3f);
      puVar15 = (ulong128 *)((uVar14 << 0x20) + uVar11);
    }
    if (in_stack_00000028 != (ulonglong *)0x0) {
      *in_stack_00000028 = uVar9;
      in_stack_00000028[1] = 0;
    }
  }
  else {
    uVar9 = 0x3f;
    if (param_3 != (ulong128 *)0x0) {
      for (; (ulonglong)param_3 >> uVar9 == 0; uVar9 = uVar9 - 1) {
      }
    }
    if ((uVar9 ^ 0x3f) == 0) {
      puVar15 = (ulong128 *)0x1;
      if (in_stack_00000028 != (ulonglong *)0x0) {
        *in_stack_00000028 = (longlong)__return_storage_ptr__ - (longlong)param_2;
        in_stack_00000028[1] =
             (longlong)param_1 +
             (-(ulonglong)(__return_storage_ptr__ < param_2) - (longlong)param_3);
      }
    }
    else {
      bVar8 = (byte)(uVar9 ^ 0x3f);
      bVar10 = -bVar8;
      uVar13 = (ulonglong)param_1 >> (bVar10 & 0x3f);
      uVar16 = (ulonglong)param_2 >> (bVar10 & 0x3f) | (longlong)param_3 << (bVar8 & 0x3f);
      uVar14 = (ulonglong)__return_storage_ptr__ >> (bVar10 & 0x3f) |
               (longlong)param_1 << (bVar8 & 0x3f);
      uVar9 = 0x3f;
      if (uVar16 != 0) {
        for (; uVar16 >> uVar9 == 0; uVar9 = uVar9 - 1) {
        }
      }
      uVar11 = (uVar9 ^ 0x3f) & 0x3f;
      if (uVar11 != 0) {
        sVar7 = (sbyte)uVar11;
        uVar16 = uVar16 << sVar7;
        uVar13 = uVar13 << sVar7 | uVar14 >> (-(char)(uVar9 ^ 0x3f) & 0x3fU);
        uVar14 = uVar14 << sVar7;
      }
      uVar9 = uVar16 >> 0x20;
      if (uVar13 >> 0x20 == 0) {
        uVar11 = (uVar13 & 0xffffffff) / uVar9;
        uVar12 = (uVar13 & 0xffffffff) % uVar9;
      }
      else {
        uVar11 = uVar13 / uVar9;
        uVar12 = uVar13 % uVar9;
      }
      do {
        if ((uVar11 >> 0x20 == 0) &&
           (uVar11 * (uVar16 & 0xffffffff) <= (uVar12 << 0x20 | uVar14 >> 0x20))) break;
        uVar11 = uVar11 - 1;
        uVar12 = uVar12 + uVar9;
      } while (uVar12 >> 0x20 == 0);
      uVar13 = (uVar13 << 0x20 | uVar14 >> 0x20) - uVar16 * uVar11;
      if (uVar13 >> 0x20 == 0) {
        uVar12 = (uVar13 & 0xffffffff) / uVar9;
        uVar13 = (uVar13 & 0xffffffff) % uVar9;
      }
      else {
        uVar12 = uVar13 / uVar9;
        uVar13 = uVar13 % uVar9;
      }
      do {
        if ((uVar12 >> 0x20 == 0) &&
           (uVar12 * (uVar16 & 0xffffffff) <= (uVar13 << 0x20 | uVar14 & 0xffffffff))) break;
        uVar12 = uVar12 - 1;
        uVar13 = uVar13 + uVar9;
      } while (uVar13 >> 0x20 == 0);
      puVar15 = (ulong128 *)((uVar11 << 0x20) + uVar12);
      auVar1._8_8_ = 0;
      auVar1._0_8_ = param_2;
      auVar3._8_8_ = 0;
      auVar3._0_8_ = puVar15;
      uVar13 = SUB168(auVar1 * auVar3,8);
      puVar5 = SUB168(auVar1 * auVar3,0);
      auVar2._8_8_ = 0;
      auVar2._0_8_ = param_3;
      auVar4._8_8_ = 0;
      auVar4._0_8_ = puVar15;
      uVar9 = SUB168(auVar2 * auVar4,0);
      puVar6 = (ulong128 *)(uVar9 + uVar13);
      if (((SUB168(auVar2 * auVar4,8) != -(ulonglong)CARRY8(uVar9,uVar13)) || (param_1 < puVar6)) ||
         ((puVar6 == param_1 && (__return_storage_ptr__ < puVar5)))) {
        puVar15 = (ulong128 *)((longlong)puVar15 + -1);
        bVar17 = puVar5 < param_2;
        puVar5 = (ulong128 *)((longlong)puVar5 - (longlong)param_2);
        puVar6 = (ulong128 *)((longlong)puVar6 + (-(longlong)param_3 - (ulonglong)bVar17));
      }
      if (in_stack_00000028 != (ulonglong *)0x0) {
        *in_stack_00000028 = (longlong)__return_storage_ptr__ - (longlong)puVar5;
        in_stack_00000028[1] =
             (longlong)param_1 + (-(ulonglong)(__return_storage_ptr__ < puVar5) - (longlong)puVar6);
      }
    }
  }
  return puVar15;
}

