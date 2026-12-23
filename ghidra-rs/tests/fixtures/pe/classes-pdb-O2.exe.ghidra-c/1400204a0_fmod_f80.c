
float10 * __cdecl fmod_f80(float10 *__return_storage_ptr__,float10 *param_1,float10 *param_2)

{
  longlong lVar1;
  float10 fVar2;
  byte bVar3;
  uint uVar4;
  longlong lVar5;
  ulonglong uVar6;
  uint uVar7;
  uint uVar8;
  ulonglong uVar9;
  float10 fVar10;
  float10 fVar11;
  ushort uStack_90;
  ushort uStack_80;
  byte bStack_6f;
  ulonglong local_68;
  ulonglong local_58;
  
  fVar10 = *param_1;
  uStack_90 = (ushort)((unkuint10)fVar10 >> 0x40);
  fVar11 = *param_2;
  fVar2 = (float10)0;
  if ((fVar11 != fVar2) || (NAN(fVar11) || NAN(fVar2))) {
    uVar7 = uStack_90 & 0x7fff;
    if (uVar7 != 0x7fff && !NAN(fVar11)) {
      uStack_80 = (ushort)((unkuint10)fVar11 >> 0x40);
      local_68 = SUB108(fVar10,0);
      uVar6 = (ulonglong)(uStack_90 & 0x7fff);
      local_58 = SUB108(fVar11,0);
      uVar4 = uStack_80 & 0x7fff;
      uVar9 = (ulonglong)uVar4;
      if (!(uVar9 < uVar6 || uVar9 - uVar6 < (ulonglong)(local_58 < local_68))) {
        if (uVar4 == (uStack_90 & 0x7fff) && local_58 == local_68) {
          fVar10 = fVar2 * fVar10;
        }
        goto LAB_1400204f6;
      }
      uVar8 = uStack_80 & 0x7fff;
      if ((uStack_90 & 0x7fff) == 0) {
        uVar6 = uVar6 << 0x30 | local_68 >> 0x10;
        lVar5 = 0x3f;
        if (uVar6 != 0) {
          for (; uVar6 >> lVar5 == 0; lVar5 = lVar5 + -1) {
          }
        }
        lVar1 = 0x3f;
        if (local_68 << 0x30 != 0) {
          for (; (local_68 << 0x30) >> lVar1 == 0; lVar1 = lVar1 + -1) {
          }
        }
        bVar3 = (byte)lVar1 ^ 0x3f | 0x40;
        if (uVar6 != 0) {
          bVar3 = (byte)lVar5 ^ 0x3f;
        }
        bVar3 = bVar3 + 0x70;
        local_68 = local_68 << (bVar3 & 0x3f);
        if ((bVar3 & 0x40) != 0) {
          local_68 = 0;
        }
        uVar7 = 1 - (bVar3 & 0x7f);
        if ((uStack_80 & 0x7fff) != 0) goto LAB_140020548;
LAB_1400205b9:
        lVar5 = 0x3f;
        if (uVar9 != 0) {
          for (; uVar4 >> lVar5 == 0; lVar5 = lVar5 + -1) {
          }
        }
        lVar1 = 0x3f;
        if (local_58 != 0) {
          for (; local_58 >> lVar1 == 0; lVar1 = lVar1 + -1) {
          }
        }
        bVar3 = ((byte)lVar1 ^ 0x3f) + 0x40;
        if (uVar9 != 0) {
          bVar3 = (byte)lVar5 ^ 0x3f;
        }
        bVar3 = bVar3 + 0x40;
        local_58 = local_58 << (bVar3 & 0x3f);
        if ((bVar3 & 0x40) != 0) {
          local_58 = 0;
        }
        uVar8 = 1 - (bVar3 & 0x7f);
        uVar6 = 0;
        if ((int)uVar7 <= (int)uVar8) goto LAB_140020600;
LAB_140020621:
        do {
          while( true ) {
            uVar9 = local_68 - local_58;
            lVar5 = uVar6 - (local_68 < local_58);
            if (lVar5 < 0) break;
            if (lVar5 == 0 && uVar9 == 0) goto LAB_14002069f;
            uVar6 = lVar5 * 2 | uVar9 >> 0x3f;
            local_68 = uVar9 * 2;
            uVar7 = uVar7 - 1;
            if ((int)uVar7 <= (int)uVar8) goto LAB_14002064f;
          }
          uVar6 = uVar6 << 1 | local_68 >> 0x3f;
          local_68 = local_68 * 2;
          uVar7 = uVar7 - 1;
        } while ((int)uVar8 < (int)uVar7);
LAB_14002064f:
        uVar9 = local_68 - local_58;
        lVar5 = uVar6 - (local_68 < local_58);
        uVar7 = uVar8;
      }
      else {
        if ((uStack_80 & 0x7fff) == 0) goto LAB_1400205b9;
LAB_140020548:
        uVar6 = 0;
        if ((int)uVar8 < (int)uVar7) goto LAB_140020621;
LAB_140020600:
        uVar9 = local_68 - local_58;
        lVar5 = -(ulonglong)(local_68 < local_58);
      }
      if ((lVar5 < 0) || (local_68 = uVar9, !(lVar5 == 0 && uVar9 == 0))) {
        for (; -1 < (longlong)local_68; local_68 = local_68 * 2) {
          uVar7 = uVar7 - 1;
        }
        if ((int)uVar7 < -0x3f) {
          fVar10 = (float10)((unkuint10)(uStack_90 & 0x8000) << 0x40);
        }
        else if ((int)uVar7 < 1) {
          fVar11 = ABS((float10)(unkuint10)(local_68 >> (1U - (char)uVar7 & 0x3f)));
          bStack_6f = (byte)((unkuint10)fVar10 >> 0x48);
          fVar10 = fVar11;
          if ((bStack_6f & 0x80) != 0) {
            fVar10 = -fVar11;
          }
        }
        else {
          fVar10 = (float10)CONCAT28((ushort)uVar7 | uStack_90 & 0x8000,local_68);
        }
      }
      else {
LAB_14002069f:
        fVar10 = fVar2 * fVar10;
      }
      goto LAB_1400204f6;
    }
  }
  fVar10 = (fVar11 * fVar10) / (fVar11 * fVar10);
LAB_1400204f6:
  *__return_storage_ptr__ = fVar10;
  return __return_storage_ptr__;
}

