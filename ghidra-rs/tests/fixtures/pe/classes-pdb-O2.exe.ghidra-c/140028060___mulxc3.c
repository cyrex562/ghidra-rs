
undefined1 __cdecl
__mulxc3(compiler_rt_complexAbi_f80_compiler_rt_hardFloatAbi_f80___Abi *param_1,float10 *param_2,
        float10 *param_3,float10 *param_4,float10 *param_5)

{
  bool bVar1;
  float10 *pfVar2;
  float10 fVar3;
  float10 fVar4;
  float10 fVar5;
  float10 fVar6;
  float10 fVar7;
  float10 fVar8;
  float10 fVar9;
  float10 fVar10;
  float10 fVar11;
  float10 fVar12;
  float10 fVar13;
  float10 fVar14;
  float10 local_1b8;
  float10 local_1a8 [5];
  byte bStack_14f;
  byte bStack_13f;
  byte bStack_12f;
  byte bStack_11f;
  byte bStack_cf;
  byte bStack_bf;
  byte bStack_af;
  byte bStack_9f;
  longlong local_98;
  ushort uStack_90;
  longlong local_88;
  ushort uStack_80;
  longlong local_78;
  ushort uStack_70;
  longlong local_68;
  ushort uStack_60;
  longlong local_58;
  ushort uStack_50;
  longlong local_48;
  ushort uStack_40;
  longlong local_38;
  ushort uStack_30;
  longlong local_28;
  ushort uStack_20;
  
  fVar8 = *param_2;
  fVar11 = *param_3;
  fVar10 = *param_4;
  fVar9 = *param_5;
  fVar3 = fVar8 * fVar10;
  fVar4 = fVar11 * fVar9;
  fVar12 = fVar3 - fVar4;
  fVar5 = fVar8 * fVar9;
  fVar6 = fVar11 * fVar10;
  fVar13 = fVar5 + fVar6;
  pfVar2 = &local_1b8;
  if (!NAN(fVar13) || !NAN(fVar12)) goto LAB_1400282a8;
  uStack_90 = (ushort)((unkuint10)fVar8 >> 0x40);
  local_98 = SUB108(fVar8,0);
  uStack_80 = (ushort)((unkuint10)fVar11 >> 0x40);
  local_88 = SUB108(fVar11,0);
  if ((uStack_90 & 0x7fff) == 0x7fff && local_98 == -0x8000000000000000) {
    fVar14 = (float10)1;
    fVar7 = (float10)0;
    if ((uStack_80 & 0x7fff) == 0x7fff && local_88 == -0x8000000000000000) {
      fVar7 = fVar14;
    }
LAB_140028160:
    bStack_13f = (byte)((unkuint10)fVar8 >> 0x48);
    fVar8 = ABS(fVar14);
    if ((bStack_13f & 0x80) != 0) {
      fVar8 = -ABS(fVar14);
    }
    bStack_14f = (byte)((unkuint10)fVar11 >> 0x48);
    fVar11 = ABS(fVar7);
    if ((bStack_14f & 0x80) != 0) {
      fVar11 = -ABS(fVar7);
    }
    if (NAN(fVar10)) {
      bStack_12f = (byte)((unkuint10)fVar10 >> 0x48);
      fVar10 = (float10)0;
      if ((bStack_12f & 0x80) != 0) {
        fVar10 = -(float10)0;
      }
    }
    bVar1 = true;
    if (NAN(fVar9)) {
      bVar1 = true;
      bStack_11f = (byte)((unkuint10)fVar9 >> 0x48);
      fVar9 = (float10)0;
      if ((bStack_11f & 0x80) != 0) {
        fVar9 = -(float10)0;
      }
    }
  }
  else {
    fVar14 = (float10)0;
    fVar7 = (float10)1;
    if ((uStack_80 & 0x7fff) == 0x7fff && local_88 == -0x8000000000000000) goto LAB_140028160;
    bVar1 = false;
  }
  uStack_70 = (ushort)((unkuint10)fVar10 >> 0x40);
  local_78 = SUB108(fVar10,0);
  uStack_60 = (ushort)((unkuint10)fVar9 >> 0x40);
  local_68 = SUB108(fVar9,0);
  bStack_af = (byte)((unkuint10)fVar8 >> 0x48);
  bStack_9f = (byte)((unkuint10)fVar11 >> 0x48);
  bStack_bf = (byte)((unkuint10)fVar10 >> 0x48);
  bStack_cf = (byte)((unkuint10)fVar9 >> 0x48);
  if (local_78 == -0x8000000000000000 && (uStack_70 & 0x7fff) == 0x7fff) {
    fVar14 = (float10)1;
    fVar7 = (float10)0;
    if ((uStack_60 & 0x7fff) == 0x7fff && local_68 == -0x8000000000000000) {
      fVar7 = fVar14;
    }
LAB_14002823c:
    fVar10 = ABS(fVar14);
    if ((bStack_bf & 0x80) != 0) {
      fVar10 = -ABS(fVar14);
    }
    fVar9 = ABS(fVar7);
    if ((bStack_cf & 0x80) != 0) {
      fVar9 = -ABS(fVar7);
    }
    if (NAN(fVar8)) {
      fVar8 = (float10)0;
      if ((bStack_af & 0x80) != 0) {
        fVar8 = -(float10)0;
      }
    }
    if (NAN(fVar11)) {
      fVar11 = (float10)0;
      if ((bStack_9f & 0x80) != 0) {
        fVar11 = -(float10)0;
      }
    }
  }
  else {
    fVar14 = (float10)0;
    fVar7 = (float10)1;
    if ((uStack_60 & 0x7fff) == 0x7fff && local_68 == -0x8000000000000000) goto LAB_14002823c;
    if (!bVar1) {
      uStack_50 = (ushort)((unkuint10)fVar3 >> 0x40);
      local_58 = SUB108(fVar3,0);
      if (local_58 != -0x8000000000000000 || (uStack_50 & 0x7fff) != 0x7fff) {
        uStack_40 = (ushort)((unkuint10)fVar4 >> 0x40);
        local_48 = SUB108(fVar4,0);
        if (local_48 != -0x8000000000000000 || (uStack_40 & 0x7fff) != 0x7fff) {
          uStack_30 = (ushort)((unkuint10)fVar5 >> 0x40);
          local_38 = SUB108(fVar5,0);
          if (local_38 != -0x8000000000000000 || (uStack_30 & 0x7fff) != 0x7fff) {
            uStack_20 = (ushort)((unkuint10)fVar6 >> 0x40);
            local_28 = SUB108(fVar6,0);
            if (local_28 != -0x8000000000000000 || (uStack_20 & 0x7fff) != 0x7fff)
            goto LAB_1400282a8;
          }
        }
      }
      if (NAN(fVar8)) {
        fVar8 = (float10)0;
        if ((bStack_af & 0x80) != 0) {
          fVar8 = -(float10)0;
        }
      }
      if (NAN(fVar11)) {
        fVar11 = (float10)0;
        if ((bStack_9f & 0x80) != 0) {
          fVar11 = -(float10)0;
        }
      }
      if (NAN(fVar10)) {
        fVar10 = (float10)0;
        if ((bStack_bf & 0x80) != 0) {
          fVar10 = -(float10)0;
        }
      }
      if (NAN(fVar9)) {
        fVar9 = (float10)0;
        if ((bStack_cf & 0x80) != 0) {
          fVar9 = -(float10)0;
        }
      }
    }
  }
  fVar12 = (fVar8 * fVar10 - fVar11 * fVar9) * (float10)INFINITY;
  fVar13 = (float10)INFINITY * (fVar11 * fVar10 + fVar8 * fVar9);
  pfVar2 = local_1a8;
LAB_1400282a8:
  *pfVar2 = fVar13;
  param_1->real = fVar12;
  param_1->imag = fVar13;
  return (char)param_1;
}

