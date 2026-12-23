
undefined1 __cdecl __fixunshfei(uchar *param_1,ulong64 param_2,float2 param_3)

{
  short sVar1;
  ushort uVar2;
  ulonglong uVar3;
  float2 fVar4;
  uint *__return_storage_ptr__;
  uchar *puVar5;
  uint uVar6;
  byte bVar7;
  float2 fVar8;
  uint uVar9;
  ulonglong uVar10;
  undefined4 extraout_XMM0_Da;
  float fVar11;
  undefined8 extraout_XMM0_Qa;
  undefined4 extraout_XMM0_Db;
  uint extraout_XMM0_Dc;
  ulonglong extraout_XMM0_Qb;
  float in_XMM1_Da;
  undefined1 in_XMM2 [16];
  
  if (param_2 == 0) {
    uVar6 = 1;
  }
  else {
    uVar2 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar2 != 0) {
      for (; uVar2 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar9 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar6 = 0x10;
    if (uVar9 < 0x10) {
      uVar6 = uVar9;
    }
  }
  uVar6 = -uVar6 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                   + uVar6) - 1 & 0xffff;
  uVar3 = (ulonglong)uVar6;
  uVar6 = uVar6 >> 2;
  if (uVar6 < 5) {
    __return_storage_ptr__ = &switchD_140024562::switchdataD_140033560;
    uVar3 = (longlong)&switchD_140024562::switchdataD_140033560 +
            (longlong)(int)(&switchD_140024562::switchdataD_140033560)[uVar6];
    switch(uVar6) {
    case 1:
      fVar11 = __extendhfsf2(FLOAT_UNKNOWN);
      uVar3 = (ulonglong)fVar11;
      *(int *)param_1 = (int)uVar3;
      break;
    case 2:
      fVar11 = __extendhfsf2(FLOAT_UNKNOWN);
      uVar3 = (ulonglong)fVar11;
      *(ulonglong *)param_1 = (longlong)(fVar11 - 9.223372e+18) & (longlong)uVar3 >> 0x3f | uVar3;
      break;
    case 3:
      __extendhfsf2(FLOAT_UNKNOWN);
      __fixunssfti((ulong128 *)__return_storage_ptr__,in_XMM1_Da);
      uVar3 = (ulonglong)extraout_XMM0_Dc;
      *(undefined4 *)param_1 = extraout_XMM0_Da;
      *(undefined4 *)(param_1 + 4) = extraout_XMM0_Db;
      *(uint *)(param_1 + 8) = extraout_XMM0_Dc;
      break;
    case 4:
      __extendhfsf2(FLOAT_UNKNOWN);
      __fixunssfti((ulong128 *)__return_storage_ptr__,in_XMM1_Da);
      uVar3 = extraout_XMM0_Qb >> 0x20;
      *(undefined8 *)param_1 = extraout_XMM0_Qa;
      *(ulonglong *)(param_1 + 8) = extraout_XMM0_Qb;
    }
  }
  else {
    fVar4 = (float2)(in_XMM2._0_2_ >> 10);
    bVar7 = 0;
    if (((in_XMM2[1] >> 2) - 1 & 0x1f) < 0x1e) {
      fVar4 = (float2)((ushort)fVar4 & 0x1f);
      fVar8 = FLOAT_UNKNOWN;
      if (0x19 < (ushort)fVar4) {
        fVar8 = fVar4;
      }
      bVar7 = SUB21(fVar8,0) - 0x19;
      if (0x19 < (ushort)fVar4) {
        fVar4 = (float2)(in_XMM2._0_2_ & 0x83ff | 0x3800);
      }
    }
    fVar11 = __extendhfsf2(fVar4);
    if (uVar3 == 0) {
      param_1 = (byte *)0x1;
    }
    else {
      uVar6 = (uint)(uVar3 - 4);
      puVar5 = param_1;
      if ((~uVar6 & 0x1c) != 0) {
        uVar10 = (ulonglong)(((uint)(uVar3 - 4 >> 2) & 0x3fffffff) + 1 & 7);
        do {
          puVar5[0] = '\0';
          puVar5[1] = '\0';
          puVar5[2] = '\0';
          puVar5[3] = '\0';
          puVar5 = puVar5 + 4;
          uVar10 = uVar10 - 1;
        } while (uVar10 != 0);
      }
      if (0x1b < uVar6) {
        do {
          puVar5[0] = '\0';
          puVar5[1] = '\0';
          puVar5[2] = '\0';
          puVar5[3] = '\0';
          puVar5[4] = '\0';
          puVar5[5] = '\0';
          puVar5[6] = '\0';
          puVar5[7] = '\0';
          puVar5[8] = '\0';
          puVar5[9] = '\0';
          puVar5[10] = '\0';
          puVar5[0xb] = '\0';
          puVar5[0xc] = '\0';
          puVar5[0xd] = '\0';
          puVar5[0xe] = '\0';
          puVar5[0xf] = '\0';
          puVar5[0x10] = '\0';
          puVar5[0x11] = '\0';
          puVar5[0x12] = '\0';
          puVar5[0x13] = '\0';
          puVar5[0x14] = '\0';
          puVar5[0x15] = '\0';
          puVar5[0x16] = '\0';
          puVar5[0x17] = '\0';
          puVar5[0x18] = '\0';
          puVar5[0x19] = '\0';
          puVar5[0x1a] = '\0';
          puVar5[0x1b] = '\0';
          puVar5[0x1c] = '\0';
          puVar5[0x1d] = '\0';
          puVar5[0x1e] = '\0';
          puVar5[0x1f] = '\0';
          puVar5 = puVar5 + 0x20;
        } while (puVar5 != param_1 + uVar3);
      }
    }
    uVar6 = ((int)fVar11 & 0xffffU) << (bVar7 & 0x1f) | (uint)(~(-1 << (bVar7 & 0x1f)) & *param_1);
    uVar3 = (ulonglong)uVar6;
    if ((bVar7 & 7) < 6) {
      if ((bVar7 & 7) != 5) {
        uVar3 = (ulonglong)(uVar6 | (uint)(-2 << (bVar7 + 2 & 7) & param_1[1]) << 8);
      }
    }
    else {
      bVar7 = bVar7 + 3 & 7;
      param_1[2] = (byte)(((int)fVar11 & 0xffffU) >> (0xb - bVar7 & 0x1f)) |
                   (param_1[2] >> bVar7) << bVar7;
    }
    *(short *)param_1 = (short)uVar3;
  }
  return (char)uVar3;
}

