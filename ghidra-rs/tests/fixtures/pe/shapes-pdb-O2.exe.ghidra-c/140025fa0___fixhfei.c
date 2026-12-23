
undefined1 __cdecl __fixhfei(uchar *param_1,ulong64 param_2,float2 param_3)

{
  short sVar1;
  ushort uVar2;
  int iVar3;
  byte bVar4;
  ushort uVar5;
  uint uVar6;
  ulonglong uVar7;
  byte bVar8;
  float2 fVar9;
  uint *__return_storage_ptr__;
  int *piVar10;
  int iVar11;
  uint uVar12;
  ulonglong uVar13;
  int iVar14;
  undefined4 extraout_XMM0_Da;
  float fVar15;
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
    uVar5 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar5 != 0) {
      for (; uVar5 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar12 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar6 = 0x10;
    if (uVar12 < 0x10) {
      uVar6 = uVar12;
    }
  }
  uVar12 = -uVar6 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                    + uVar6) - 1 & 0xffff;
  uVar7 = (ulonglong)uVar12;
  uVar6 = uVar12 >> 2;
  if (uVar6 < 5) {
    __return_storage_ptr__ = &switchD_140026034::switchdataD_1400335c4;
    uVar7 = (longlong)&switchD_140026034::switchdataD_1400335c4 +
            (longlong)(int)(&switchD_140026034::switchdataD_1400335c4)[uVar6];
    switch(uVar6) {
    case 1:
      fVar15 = __extendhfsf2(FLOAT_UNKNOWN);
      uVar7 = (ulonglong)(uint)(int)fVar15;
      *(int *)param_1 = (int)fVar15;
      break;
    case 2:
      fVar15 = __extendhfsf2(FLOAT_UNKNOWN);
      uVar7 = (ulonglong)fVar15;
      *(ulonglong *)param_1 = uVar7;
      break;
    case 3:
      __extendhfsf2(FLOAT_UNKNOWN);
      __fixsfti((ulong128 *)__return_storage_ptr__,in_XMM1_Da);
      uVar7 = (ulonglong)extraout_XMM0_Dc;
      *(undefined4 *)param_1 = extraout_XMM0_Da;
      *(undefined4 *)(param_1 + 4) = extraout_XMM0_Db;
      *(uint *)(param_1 + 8) = extraout_XMM0_Dc;
      break;
    case 4:
      __extendhfsf2(FLOAT_UNKNOWN);
      __fixsfti((ulong128 *)__return_storage_ptr__,in_XMM1_Da);
      uVar7 = extraout_XMM0_Qb >> 0x20;
      *(undefined8 *)param_1 = extraout_XMM0_Qa;
      *(ulonglong *)(param_1 + 8) = extraout_XMM0_Qb;
    }
  }
  else {
    uVar5 = in_XMM2._0_2_;
    if ((~(in_XMM2[1] >> 2) & 0x1f) == 0) {
      iVar14 = 0;
    }
    else if ((uVar5 >> 10 & 0x1f) == 0) {
      iVar14 = 0;
      if ((uVar5 & 0x3ff) != 0) {
        uVar2 = 0xf;
        if ((ushort)(uVar5 << 6) != 0) {
          for (; (ushort)(uVar5 << 6) >> uVar2 == 0; uVar2 = uVar2 - 1) {
          }
        }
        iVar14 = -0xe - (uVar2 ^ 0xf);
      }
    }
    else {
      iVar14 = (uVar5 >> 10 & 0x1f) - 0xe;
    }
    fVar9 = (float2)(uVar12 * 8);
    iVar11 = (uVar12 * 8 == iVar14) + 0xb;
    iVar14 = iVar14 - iVar11;
    iVar3 = 0;
    if (0 < iVar14) {
      ldexp__func_90(fVar9,iVar11);
      iVar3 = iVar14;
    }
    fVar15 = __extendhfsf2(fVar9);
    iVar11 = (int)(short)(int)fVar15 >> 0xb;
    bVar8 = (byte)iVar3;
    *(int *)param_1 = iVar11 << (bVar8 & 0x1f);
    if (uVar7 != 4) {
      piVar10 = (int *)(param_1 + 4);
      uVar6 = (uint)(uVar7 - 8);
      if ((~uVar6 & 0x1c) != 0) {
        uVar13 = (ulonglong)(((uint)(uVar7 - 8 >> 2) & 0x3fffffff) + 1 & 7);
        do {
          *piVar10 = iVar11;
          piVar10 = piVar10 + 1;
          uVar13 = uVar13 - 1;
        } while (uVar13 != 0);
      }
      if (0x1b < uVar6) {
        do {
          *piVar10 = iVar11;
          piVar10[1] = iVar11;
          piVar10[2] = iVar11;
          piVar10[3] = iVar11;
          piVar10[4] = iVar11;
          piVar10[5] = iVar11;
          piVar10[6] = iVar11;
          piVar10[7] = iVar11;
          piVar10 = piVar10 + 8;
        } while (piVar10 != (int *)(param_1 + uVar7));
      }
    }
    if (uVar7 == 0) {
      param_1 = (uchar *)0x1;
    }
    bVar4 = (char)(bVar8 << 5) >> 5;
    uVar7 = (ulonglong)bVar4;
    uVar6 = (int)(short)(int)fVar15 & 0xfff;
    uVar5 = (ushort)(uVar6 << (bVar8 & 0x1f)) |
            (ushort)(byte)(~(-1 << (bVar8 & 0x1f)) & (byte)*(ushort *)param_1);
    if (iVar14 < 5) {
      if (-1 < (char)bVar4) {
        uVar7 = 0;
        uVar5 = uVar5 | (ushort)(-2 << (bVar4 + 3 & 7) & *(byte *)((longlong)param_1 + 1)) << 8;
      }
    }
    else {
      bVar4 = bVar4 & 3;
      uVar7 = (ulonglong)bVar4;
      *(byte *)((longlong)param_1 + 2) =
           (byte)(uVar6 >> (0xc - bVar4 & 0x1f)) |
           ((byte)*(ushort *)((longlong)param_1 + 2) >> bVar4) << bVar4;
    }
    *(ushort *)param_1 = uVar5;
  }
  return (char)uVar7;
}

