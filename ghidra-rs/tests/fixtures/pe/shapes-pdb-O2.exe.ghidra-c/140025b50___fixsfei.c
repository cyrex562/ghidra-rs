
undefined1 __cdecl __fixsfei(uchar *param_1,ulong64 param_2,float param_3)

{
  short sVar1;
  ushort uVar2;
  float fVar3;
  uint *puVar4;
  byte bVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  undefined1 (*pauVar12) [16];
  ulonglong uVar13;
  undefined4 extraout_XMM0_Da;
  undefined8 extraout_XMM0_Qa;
  undefined4 extraout_XMM0_Db;
  uint extraout_XMM0_Dc;
  ulonglong extraout_XMM0_Qb;
  float in_XMM1_Da;
  
  if (param_2 == 0) {
    uVar10 = 1;
  }
  else {
    uVar2 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar2 != 0) {
      for (; uVar2 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar11 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar10 = 0x10;
    if (uVar11 < 0x10) {
      uVar10 = uVar11;
    }
  }
  uVar10 = -uVar10 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0)
                              ) + uVar10) - 1 & 0xffff;
  uVar11 = uVar10 >> 2;
  if (uVar11 < 5) {
    puVar4 = &switchD_140025be3::switchdataD_1400335b0;
    switch(uVar11) {
    case 1:
      puVar4 = (uint *)(ulonglong)(uint)(int)param_3;
      *(int *)param_1 = (int)param_3;
      break;
    case 2:
      puVar4 = (uint *)(longlong)param_3;
      *(uint **)param_1 = puVar4;
      break;
    case 3:
      __fixsfti((ulong128 *)
                ((longlong)&switchD_140025be3::switchdataD_1400335b0 +
                (longlong)(int)(&switchD_140025be3::switchdataD_1400335b0)[uVar11]),in_XMM1_Da);
      puVar4 = (uint *)(ulonglong)extraout_XMM0_Dc;
      *(undefined4 *)param_1 = extraout_XMM0_Da;
      *(undefined4 *)(param_1 + 4) = extraout_XMM0_Db;
      *(uint *)(param_1 + 8) = extraout_XMM0_Dc;
      break;
    case 4:
      __fixsfti((ulong128 *)
                ((longlong)&switchD_140025be3::switchdataD_1400335b0 +
                (longlong)(int)(&switchD_140025be3::switchdataD_1400335b0)[uVar11]),in_XMM1_Da);
      puVar4 = (uint *)(extraout_XMM0_Qb >> 0x20);
      *(undefined8 *)param_1 = extraout_XMM0_Qa;
      *(ulonglong *)(param_1 + 8) = extraout_XMM0_Qb;
    }
    goto switchD_140025be3_caseD_0;
  }
  uVar6 = (uint)param_3 >> 0x17;
  if ((char)uVar6 == -1) {
LAB_140025c9f:
    iVar7 = 0;
    fVar3 = param_3;
  }
  else if ((uVar6 & 0xff) == 0) {
    if (((uint)param_3 & 0x7fffff) == 0) goto LAB_140025c9f;
    uVar6 = 0x1f;
    if ((int)param_3 << 9 != 0) {
      for (; (uint)((int)param_3 << 9) >> uVar6 == 0; uVar6 = uVar6 - 1) {
      }
    }
    bVar5 = (byte)(uVar6 ^ 0x1f);
    uVar8 = 0;
    if (bVar5 < 0x16) {
      uVar8 = (int)param_3 << (bVar5 + 1 & 0x1f) & 0x7fffff;
    }
    iVar7 = -0x7e - (uVar6 ^ 0x1f);
    fVar3 = (float)(((uint)param_3 & 0x80000000) + uVar8 + 0x3f000000);
  }
  else {
    fVar3 = (float)((uint)param_3 & 0x807fffff | 0x3f000000);
    iVar7 = (uVar6 & 0xff) - 0x7e;
  }
  uVar9 = uVar10 * 8 == iVar7 | 0x18;
  uVar8 = iVar7 - uVar9;
  uVar6 = 0;
  if (0 < (int)uVar8) {
    param_3 = ldexp__func_86(fVar3,uVar9);
    uVar6 = uVar8;
  }
  uVar8 = uVar6 >> 5;
  iVar7 = (int)param_3 >> 0x18;
  if (uVar8 != 0) {
    uVar13 = (ulonglong)(uVar8 << 2) - 4;
    uVar9 = (uint)uVar13;
    pauVar12 = (undefined1 (*) [16])param_1;
    if ((~uVar9 & 0x1c) != 0) {
      uVar13 = (ulonglong)(((uint)(uVar13 >> 2) & 0x3fffffff) + 1 & 7);
      do {
        *(undefined4 *)*pauVar12 = 0;
        pauVar12 = (undefined1 (*) [16])(*pauVar12 + 4);
        uVar13 = uVar13 - 1;
      } while (uVar13 != 0);
    }
    if (0x1b < uVar9) {
      do {
        *pauVar12 = (undefined1  [16])0x0;
        pauVar12[1] = (undefined1  [16])0x0;
        pauVar12 = pauVar12 + 2;
      } while (pauVar12 != (undefined1 (*) [16])(param_1 + (uVar8 << 2)));
    }
  }
  *(int *)(param_1 + uVar8 * 4) = iVar7 << ((byte)uVar6 & 0x1f);
  uVar13 = (ulonglong)(uVar8 * 4) + 4;
  do {
    *(int *)(param_1 + uVar13) = iVar7;
    uVar13 = uVar13 + 4;
  } while (uVar11 * 4 != uVar13);
  if (uVar10 == 0) {
    param_1 = (uchar *)0x1;
  }
  uVar13 = (ulonglong)(uVar6 >> 3);
  bVar5 = (byte)uVar6 & 7;
  uVar10 = ((int)param_3 & 0x1ffffffU) << bVar5 | (uint)(~(-1 << bVar5) & param_1[uVar13]);
  if ((~uVar6 & 7) != 0) {
    uVar10 = uVar10 | (uint)(-2 << bVar5 & param_1[uVar13 + 3]) << 0x18;
  }
  puVar4 = (uint *)(ulonglong)uVar10;
  *(uint *)(param_1 + uVar13) = uVar10;
switchD_140025be3_caseD_0:
  return (char)puVar4;
}

