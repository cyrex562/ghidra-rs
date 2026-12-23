
undefined1 __cdecl __fixdfei(uchar *param_1,ulong64 param_2,double param_3)

{
  short sVar1;
  uint uVar2;
  ushort uVar3;
  uint *puVar4;
  double dVar5;
  byte bVar6;
  byte bVar7;
  int iVar8;
  uint uVar9;
  ulonglong uVar10;
  int iVar11;
  undefined1 (*pauVar12) [16];
  uint uVar13;
  ulonglong uVar14;
  uint uVar15;
  ulonglong uVar16;
  uint uVar17;
  undefined4 extraout_XMM0_Da;
  undefined8 extraout_XMM0_Qa;
  undefined4 extraout_XMM0_Db;
  uint extraout_XMM0_Dc;
  ulonglong extraout_XMM0_Qb;
  undefined4 in_XMM1_Da;
  undefined4 in_XMM1_Db;
  
  if (param_2 == 0) {
    uVar13 = 1;
  }
  else {
    uVar3 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar3 != 0) {
      for (; uVar3 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar15 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar13 = 0x10;
    if (uVar15 < 0x10) {
      uVar13 = uVar15;
    }
  }
  uVar13 = -uVar13 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0)
                              ) + uVar13) - 1 & 0xffff;
  uVar15 = uVar13 >> 2;
  if (uVar15 < 5) {
    puVar4 = &switchD_140031db3::switchdataD_14006031c;
    switch(uVar15) {
    case 1:
      puVar4 = (uint *)(ulonglong)(uint)(int)param_3;
      *(int *)param_1 = (int)param_3;
      break;
    case 2:
      puVar4 = (uint *)(longlong)param_3;
      *(uint **)param_1 = puVar4;
      break;
    case 3:
      __fixdfti((ulong128 *)
                ((longlong)&switchD_140031db3::switchdataD_14006031c +
                (longlong)(int)(&switchD_140031db3::switchdataD_14006031c)[uVar15]),
                (double)CONCAT44(in_XMM1_Db,in_XMM1_Da));
      puVar4 = (uint *)(ulonglong)extraout_XMM0_Dc;
      *(undefined4 *)param_1 = extraout_XMM0_Da;
      *(undefined4 *)(param_1 + 4) = extraout_XMM0_Db;
      *(uint *)(param_1 + 8) = extraout_XMM0_Dc;
      break;
    case 4:
      __fixdfti((ulong128 *)
                ((longlong)&switchD_140031db3::switchdataD_14006031c +
                (longlong)(int)(&switchD_140031db3::switchdataD_14006031c)[uVar15]),
                (double)CONCAT44(in_XMM1_Db,in_XMM1_Da));
      puVar4 = (uint *)(extraout_XMM0_Qb >> 0x20);
      *(undefined8 *)param_1 = extraout_XMM0_Qa;
      *(ulonglong *)(param_1 + 8) = extraout_XMM0_Qb;
    }
    goto switchD_140031db3_caseD_0;
  }
  uVar2 = (uint)((ulonglong)param_3 >> 0x20);
  uVar9 = uVar2 >> 0x14;
  if ((~uVar9 & 0x7ff) == 0) {
LAB_140031e90:
    iVar8 = 0;
    dVar5 = param_3;
  }
  else if ((uVar9 & 0x7ff) == 0) {
    uVar10 = (longlong)param_3 << 0xc;
    if (uVar10 == 0) goto LAB_140031e90;
    uVar14 = 0x3f;
    if (uVar10 != 0) {
      for (; uVar10 >> uVar14 == 0; uVar14 = uVar14 - 1) {
      }
    }
    bVar7 = (byte)(uVar14 ^ 0x3f);
    uVar10 = 0;
    if (bVar7 < 0x33) {
      uVar10 = (longlong)param_3 << (bVar7 + 1 & 0x3f) & 0xfffffffffffff;
    }
    iVar8 = -0x3fe - (int)(uVar14 ^ 0x3f);
    dVar5 = (double)(uVar10 | (ulonglong)param_3 & 0x8000000000000000 | 0x3fe0000000000000);
  }
  else {
    dVar5 = (double)((ulonglong)param_3 & 0x800fffffffffffff | 0x3fe0000000000000);
    iVar8 = (uVar2 >> 0x14 & 0x7ff) - 0x3fe;
  }
  iVar11 = (uVar13 * 8 == iVar8) + 0x35;
  uVar9 = iVar8 - iVar11;
  uVar2 = 0;
  if (0 < (int)uVar9) {
    param_3 = ldexp__func_38(dVar5,iVar11);
    uVar2 = uVar9;
  }
  uVar9 = uVar2 >> 5;
  if (uVar9 != 0) {
    uVar10 = (ulonglong)(uVar9 << 2) - 4;
    uVar17 = (uint)uVar10;
    pauVar12 = (undefined1 (*) [16])param_1;
    if ((~uVar17 & 0x1c) != 0) {
      uVar10 = (ulonglong)(((uint)(uVar10 >> 2) & 0x3fffffff) + 1 & 7);
      do {
        *(undefined4 *)*pauVar12 = 0;
        pauVar12 = (undefined1 (*) [16])(*pauVar12 + 4);
        uVar10 = uVar10 - 1;
      } while (uVar10 != 0);
    }
    if (0x1b < uVar17) {
      do {
        *pauVar12 = (undefined1  [16])0x0;
        pauVar12[1] = (undefined1  [16])0x0;
        pauVar12 = pauVar12 + 2;
      } while (pauVar12 != (undefined1 (*) [16])(param_1 + (uVar9 << 2)));
    }
  }
  iVar8 = (int)((longlong)param_3 >> 0x35);
  bVar7 = (byte)uVar2;
  *(int *)(param_1 + (ulonglong)uVar9 * 4) = iVar8 << (bVar7 & 0x1f);
  if (uVar15 != uVar9 + 1) {
    uVar10 = (ulonglong)uVar9 * 4 + 4;
    do {
      *(int *)(param_1 + uVar10) = iVar8;
      uVar10 = uVar10 + 4;
    } while (uVar15 * 4 != uVar10);
  }
  if (uVar13 == 0) {
    param_1 = (uchar *)0x1;
  }
  bVar6 = bVar7 & 7;
  uVar14 = (ulonglong)(uVar2 >> 3);
  uVar16 = (longlong)param_3 & 0x3fffffffffffff;
  uVar10 = uVar16 << bVar6 & 0xffffffffffffff | (ulonglong)(~(-1 << bVar6) & param_1[uVar14]);
  if (bVar6 < 3) {
    if (bVar6 != 2) {
      uVar10 = uVar10 | (ulonglong)(-2 << (bVar7 + 5 & 7) & param_1[uVar14 + 6]) << 0x30;
    }
  }
  else {
    bVar7 = bVar7 + 6 & 7;
    param_1[uVar14 + 7] =
         (byte)(uVar16 >> (0x36 - bVar7 & 0x3f)) | (param_1[uVar14 + 7] >> bVar7) << bVar7;
  }
  puVar4 = (uint *)(uVar10 >> 0x10 & 0xffff);
  param_1[uVar14] = (uchar)uVar10;
  param_1[uVar14 + 1] = (uchar)(uVar10 >> 8);
  param_1[uVar14 + 2] = (uchar)puVar4;
  param_1[uVar14 + 3] = (uchar)(uVar10 >> 0x18);
  param_1[uVar14 + 4] = (uchar)(uVar10 >> 0x20);
  param_1[uVar14 + 5] = (uchar)(uVar10 >> 0x28);
  param_1[uVar14 + 6] = (uchar)(uVar10 >> 0x30);
switchD_140031db3_caseD_0:
  return (char)puVar4;
}

