
void FUN_140026840(undefined1 (*param_1) [16],ulonglong param_2)

{
  short sVar1;
  longlong lVar2;
  ushort uVar3;
  byte bVar4;
  byte bVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  ulonglong uVar9;
  uint uVar10;
  undefined1 (*pauVar11) [16];
  uint uVar12;
  ulonglong uVar13;
  uint uVar14;
  ulonglong uVar15;
  double dVar16;
  undefined4 extraout_XMM0_Dc;
  undefined8 extraout_XMM0_Qb;
  undefined1 in_XMM2 [16];
  
  dVar16 = in_XMM2._0_8_;
  if (param_2 == 0) {
    uVar12 = 1;
  }
  else {
    uVar3 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar3 != 0) {
      for (; uVar3 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar14 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar12 = 0x10;
    if (uVar14 < 0x10) {
      uVar12 = uVar14;
    }
  }
  uVar12 = -uVar12 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0)
                              ) + uVar12) - 1 & 0xffff;
  uVar14 = uVar12 >> 2;
  switch(uVar14) {
  case 0:
    break;
  case 1:
    *(int *)*param_1 = (int)dVar16;
    break;
  case 2:
    *(longlong *)*param_1 = (longlong)dVar16;
    break;
  case 3:
    uVar9 = FUN_140026ba0((ulonglong)dVar16);
    *(ulonglong *)*param_1 = uVar9;
    *(undefined4 *)(*param_1 + 8) = extraout_XMM0_Dc;
    break;
  case 4:
    uVar9 = FUN_140026ba0((ulonglong)dVar16);
    *(ulonglong *)*param_1 = uVar9;
    *(undefined8 *)(*param_1 + 8) = extraout_XMM0_Qb;
    break;
  default:
    uVar6 = in_XMM2._4_4_ >> 0x14;
    if ((~uVar6 & 0x7ff) == 0) {
LAB_1400269b0:
      iVar7 = 0;
    }
    else if ((uVar6 & 0x7ff) == 0) {
      uVar9 = (longlong)dVar16 << 0xc;
      if (uVar9 == 0) goto LAB_1400269b0;
      lVar2 = 0x3f;
      if (uVar9 != 0) {
        for (; uVar9 >> lVar2 == 0; lVar2 = lVar2 + -1) {
        }
      }
      iVar7 = -0x3fe - ((uint)lVar2 ^ 0x3f);
    }
    else {
      iVar7 = (in_XMM2._4_4_ >> 0x14 & 0x7ff) - 0x3fe;
    }
    uVar10 = (uVar12 * 8 == iVar7) + 0x35;
    uVar8 = iVar7 - uVar10;
    uVar6 = 0;
    if (0 < (int)uVar8) {
      dVar16 = FUN_14000b880((ulonglong)uVar8,(ulonglong)uVar10);
      uVar6 = uVar8;
    }
    uVar8 = uVar6 >> 5;
    if (uVar8 != 0) {
      uVar9 = (ulonglong)(uVar8 << 2) - 4;
      uVar10 = (uint)uVar9;
      pauVar11 = param_1;
      if ((~uVar10 & 0x1c) != 0) {
        uVar9 = (ulonglong)(((uint)(uVar9 >> 2) & 0x3fffffff) + 1 & 7);
        do {
          *(undefined4 *)*pauVar11 = 0;
          pauVar11 = (undefined1 (*) [16])(*pauVar11 + 4);
          uVar9 = uVar9 - 1;
        } while (uVar9 != 0);
      }
      if (0x1b < uVar10) {
        do {
          *pauVar11 = (undefined1  [16])0x0;
          pauVar11[1] = (undefined1  [16])0x0;
          pauVar11 = pauVar11 + 2;
        } while (pauVar11 != (undefined1 (*) [16])(*param_1 + (uVar8 << 2)));
      }
    }
    iVar7 = (int)((longlong)dVar16 >> 0x35);
    bVar5 = (byte)uVar6;
    *(int *)(*param_1 + (ulonglong)uVar8 * 4) = iVar7 << (bVar5 & 0x1f);
    if (uVar14 != uVar8 + 1) {
      uVar9 = (ulonglong)uVar8 * 4 + 4;
      do {
        *(int *)(*param_1 + uVar9) = iVar7;
        uVar9 = uVar9 + 4;
      } while (uVar14 * 4 != uVar9);
    }
    if (uVar12 == 0) {
      param_1 = (undefined1 (*) [16])0x1;
    }
    bVar4 = bVar5 & 7;
    uVar13 = (ulonglong)(uVar6 >> 3);
    uVar15 = (longlong)dVar16 & 0x3fffffffffffff;
    uVar9 = uVar15 << bVar4 & 0xffffffffffffff |
            (ulonglong)(byte)(~(-1 << bVar4) & (*param_1)[uVar13]);
    if (bVar4 < 3) {
      if (bVar4 != 2) {
        uVar9 = uVar9 | (ulonglong)(byte)(-2 << (bVar5 + 5 & 7) & (*param_1)[uVar13 + 6]) << 0x30;
      }
    }
    else {
      bVar5 = bVar5 + 6 & 7;
      (*param_1)[uVar13 + 7] =
           (byte)(uVar15 >> (0x36 - bVar5 & 0x3f)) |
           ((byte)(*param_1)[uVar13 + 7] >> bVar5) << bVar5;
    }
    (*param_1)[uVar13] = (char)uVar9;
    (*param_1)[uVar13 + 1] = (char)(uVar9 >> 8);
    (*param_1)[uVar13 + 2] = (char)(uVar9 >> 0x10);
    (*param_1)[uVar13 + 3] = (char)(uVar9 >> 0x18);
    (*param_1)[uVar13 + 4] = (char)(uVar9 >> 0x20);
    (*param_1)[uVar13 + 5] = (char)(uVar9 >> 0x28);
    (*param_1)[uVar13 + 6] = (char)(uVar9 >> 0x30);
  }
  return;
}

