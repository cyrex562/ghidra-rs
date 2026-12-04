
void FUN_1400350f0(ulonglong param_1,ulonglong param_2)

{
  short sVar1;
  ushort uVar2;
  int iVar3;
  byte bVar4;
  ushort uVar5;
  byte bVar6;
  ushort uVar7;
  ulonglong *in_RCX;
  ushort *puVar8;
  int iVar9;
  uint uVar10;
  uint uVar11;
  ulonglong uVar12;
  int iVar13;
  float fVar14;
  ulonglong uVar15;
  undefined4 extraout_XMM0_Dc;
  ulonglong extraout_XMM0_Qb;
  undefined1 in_XMM2 [16];
  
  if (param_2 == 0) {
    uVar10 = 1;
  }
  else {
    uVar5 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar5 != 0) {
      for (; uVar5 >> sVar1 == 0; sVar1 = sVar1 + -1) {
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
  uVar15 = (ulonglong)uVar10;
  switch(uVar10 >> 2) {
  case 0:
    break;
  case 1:
    fVar14 = (float)FUN_1400361c0();
    *(int *)in_RCX = (int)fVar14;
    break;
  case 2:
    fVar14 = (float)FUN_1400361c0();
    *in_RCX = (longlong)fVar14;
    break;
  case 3:
    uVar10 = FUN_1400361c0();
    uVar15 = FUN_140034f40(uVar10);
    *in_RCX = uVar15;
    *(undefined4 *)(in_RCX + 1) = extraout_XMM0_Dc;
    break;
  case 4:
    uVar10 = FUN_1400361c0();
    uVar15 = FUN_140034f40(uVar10);
    *in_RCX = uVar15;
    in_RCX[1] = extraout_XMM0_Qb;
    break;
  default:
    uVar5 = in_XMM2._0_2_;
    uVar2 = uVar5 >> 10;
    if ((~(in_XMM2[1] >> 2) & 0x1f) == 0) {
      iVar13 = 0;
    }
    else if ((uVar2 & 0x1f) == 0) {
      iVar13 = 0;
      if ((uVar5 & 0x3ff) != 0) {
        uVar2 = 0xf;
        if ((ushort)(uVar5 << 6) != 0) {
          for (; (ushort)(uVar5 << 6) >> uVar2 == 0; uVar2 = uVar2 - 1) {
          }
        }
        bVar6 = (byte)(uVar2 ^ 0xf);
        uVar7 = 0;
        if (bVar6 < 9) {
          uVar7 = uVar5 << (bVar6 + 1 & 0xf) & 0x3ff;
        }
        uVar5 = (uVar5 & 0x8000) + uVar7 + 0x3800;
        iVar13 = -0xe - (uVar2 ^ 0xf);
      }
    }
    else {
      uVar5 = uVar5 & 0x83ff | 0x3800;
      iVar13 = (uVar2 & 0x1f) - 0xe;
    }
    iVar9 = (uVar10 * 8 == iVar13) + 0xb;
    iVar13 = iVar13 - iVar9;
    iVar3 = 0;
    if (0 < iVar13) {
      FUN_140028910(param_1 & 0xffffffffffff0000 | (ulonglong)uVar5,iVar9);
      iVar3 = iVar13;
    }
    fVar14 = (float)FUN_1400361c0();
    iVar9 = (int)(short)(int)fVar14 >> 0xb;
    bVar6 = (byte)iVar3;
    *(int *)in_RCX = iVar9 << (bVar6 & 0x1f);
    if (uVar15 != 4) {
      puVar8 = (ushort *)((longlong)in_RCX + 4);
      uVar10 = (uint)(uVar15 - 8);
      if ((~uVar10 & 0x1c) != 0) {
        uVar12 = (ulonglong)(((uint)(uVar15 - 8 >> 2) & 0x3fffffff) + 1 & 7);
        do {
          *(int *)puVar8 = iVar9;
          puVar8 = puVar8 + 2;
          uVar12 = uVar12 - 1;
        } while (uVar12 != 0);
      }
      if (0x1b < uVar10) {
        do {
          *(int *)puVar8 = iVar9;
          *(int *)(puVar8 + 2) = iVar9;
          *(int *)(puVar8 + 4) = iVar9;
          *(int *)(puVar8 + 6) = iVar9;
          *(int *)(puVar8 + 8) = iVar9;
          *(int *)(puVar8 + 10) = iVar9;
          *(int *)(puVar8 + 0xc) = iVar9;
          *(int *)(puVar8 + 0xe) = iVar9;
          puVar8 = puVar8 + 0x10;
        } while (puVar8 != (ushort *)((longlong)in_RCX + uVar15));
      }
    }
    if (uVar15 == 0) {
      in_RCX = (ulonglong *)0x1;
    }
    bVar4 = (char)(bVar6 << 5) >> 5;
    uVar10 = (int)(short)(int)fVar14 & 0xfff;
    uVar5 = (ushort)(uVar10 << (bVar6 & 0x1f)) |
            (ushort)(byte)(~(-1 << (bVar6 & 0x1f)) & (byte)*in_RCX);
    if (iVar13 < 5) {
      if (-1 < (char)bVar4) {
        uVar5 = uVar5 | (ushort)(-2 << (bVar4 + 3 & 7) & *(byte *)((longlong)in_RCX + 1)) << 8;
      }
    }
    else {
      bVar4 = bVar4 & 3;
      *(byte *)((longlong)in_RCX + 2) =
           (byte)(uVar10 >> (0xc - bVar4 & 0x1f)) |
           (*(byte *)((longlong)in_RCX + 2) >> bVar4) << bVar4;
    }
    *(ushort *)in_RCX = uVar5;
  }
  return;
}

