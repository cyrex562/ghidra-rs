
ulonglong FUN_14001ded0(ulonglong param_1,uint param_2)

{
  short sVar1;
  uint uVar2;
  byte bVar3;
  uint uVar4;
  uint uVar5;
  ushort uVar6;
  uint uVar7;
  ushort uVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  int iVar12;
  
  uVar11 = (uint)param_1;
  uVar2 = (uVar11 & 0xffff) >> 10 & 0x1f;
  uVar4 = (param_2 & 0xffff) >> 10 & 0x1f;
  uVar6 = ((ushort)param_2 ^ (ushort)param_1) & 0x8000;
  uVar7 = uVar11 & 0x3ff;
  uVar9 = param_2 & 0x3ff;
  iVar12 = 0;
  if ((ushort)((short)uVar4 - 0x1fU) < 0xffe2 || (ushort)((short)uVar2 - 0x1fU) < 0xffe2) {
    uVar11 = uVar11 & 0x7fff;
    if (0x7c00 < uVar11) {
      return param_1 & 0xffffffffffff0000 | (ulonglong)(ushort)((ushort)param_1 | 0x200);
    }
    uVar5 = param_2 & 0x7fff;
    if (0x7c00 < uVar5) {
      return param_1 & 0xffffffffffff0000 | (ulonglong)(ushort)((ushort)param_2 | 0x200);
    }
    sVar1 = (short)uVar5;
    if ((uVar11 != 0x7c00) && (sVar1 = (short)uVar11, uVar5 != 0x7c00)) {
      if (((short)uVar11 == 0) || ((short)uVar5 == 0)) goto LAB_14001e0f5;
      iVar12 = 0;
      if (uVar11 < 0x400) {
        sVar1 = 0xf;
        if ((ushort)uVar7 != 0) {
          for (; (ushort)((ushort)uVar7 >> sVar1) == 0; sVar1 = sVar1 + -1) {
          }
        }
        bVar3 = ((byte)sVar1 ^ 0xf) + 0x1b;
        uVar7 = uVar7 << (bVar3 & 0x1f);
        iVar12 = 1 - (bVar3 & 0x1f);
      }
      if (uVar5 < 0x400) {
        sVar1 = 0xf;
        if ((ushort)uVar9 != 0) {
          for (; (ushort)((ushort)uVar9 >> sVar1) == 0; sVar1 = sVar1 + -1) {
          }
        }
        bVar3 = ((byte)sVar1 ^ 0xf) + 0x1b;
        uVar9 = uVar9 << (bVar3 & 0x1f);
        iVar12 = (iVar12 - (bVar3 & 0x1f)) + 1;
      }
      goto LAB_14001e022;
    }
    if (sVar1 == 0) {
      return param_1 & 0xffffffffffff0000 | 0x7e00;
    }
  }
  else {
LAB_14001e022:
    uVar11 = ((uVar9 & 0x7ff) << 5 | 0x8000) * (uVar7 & 0xffff | 0x400);
    uVar7 = uVar11 >> 0x10;
    iVar12 = iVar12 + uVar4 + uVar2;
    iVar10 = iVar12 + -0xf;
    if ((uVar7 & 0x400) == 0) {
      uVar7 = (uint)(ushort)((short)(uVar11 >> 0x10) << 1 | (ushort)uVar11 >> 0xf);
      uVar11 = uVar11 * 2;
    }
    else {
      iVar10 = iVar12 + -0xe;
    }
    if (iVar10 < 0x1f) {
      if (iVar10 < 1) {
        if (0xf < 1U - iVar10) goto LAB_14001e0f5;
        bVar3 = (byte)(1U - iVar10);
        uVar8 = (ushort)(uVar7 >> (bVar3 & 0x1f));
        uVar11 = (uint)((short)(uVar11 << (-bVar3 & 0xf)) != 0) |
                 (uVar11 & 0xffff) >> (bVar3 & 0x1f) | uVar7 << (-bVar3 & 0xf);
      }
      else {
        uVar8 = (ushort)(iVar10 << 10) | (ushort)uVar7 & 0x3ff;
      }
      uVar8 = (uVar8 + 1) - (ushort)((uVar11 & 0xffff) < 0x8001);
      uVar6 = uVar6 | ((uVar11 & 0xffff) == 0x8000 & uVar8) + uVar8;
      goto LAB_14001e0f5;
    }
  }
  uVar6 = uVar6 | 0x7c00;
LAB_14001e0f5:
  return param_1 & 0xffffffffffff0000 | (ulonglong)uVar6;
}

