
float2 __cdecl add_f16(float2 param_1,float2 param_2)

{
  short sVar1;
  uint uVar2;
  byte bVar3;
  int iVar4;
  uint uVar5;
  ushort uVar6;
  uint uVar7;
  uint uVar8;
  ushort uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  ushort in_XMM0_Wa;
  ushort in_XMM1_Wa;
  
  uVar2 = (uint)in_XMM0_Wa;
  uVar6 = in_XMM0_Wa & 0x7fff;
  uVar9 = in_XMM1_Wa & 0x7fff;
  uVar10 = (uint)in_XMM0_Wa;
  if ((ushort)(uVar9 + 0x8400) < 0x8401 || (ushort)(uVar6 + 0x8400) < 0x8401) {
    if (0x7c00 < uVar6) {
      uVar2 = uVar10 | 0x200;
      goto LAB_14002b5d3;
    }
    if ((((0x7c00 < uVar9) || (uVar6 == 0x7c00)) || (uVar9 == 0x7c00)) ||
       ((uVar6 == 0 || (uVar9 == 0)))) goto LAB_14002b5d3;
  }
  uVar7 = uVar10;
  uVar11 = (uint)in_XMM1_Wa;
  if (uVar6 < uVar9) {
    uVar7 = (uint)in_XMM1_Wa;
    uVar11 = uVar10;
  }
  uVar10 = uVar7 >> 10 & 0x1f;
  uVar2 = uVar11 >> 10 & 0x1f;
  uVar7 = uVar7 & 0x3ff;
  uVar11 = uVar11 & 0x3ff;
  if (uVar10 == 0) {
    sVar1 = 0xf;
    if ((ushort)uVar7 != 0) {
      for (; (ushort)((ushort)uVar7 >> sVar1) == 0; sVar1 = sVar1 + -1) {
      }
    }
    bVar3 = ((byte)sVar1 ^ 0xf) + 0x1b;
    uVar7 = uVar7 << (bVar3 & 0x1f);
    uVar10 = 1 - (bVar3 & 0x1f);
  }
  if (uVar2 == 0) {
    sVar1 = 0xf;
    if ((ushort)uVar11 != 0) {
      for (; (ushort)((ushort)uVar11 >> sVar1) == 0; sVar1 = sVar1 + -1) {
      }
    }
    bVar3 = ((byte)sVar1 ^ 0xf) + 0x1b;
    uVar11 = uVar11 << (bVar3 & 0x1f);
    uVar2 = 1 - (bVar3 & 0x1f);
  }
  uVar8 = uVar7 << 3 | 0x2000;
  uVar12 = uVar11 << 3 | 0x2000;
  uVar2 = uVar10 - uVar2;
  if (uVar2 == 0) {
    uVar5 = uVar12;
  }
  else {
    uVar5 = 1;
    if (uVar2 < 0x10) {
      uVar5 = (uVar11 << 3 & 0xffff | 0x2000) >> ((byte)uVar2 & 0x1f) |
              (uint)((short)(uVar12 << (-(byte)uVar2 & 0xf)) != 0);
    }
  }
  if ((short)(in_XMM1_Wa ^ in_XMM0_Wa) < 0) {
    uVar6 = (short)uVar8 - (short)uVar5;
    uVar8 = CONCAT22((short)((uVar7 << 3) >> 0x10),uVar6);
    if (uVar6 == 0) goto LAB_14002b5d3;
    uVar2 = (uint)uVar6;
    if (0x1fff < uVar2) goto LAB_14002b577;
    uVar9 = 0xf;
    if (uVar6 != 0) {
      for (; uVar6 >> uVar9 == 0; uVar9 = uVar9 - 1) {
      }
    }
    iVar4 = (uVar9 ^ 0xf) - 2;
    uVar8 = uVar8 << ((byte)iVar4 & 0x1f);
    uVar10 = uVar10 - iVar4;
  }
  else {
    uVar8 = uVar8 + uVar5;
    if ((uVar8 & 0x4000) != 0) {
      uVar8 = (uVar8 & 0xffff) >> 1 | uVar5 & 1;
      uVar10 = uVar10 + 1;
    }
LAB_14002b577:
    if (0x1e < (int)uVar10) goto LAB_14002b5d3;
  }
  if ((int)uVar10 < 1) {
    uVar2 = (uVar8 & 0xffff) >> (4U - (char)uVar10 & 0x1f);
  }
  else {
    uVar2 = uVar8 & 7;
  }
LAB_14002b5d3:
  return (float2)uVar2;
}

