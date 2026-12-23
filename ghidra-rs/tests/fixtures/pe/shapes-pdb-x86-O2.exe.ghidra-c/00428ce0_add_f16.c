
float2 __cdecl add_f16(float2 param_1,float2 param_2)

{
  short sVar1;
  ushort uVar2;
  uint uVar3;
  byte bVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  ushort uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  short local_1c;
  
  uVar3 = (uint)(ushort)param_1;
  uVar11 = (uint)(ushort)param_2;
  uVar6 = uVar3 & 0x7fff;
  uVar9 = uVar11 & 0x7fff;
  if ((uVar9 - 0x7c00 & 0xffff) < 0x8401 || (uVar6 - 0x7c00 & 0xffff) < 0x8401) {
    if (0x7c00 < uVar6) {
      uVar3 = uVar3 | 0x200;
      goto LAB_00428f5a;
    }
    if (0x7c00 < uVar9) goto LAB_00428f5a;
    if (uVar6 == 0x7c00) {
      uVar3 = (uint)(ushort)param_1;
      goto LAB_00428f5a;
    }
    if (((uVar9 == 0x7c00) || ((ushort)uVar6 == 0)) || ((ushort)uVar9 == 0)) goto LAB_00428f5a;
  }
  uVar10 = uVar11;
  if ((ushort)uVar6 < (ushort)uVar9) {
    uVar10 = uVar3;
    uVar3 = uVar11;
  }
  uVar11 = uVar10 & 0x3ff;
  uVar6 = uVar3 & 0x3ff;
  uVar9 = uVar3 >> 10 & 0x1f;
  uVar3 = uVar10 >> 10 & 0x1f;
  if (uVar9 == 0) {
    sVar1 = 0xf;
    uVar8 = (ushort)uVar6;
    if (uVar8 != 0) {
      for (; uVar8 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    bVar4 = 0x1f;
    if (uVar8 != 0) {
      bVar4 = (byte)sVar1;
    }
    bVar4 = (bVar4 ^ 0xf) + 0x1b;
    uVar6 = uVar6 << (bVar4 & 0x1f);
    uVar9 = 1 - (bVar4 & 0x1f);
  }
  if (uVar3 == 0) {
    sVar1 = 0xf;
    uVar8 = (ushort)uVar11;
    if (uVar8 != 0) {
      for (; uVar8 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    bVar4 = 0x1f;
    if (uVar8 != 0) {
      bVar4 = (byte)sVar1;
    }
    bVar4 = (bVar4 ^ 0xf) + 0x1b;
    uVar11 = uVar11 << (bVar4 & 0x1f);
    uVar3 = 1 - (bVar4 & 0x1f);
  }
  uVar10 = uVar6 << 3 | 0x2000;
  uVar12 = uVar11 << 3 | 0x2000;
  uVar3 = uVar9 - uVar3;
  if (uVar3 == 0) {
    uVar7 = uVar12;
  }
  else {
    uVar7 = 1;
    if (uVar3 < 0x10) {
      local_1c = (short)(uVar12 << (-(byte)uVar3 & 0xf));
      uVar7 = (uVar11 << 3 & 0xffff | 0x2000) >> ((byte)uVar3 & 0x1f) | (uint)(local_1c != 0);
    }
  }
  if ((short)((ushort)param_2 ^ (ushort)param_1) < 0) {
    uVar8 = (short)uVar10 - (short)uVar7;
    uVar10 = CONCAT22((short)((uVar6 << 3) >> 0x10),uVar8);
    if (uVar8 == 0) goto LAB_00428f5a;
    uVar3 = (uint)uVar8;
    if (0x1fff < uVar3) goto LAB_00428eff;
    uVar2 = 0xf;
    if (uVar8 != 0) {
      for (; uVar8 >> uVar2 == 0; uVar2 = uVar2 - 1) {
      }
    }
    iVar5 = (uVar2 ^ 0xf) - 2;
    uVar10 = uVar10 << ((byte)iVar5 & 0x1f);
    uVar9 = uVar9 - iVar5;
  }
  else {
    uVar10 = uVar10 + uVar7;
    if ((uVar10 & 0x4000) != 0) {
      uVar9 = uVar9 + 1;
      uVar10 = (uVar10 & 0xffff) >> 1 | uVar7 & 1;
    }
LAB_00428eff:
    if (0x1e < (int)uVar9) goto LAB_00428f5a;
  }
  if ((int)uVar9 < 1) {
    uVar3 = (uVar10 & 0xffff) >> (4U - (char)uVar9 & 0x1f);
  }
  else {
    uVar3 = uVar10 & 7;
  }
LAB_00428f5a:
  return (float2)uVar3;
}

