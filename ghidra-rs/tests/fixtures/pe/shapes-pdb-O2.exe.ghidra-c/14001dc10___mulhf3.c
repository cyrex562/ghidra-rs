
float2 __cdecl __mulhf3(float2 param_1,float2 param_2)

{
  short sVar1;
  uint uVar2;
  byte bVar3;
  byte bVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  uint uVar10;
  int iVar11;
  uint in_XMM0_Da;
  ulonglong in_XMM1_Qa;
  
  uVar2 = (in_XMM0_Da & 0xffff) >> 10 & 0x1f;
  uVar6 = (uint)(in_XMM1_Qa & 0xffff);
  uVar5 = (uint)((in_XMM1_Qa & 0xffff) >> 10) & 0x1f;
  uVar7 = in_XMM0_Da & 0x3ff;
  uVar8 = uVar6 & 0x3ff;
  iVar11 = 0;
  if ((ushort)((short)uVar5 - 0x1fU) < 0xffe2 || (ushort)((short)uVar2 - 0x1fU) < 0xffe2) {
    uVar10 = in_XMM0_Da & 0x7fff;
    if ((((0x7c00 < uVar10) || (uVar6 = uVar6 & 0x7fff, 0x7c00 < uVar6)) || (uVar10 == 0x7c00)) ||
       (((uVar6 == 0x7c00 || ((short)uVar10 == 0)) || ((short)uVar6 == 0)))) goto LAB_14001de3b;
    iVar11 = 0;
    if (uVar10 < 0x400) {
      sVar1 = 0xf;
      if ((ushort)uVar7 != 0) {
        for (; (ushort)((ushort)uVar7 >> sVar1) == 0; sVar1 = sVar1 + -1) {
        }
      }
      bVar3 = ((byte)sVar1 ^ 0xf) + 0x1b;
      uVar7 = uVar7 << (bVar3 & 0x1f);
      iVar11 = 1 - (bVar3 & 0x1f);
    }
    if (uVar6 < 0x400) {
      sVar1 = 0xf;
      if ((ushort)uVar8 != 0) {
        for (; (ushort)((ushort)uVar8 >> sVar1) == 0; sVar1 = sVar1 + -1) {
        }
      }
      bVar3 = ((byte)sVar1 ^ 0xf) + 0x1b;
      uVar8 = uVar8 << (bVar3 & 0x1f);
      iVar11 = (iVar11 - (bVar3 & 0x1f)) + 1;
    }
  }
  uVar6 = ((uVar8 & 0x7ff) << 5 | 0x8000) * (uVar7 & 0xffff | 0x400);
  uVar7 = uVar6 >> 0x10;
  iVar11 = iVar11 + uVar5 + uVar2;
  iVar9 = iVar11 + -0xf;
  if ((uVar7 & 0x400) == 0) {
    uVar7 = (uint)(ushort)((short)(uVar6 >> 0x10) << 1 | (ushort)uVar6 >> 0xf);
    uVar6 = uVar6 * 2;
  }
  else {
    iVar9 = iVar11 + -0xe;
  }
  if (iVar9 < 0x1f) {
    if (iVar9 < 1) {
      if (0xf < 1U - iVar9) goto LAB_14001de3b;
      bVar3 = (byte)(1U - iVar9);
      bVar4 = -bVar3 & 0xf;
      uVar6 = (uint)((short)(uVar6 << bVar4) != 0) |
              (uVar6 & 0xffff) >> (bVar3 & 0x1f) | uVar7 << bVar4;
    }
    uVar2 = uVar6 & 0xffff;
  }
LAB_14001de3b:
  return (float2)uVar2;
}

