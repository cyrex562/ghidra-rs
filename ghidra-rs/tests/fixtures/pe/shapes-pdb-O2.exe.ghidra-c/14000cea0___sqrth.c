
float2 __cdecl __sqrth(float2 param_1)

{
  bool bVar1;
  ushort uVar2;
  float2 fVar3;
  undefined8 extraout_RAX;
  ushort uVar4;
  ulonglong uVar5;
  uint uVar6;
  uint uVar7;
  float2 in_XMM0_Wa;
  float2 extraout_XMM0_Wa;
  float fVar8;
  float fVar9;
  
  uVar5 = (ulonglong)(ushort)in_XMM0_Wa;
  uVar4 = (ushort)in_XMM0_Wa >> 10;
  if ((ushort)(uVar4 - 0x1f) < 0xffe2) {
    fVar8 = __extendhfsf2(in_XMM0_Wa);
    bVar1 = fVar8 == 0.0;
    fVar3 = (float2)CONCAT71((int7)((ulonglong)extraout_RAX >> 8),
                             in_XMM0_Wa == FLOAT_UNKNOWN || bVar1);
    if (in_XMM0_Wa == FLOAT_UNKNOWN || bVar1) {
      return fVar3;
    }
    if (0x7c00 < (ushort)in_XMM0_Wa) {
      return fVar3;
    }
    fVar8 = __extendhfsf2((float2)CONCAT71((int7)(uVar5 >> 8),bVar1));
    __truncsfhf2(fVar8 * 1024.0);
    uVar4 = ((ushort)extraout_XMM0_Wa >> 10) - 10;
    in_XMM0_Wa = extraout_XMM0_Wa;
  }
  uVar7 = (uint)(ushort)in_XMM0_Wa << 5 | 0xffff8000;
  if ((uVar4 & 1) != 0) {
    uVar7 = ((ushort)in_XMM0_Wa & 0x7ff) << 4;
  }
  uVar6 = (uVar7 & 0xffff) *
          (uint)*(ushort *)(&DAT_14002d858 + (ulonglong)((ushort)in_XMM0_Wa >> 4 & 0x7f) * 2) >>
          0x10;
  uVar6 = (((0xc000 - (*(ushort *)(&DAT_14002d858 + (ulonglong)((ushort)in_XMM0_Wa >> 4 & 0x7f) * 2)
                       * uVar6 >> 0x10) & 0xffff) * uVar6 >> 0x10) - 1 & 0xffff) >> 3;
  uVar7 = uVar6 * uVar6 + uVar7 * -0x40 + uVar6;
  uVar2 = (ushort)uVar7;
  fVar3 = (float2)(uVar4 * 0x200 + 0x1e00 & 0xfc00 |
                  (short)((uVar7 & 0xffff) >> 0xf) + (short)uVar6 & 0x3ffU);
  uVar4 = (short)uVar6 + uVar2 + 1;
  if (uVar4 != 0) {
    fVar3 = (float2)((uVar4 ^ uVar2) & 0x8000 | 1);
    fVar8 = __extendhfsf2(fVar3);
    fVar9 = __extendhfsf2(fVar3);
    fVar3 = __truncsfhf2(fVar9 + fVar8);
  }
  return fVar3;
}

