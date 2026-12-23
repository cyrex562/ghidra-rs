
float2 __cdecl __sqrth(float2 param_1)

{
  ushort uVar1;
  bool bVar2;
  float2 fVar3;
  undefined4 extraout_EAX;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  ushort uVar7;
  float fVar8;
  float fVar9;
  
  uVar4 = (uint)(ushort)param_1;
  uVar7 = (ushort)param_1 >> 10;
  if ((ushort)(uVar7 - 0x1f) < 0xffe2) {
    fVar8 = __extendhfsf2(param_1);
    bVar2 = uVar4 == 0x7c00 || fVar8 == 0.0;
    fVar3 = (float2)CONCAT31((int3)((uint)extraout_EAX >> 8),bVar2);
    if (bVar2) {
      return fVar3;
    }
    if (0x7c00 < uVar4) {
      return fVar3;
    }
    fVar8 = __extendhfsf2(param_1);
    fVar8 = fVar8 * 1024.0;
    __truncsfhf2(fVar8);
    uVar4 = (uint)fVar8 & 0xffff;
    uVar7 = (SUB42(fVar8,0) >> 10) - 10;
  }
  uVar6 = uVar4 << 5 | 0xffff8000;
  if ((uVar7 & 1) != 0) {
    uVar6 = (uVar4 & 0x7ff) << 4;
  }
  uVar5 = (uVar6 & 0xffff) * (uint)*(ushort *)(&DAT_00439938 + (uVar4 >> 4 & 0x7f) * 2) >> 0x10;
  uVar5 = (((0xc000 - (*(ushort *)(&DAT_00439938 + (uVar4 >> 4 & 0x7f) * 2) * uVar5 >> 0x10) &
            0xffff) * uVar5 >> 0x10) - 1 & 0xffff) >> 3;
  uVar4 = uVar5 * uVar5 + uVar6 * -0x40 + uVar5;
  uVar1 = (ushort)uVar4;
  fVar3 = (float2)(uVar7 * 0x200 + 0x1e00 & 0xfc00 |
                  (short)((uVar4 & 0xffff) >> 0xf) + (short)uVar5 & 0x3ffU);
  uVar7 = (short)uVar5 + uVar1 + 1;
  if (uVar7 != 0) {
    fVar8 = __extendhfsf2(fVar3);
    fVar9 = __extendhfsf2((float2)(((uVar7 ^ uVar1) & 0x8000) + 1));
    fVar3 = __truncsfhf2(fVar8 + fVar9);
  }
  return fVar3;
}

