
float2 __sqrth(float2 param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  float2 fVar5;
  
  uVar4 = (uint)((ushort)param_1 >> 10);
  if (uVar4 - 0x1f < 0xffffffe2) {
    if ((float)param_1 == 0.0) {
      return param_1;
    }
    if (param_1 == FLOAT_UNKNOWN) {
      return FLOAT_UNKNOWN;
    }
    if (0x7c00 < (ushort)param_1) {
      return FLOAT_UNKNOWN;
    }
    param_1 = (float2)((float)param_1 * 1024.0);
    uVar4 = ((ushort)param_1 >> 10) - 10;
  }
  uVar1 = (uint)(ushort)param_1 << 5 | 0xffff8000;
  if ((uVar4 & 1) != 0) {
    uVar1 = ((ushort)param_1 & 0x7ff) << 4;
  }
  uVar2 = (uVar1 & 0xfff0) *
          (uint)*(ushort *)(&DAT_140026808 + (ulonglong)((ushort)param_1 >> 4 & 0x7f) * 2) >> 0x10;
  uVar3 = ((0xc000 - (uVar2 * *(ushort *)
                               (&DAT_140026808 + (ulonglong)((ushort)param_1 >> 4 & 0x7f) * 2) >>
                     0x10) & 0xffff) * uVar2 >> 0x10) - 1 >> 3 & 0x1fff;
  uVar2 = uVar3 * uVar3 + uVar1 * -0x40 + uVar3;
  uVar1 = uVar3 + uVar2 + 1;
  fVar5 = (float2)((short)uVar4 * 0x200 + 0x1e00U & 0xfc00 |
                  (short)uVar3 + (short)((uVar2 & 0x8000) >> 0xf) & 0x3ffU);
  if ((uVar1 & 0xffff) != 0) {
    fVar5 = (float2)((float)fVar5 + (float)(float2)(((ushort)uVar1 ^ (ushort)uVar2) & 0x8000 | 1));
  }
  return fVar5;
}

