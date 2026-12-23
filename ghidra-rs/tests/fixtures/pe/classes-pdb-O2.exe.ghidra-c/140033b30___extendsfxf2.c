
undefined1 __cdecl __extendsfxf2(float10 *param_1,float param_2)

{
  undefined1 auVar1 [16];
  ushort uVar2;
  uint in_EDX;
  int iVar3;
  float fVar4;
  ulonglong uVar5;
  undefined1 in_register_00001244 [12];
  
  fVar4 = ABS(param_2);
  if ((int)fVar4 - 0x800000U < 0x7f000000) {
    uVar2 = (ushort)((uint)fVar4 >> 0x17) + 0x3f80;
    uVar5 = ((ulonglong)(uint)fVar4 | 0xffffffffff800000) << 0x28;
  }
  else if ((uint)fVar4 < 0x7f800000) {
    if (fVar4 == 0.0) {
      uVar5 = 0;
      uVar2 = 0;
    }
    else {
      in_EDX = 0x1f;
      if (fVar4 != 0.0) {
        for (; (uint)fVar4 >> in_EDX == 0; in_EDX = in_EDX - 1) {
        }
      }
      uVar5 = (ulonglong)(uint)fVar4 << ((byte)(in_EDX ^ 0x1f) & 0x3f | 0x20) | 0x8000000000000000;
      uVar2 = 0x3f81 - ((short)(in_EDX ^ 0x1f) + 0x38U & 0x3f) |
              (ushort)((uint)fVar4 >> ((byte)in_EDX & 0x1f)) ^ 1;
    }
  }
  else {
    uVar5 = ((ulonglong)(uint)fVar4 | 0xffffffffff800000) << 0x28;
    uVar2 = 0x7fff;
  }
  auVar1._4_12_ = in_register_00001244;
  auVar1._0_4_ = param_2;
  iVar3 = movmskps(in_EDX,auVar1);
  *(ulonglong *)param_1 = uVar5;
  *(ushort *)((longlong)param_1 + 8) = uVar2 | (ushort)(iVar3 << 0xf);
  return (char)param_1;
}

