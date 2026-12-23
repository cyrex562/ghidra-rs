
undefined1 __cdecl __extenddfxf2(float10 *param_1,double param_2)

{
  ulonglong uVar1;
  undefined1 auVar2 [16];
  ushort uVar3;
  undefined4 in_EDX;
  int iVar4;
  double dVar5;
  ulonglong uVar6;
  undefined8 in_XMM1_Qb;
  
  dVar5 = ABS(param_2);
  if ((uint)((longlong)dVar5 + 0xfff0000000000000U >> 0x35) < 0x3ff) {
    uVar3 = (ushort)((ulonglong)dVar5 >> 0x34) + 0x3c00;
    uVar6 = (longlong)param_2 << 0xb | 0x8000000000000000;
  }
  else if ((uint)((ulonglong)dVar5 >> 0x34) < 0x7ff) {
    if (dVar5 == 0.0) {
      uVar6 = 0;
      uVar3 = 0;
    }
    else {
      uVar1 = 0x3f;
      if (dVar5 != 0.0) {
        for (; (ulonglong)dVar5 >> uVar1 == 0; uVar1 = uVar1 - 1) {
        }
      }
      uVar6 = (longlong)dVar5 << ((byte)(uVar1 ^ 0x3f) & 0x3f) | 0x8000000000000000;
      in_EDX = (undefined4)uVar1;
      uVar3 = 0x3c01 - ((short)(uVar1 ^ 0x3f) + 0x75U & 0x7f) |
              (ushort)((ulonglong)dVar5 >> ((byte)uVar1 & 0x3f)) ^ 1;
    }
  }
  else {
    uVar6 = (longlong)param_2 << 0xb | 0x8000000000000000;
    uVar3 = 0x7fff;
  }
  auVar2._8_8_ = in_XMM1_Qb;
  auVar2._0_8_ = param_2;
  iVar4 = movmskpd(in_EDX,auVar2);
  *(ulonglong *)param_1 = uVar6;
  *(ushort *)((longlong)param_1 + 8) = uVar3 | (ushort)(iVar4 << 0xf);
  return (char)param_1;
}

