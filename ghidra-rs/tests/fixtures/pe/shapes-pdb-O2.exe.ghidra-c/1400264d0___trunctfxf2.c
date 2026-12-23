
undefined1 __cdecl __trunctfxf2(float10 *param_1,float16 *param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ushort uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  
  uVar5 = *(ulonglong *)param_2;
  uVar1 = *(ulonglong *)((longlong)param_2 + 8);
  uVar6 = uVar1 & 0x7fffffffffffffff;
  uVar4 = uVar1 << 0xf | uVar5 >> 0x31;
  uVar2 = uVar4 | 0x8000000000000000;
  uVar3 = 0x7fff;
  if (uVar6 < 0x7fff000000000001 && (ulonglong)(uVar5 != 0) <= 0x7fff000000000000 - uVar6) {
    uVar3 = (ushort)(uVar6 >> 0x30);
    if ((uVar5 & 0x1ffffffffffff) < 0x1000000000001) {
      if ((uVar5 & 0x1ffffffffffff) == 0x1000000000000) {
        uVar5 = (ulonglong)((uint)uVar4 & 1);
        uVar3 = uVar3 + CARRY8(uVar2,uVar5);
        uVar4 = 0;
        if (CARRY8(uVar2,uVar5)) {
          uVar4 = 0x8000000000000000;
        }
        uVar2 = uVar2 + uVar5 | uVar4;
      }
    }
    else {
      uVar3 = uVar3 + (0xfffffffffffffffe < uVar2);
      uVar2 = uVar2 + 1;
      if (uVar2 == 0) {
        uVar2 = 0x8000000000000000;
      }
    }
    if (uVar3 == 0) {
      uVar2 = uVar2 & 0x7fffffffffffffff;
    }
  }
  *(ulonglong *)param_1 = uVar2;
  *(ushort *)((longlong)param_1 + 8) = uVar3 | (ushort)((uint)(uVar1 >> 0x3f) << 0xf);
  return (char)param_1;
}

