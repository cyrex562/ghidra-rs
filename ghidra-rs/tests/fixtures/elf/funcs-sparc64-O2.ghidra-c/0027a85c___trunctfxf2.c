
/* WARNING: Removing unreachable block (ram,0x0027a85c) */
/* WARNING: Removing unreachable block (ram,0x0027a9b0) */

ulonglong *
__trunctfxf2(undefined8 param_1,undefined8 param_2,ulonglong param_3,ulonglong param_4,
            ulonglong *param_5)

{
  bool bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ushort uVar5;
  ushort uVar6;
  undefined1 local_res7ef;
  
  *(ulonglong *)((ulonglong)&local_res7ef | 8) = param_4;
  uVar4 = *(ulonglong *)((ulonglong)&local_res7ef | 8);
  uVar2 = param_3 & 0x7fffffffffffffff;
  bVar1 = uVar2 < 0x7fff000000000001;
  if (uVar2 == 0x7fff000000000000) {
    bVar1 = uVar4 == 0;
  }
  uVar3 = uVar4 >> 0x31 | param_3 << 0xf | 0x8000000000000000;
  if (bVar1) {
    uVar5 = (ushort)(uVar2 >> 0x30);
    if ((uVar4 & 0x1ffffffffffff) < 0x1000000000001) {
      if ((uVar4 & 0x1ffffffffffff) == 0x1000000000000) {
        uVar2 = 0;
        uVar4 = uVar3 + (uVar4 >> 0x31 & 1);
        uVar5 = (uVar4 < uVar3) + uVar5;
        if (uVar4 < uVar3) {
          uVar2 = 0x8000000000000000;
        }
        uVar3 = uVar2 | uVar4;
      }
    }
    else {
      uVar3 = uVar3 + 1;
      uVar5 = (uVar3 == 0) + uVar5;
      if (uVar3 == 0) {
        uVar3 = 0x8000000000000000;
      }
    }
    if (uVar5 == 0) {
      uVar3 = uVar3 & 0x7fffffffffffffff;
    }
  }
  else {
    uVar5 = 0x7fff;
  }
  uVar6 = 0x8000;
  if (param_3 < 0x8000000000000000) {
    uVar6 = 0;
  }
  *param_5 = uVar3;
  *(ushort *)(param_5 + 1) = uVar5 | uVar6;
  return param_5;
}

