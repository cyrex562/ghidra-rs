
undefined1  [16] FUN_180021f08(ulonglong param_1,ulonglong param_2)

{
  bool bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ushort uVar4;
  ushort uVar5;
  undefined1 auVar6 [16];
  
  uVar3 = ~(param_2 & 0x7fffffffffffffff);
  uVar2 = param_1 >> 0x31 | param_2 << 0xf | 0x8000000000000000;
  if (uVar3 < 0x8001000000000000 && !CARRY8(uVar3 + 0x7fff000000000000,(ulonglong)(param_1 == 0))) {
    uVar4 = 0x7fff;
    uVar3 = uVar2;
    goto LAB_180021f7c;
  }
  uVar4 = (ushort)((param_2 & 0x7fffffffffffffff) >> 0x30);
  if ((param_1 & 0x1ffffffffffff) < 0x1000000000001) {
    if ((param_1 & 0x1ffffffffffff) == 0x1000000000000) {
      uVar3 = param_1 >> 0x31 & 1;
      bVar1 = CARRY8(uVar2,uVar3);
      uVar2 = uVar2 + uVar3;
      goto LAB_180021f60;
    }
  }
  else {
    bVar1 = 0xfffffffffffffffe < uVar2;
    uVar2 = uVar2 + 1;
LAB_180021f60:
    if (bVar1) {
      uVar4 = uVar4 + 1;
    }
    uVar3 = 0x8000000000000000;
    if (!bVar1) {
      uVar3 = 0;
    }
    uVar2 = uVar3 | uVar2;
  }
  uVar3 = uVar2 & 0x7fffffffffffffff;
  if (uVar4 != 0) {
    uVar3 = uVar2;
  }
LAB_180021f7c:
  uVar5 = 0;
  if (0x7fffffffffffffff < param_2) {
    uVar5 = 0x8000;
  }
  auVar6._8_2_ = uVar4 | uVar5;
  auVar6._0_8_ = uVar3;
  auVar6._10_6_ = 0;
  return auVar6;
}

