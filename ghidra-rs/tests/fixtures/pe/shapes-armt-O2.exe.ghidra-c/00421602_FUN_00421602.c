
undefined4
FUN_00421602(uint param_1,uint param_2,ushort param_3,undefined4 param_4,uint param_5,uint param_6,
            ushort param_7)

{
  uint uVar1;
  undefined4 uVar2;
  uint uVar3;
  uint uVar4;
  bool bVar5;
  
  if (((~param_3 & 0x7fff) == 0) && (param_2 != 0x80000000 || param_1 != 0)) {
    return 0xffffffff;
  }
  uVar1 = (uint)param_7;
  if (((~uVar1 & 0x7fff) == 0) && (param_6 != 0x80000000 || param_5 != 0)) {
    return 0xffffffff;
  }
  uVar3 = (uint)param_3;
  if ((param_2 == 0 && param_6 == 0) &&
      ((((param_7 | param_3) & 0x7fff) == 0 && param_1 == 0) && param_5 == 0)) {
    return 0;
  }
  bVar5 = param_1 == param_5 && param_2 == param_6;
  if (param_1 == param_5 && param_2 == param_6) {
    bVar5 = uVar3 == uVar1;
  }
  if (bVar5) {
    return 0;
  }
  uVar4 = uVar3 & 0x8000;
  if (uVar4 != (param_7 & 0x8000)) {
    uVar2 = 1;
    if ((short)param_3 < (short)param_7) {
      uVar2 = 0xffffffff;
    }
    return uVar2;
  }
  if ((param_3 & 0x8000) != 0) {
    uVar4 = 1;
  }
  uVar2 = 1;
  if (uVar4 != (uVar3 <= uVar1 &&
               (uint)(param_6 < param_2 || param_2 - param_6 < (uint)(param_5 <= param_1)) <=
               uVar3 - uVar1)) {
    uVar2 = 0xffffffff;
  }
  return uVar2;
}

