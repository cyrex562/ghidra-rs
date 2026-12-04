
byte FUN_14000e920(undefined8 param_1,uint param_2,undefined8 param_3,undefined8 param_4,
                  longlong param_5)

{
  byte bVar1;
  int iVar2;
  undefined8 local_a8 [3];
  undefined4 local_90;
  undefined8 local_88;
  longlong local_80;
  ulonglong local_78;
  
  local_a8[0] = 0x20474343;
  local_90 = 3;
  local_80 = param_5;
  local_78 = (ulonglong)param_2;
  local_88 = param_4;
  iVar2 = (**(code **)(param_5 + 0x88))
                    (local_a8,*(undefined8 *)(param_5 + 0x70),*(undefined8 *)(param_5 + 0x80),
                     param_5 + 0x58);
  if (iVar2 == 0) {
    bVar1 = 5;
  }
  else if (iVar2 == 4) {
    bVar1 = (param_2 & 3) == 2 | 6;
  }
  else if (iVar2 == 1) {
    bVar1 = 8;
  }
  else {
    bVar1 = (param_2 & 3) == 2 ^ 3;
  }
  return bVar1;
}

