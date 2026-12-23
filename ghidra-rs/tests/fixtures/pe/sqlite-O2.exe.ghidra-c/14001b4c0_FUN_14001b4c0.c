
int FUN_14001b4c0(undefined8 param_1,undefined8 param_2,longlong *param_3,longlong param_4)

{
  int iVar1;
  undefined8 uVar2;
  
  uVar2 = FUN_1400020d0(param_1,param_2,param_3,param_4);
  iVar1 = 0;
  if (((int)uVar2 == 0) && (DAT_14011e840 != 0)) {
    iVar1 = (**(code **)(DAT_14011e840 + 0x70))(DAT_14011e840,(int)param_1 * 1000);
    iVar1 = iVar1 / 1000;
  }
  return iVar1;
}

