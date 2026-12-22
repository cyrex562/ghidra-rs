
ulong sqlite3_sleep(int param_1)

{
  int iVar1;
  ulong uVar2;
  
  uVar2 = sqlite3_initialize();
  if ((int)uVar2 != 0) {
    return 0;
  }
  if (vfsList != 0) {
    iVar1 = (**(code **)(vfsList + 0x70))(vfsList,param_1 * 1000);
    uVar2 = (ulong)(uint)(iVar1 / 1000);
  }
  return uVar2;
}

