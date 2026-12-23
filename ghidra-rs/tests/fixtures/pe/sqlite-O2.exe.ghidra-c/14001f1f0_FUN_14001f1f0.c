
undefined8 FUN_14001f1f0(longlong param_1,longlong param_2,int param_3,longlong *param_4)

{
  undefined8 uVar1;
  
  *param_4 = 0;
  if (0 < *(longlong *)(param_1 + 0x58)) {
    if ((*(longlong *)(param_1 + 0x48) == 0) &&
       (uVar1 = FUN_14001f680(param_1,0xffffffffffffffff), (int)uVar1 != 0)) {
      return uVar1;
    }
    if (param_3 + param_2 <= *(longlong *)(param_1 + 0x50)) {
      *param_4 = param_2 + *(longlong *)(param_1 + 0x48);
      *(int *)(param_1 + 0x3c) = *(int *)(param_1 + 0x3c) + 1;
    }
  }
  return 0;
}

