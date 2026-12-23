
void FUN_1400c4550(undefined8 *param_1,undefined8 param_2,undefined8 *param_3)

{
  ulonglong uVar1;
  longlong lVar2;
  longlong local_58 [2];
  undefined4 local_48;
  int local_44;
  undefined4 local_40;
  undefined2 local_3c;
  
  uVar1 = FUN_14000d060((ulonglong *)*param_3);
  local_44 = *(int *)(uVar1 + 0x18) * 100 + 100;
  local_58[0] = 0;
  local_58[1] = 0;
  local_48 = 0;
  local_40 = 0;
  local_3c = 0;
  FUN_1400058e0();
  if (0 < *(int *)(uVar1 + 0x18)) {
    lVar2 = 0;
    do {
      FUN_1400058e0();
      lVar2 = lVar2 + 1;
    } while (lVar2 < *(int *)(uVar1 + 0x18));
  }
  FUN_1400c4630(param_1,local_58);
  return;
}

