
void FUN_140004620(longlong param_1,longlong param_2)

{
  longlong local_28;
  
  local_28 = FUN_140003b00(param_1);
  while (param_2 != local_28) {
    FUN_1400040d0(param_1);
    local_28 = local_28 + -4;
    FUN_1400035c0(local_28);
    FUN_1400046a0();
  }
  FUN_140003b20(param_1,local_28);
  return;
}

