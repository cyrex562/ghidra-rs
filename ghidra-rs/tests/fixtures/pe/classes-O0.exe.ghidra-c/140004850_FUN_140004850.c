
void FUN_140004850(longlong param_1,longlong param_2)

{
  longlong local_20;
  
  local_20 = *(longlong *)(param_1 + 8);
  while (param_2 != local_20) {
    local_20 = local_20 + -4;
    FUN_1400035c0(local_20);
    FUN_1400046a0();
  }
  *(longlong *)(param_1 + 8) = param_2;
  return;
}

