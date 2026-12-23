
void FUN_14009a420(longlong param_1,longlong param_2)

{
  longlong local_38;
  code *pcStack_30;
  code *local_28;
  undefined8 uStack_20;
  undefined8 local_18;
  longlong local_10;
  
  if (*(longlong *)(param_2 + 0x20) != 0) {
    local_38 = 0;
    uStack_20 = 0;
    local_18 = 0;
    pcStack_30 = FUN_14009a8b0;
    local_28 = FUN_140089e40;
    *(undefined8 *)(param_2 + 0x58) = 0;
    local_10 = param_2;
    FUN_14007c190(&local_38,param_1);
  }
  return;
}

