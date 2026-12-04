
void FUN_140007be0(longlong param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  code *pcVar1;
  
  FUN_140007990((ulonglong *)(param_1 + 0x60));
  FUN_140005ba0(*(undefined **)(param_1 + 0x28),param_2,param_3,param_4);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}

