
void FUN_140007b90(longlong param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  code *pcVar1;
  longlong lVar2;
  
  lVar2 = FUN_140038b30();
  *(int *)(lVar2 + 8) = *(int *)(lVar2 + 8) + 1;
  lVar2 = FUN_140007a40(param_1,param_2,param_3);
  *(undefined8 *)(lVar2 + 8) = 1;
  FUN_1400113c0(lVar2 + 0x60);
  FUN_140007be0(lVar2,param_2,param_3,param_4);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}

