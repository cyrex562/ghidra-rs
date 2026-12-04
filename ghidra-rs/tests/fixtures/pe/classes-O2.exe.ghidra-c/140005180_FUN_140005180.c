
void FUN_140005180(longlong param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  code *pcVar1;
  longlong lVar2;
  
  lVar2 = FUN_1400360e0();
  *(int *)(lVar2 + 8) = *(int *)(lVar2 + 8) + 1;
  lVar2 = FUN_140005030(param_1,param_2,param_3);
  *(undefined8 *)(lVar2 + 8) = 1;
  FUN_14000e9b0(lVar2 + 0x60);
  FUN_1400051d0(lVar2,param_2,param_3,param_4);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}

