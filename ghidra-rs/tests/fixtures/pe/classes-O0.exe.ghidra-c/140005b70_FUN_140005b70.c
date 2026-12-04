
void FUN_140005b70(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  code *pcVar1;
  
  FUN_140005b50(PTR_FUN_140072060,param_2,param_3,param_4);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}

