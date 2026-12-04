
void FUN_140003160(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  code *pcVar1;
  
  FUN_140003140(PTR_FUN_14006f060,param_2,param_3,param_4);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}

