
void FUN_140004380(undefined8 param_1,longlong param_2,longlong param_3,undefined8 param_4)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  
  puVar1 = (undefined8 *)FUN_1400035c0(param_4);
  puVar2 = (undefined8 *)FUN_1400035c0(param_2);
  FUN_140012c40(puVar1,puVar2,(param_3 - param_2 >> 2) << 2);
  return;
}

