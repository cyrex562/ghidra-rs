
undefined8 FUN_140020700(longlong param_1,longlong param_2)

{
  undefined8 uVar1;
  
  uVar1 = 0xb;
  if (param_2 <= **(longlong **)(param_1 + 8)) {
    **(longlong **)(param_1 + 8) = param_2;
    uVar1 = 0;
  }
  return uVar1;
}

