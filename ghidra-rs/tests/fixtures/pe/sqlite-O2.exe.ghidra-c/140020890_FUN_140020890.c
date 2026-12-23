
undefined8 FUN_140020890(longlong param_1)

{
  int *piVar1;
  
  piVar1 = (int *)(*(longlong *)(param_1 + 8) + 0x28);
  *piVar1 = *piVar1 + -1;
  return 0;
}

