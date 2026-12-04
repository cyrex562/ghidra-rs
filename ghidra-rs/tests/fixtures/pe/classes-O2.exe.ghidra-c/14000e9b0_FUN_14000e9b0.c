
undefined8 FUN_14000e9b0(ULONG_PTR param_1)

{
  ULONG_PTR local_10;
  
  *(undefined8 *)(param_1 + 0x30) = 0;
  *(undefined8 *)(param_1 + 0x38) = 0;
  *(undefined8 *)(param_1 + 0x20) = 0;
  *(undefined8 *)(param_1 + 0x28) = 0;
  *(undefined8 *)(param_1 + 0x10) = 0;
  *(undefined8 *)(param_1 + 0x18) = 0;
  local_10 = param_1;
  RaiseException(0x20474343,0,1,&local_10);
  return 5;
}

