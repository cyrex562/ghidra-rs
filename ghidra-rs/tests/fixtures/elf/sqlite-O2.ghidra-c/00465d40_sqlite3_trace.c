
undefined8 sqlite3_trace(long param_1,long param_2,undefined8 param_3)

{
  undefined8 uVar1;
  
  uVar1 = *(undefined8 *)(param_1 + 0xf8);
  *(long *)(param_1 + 0xf0) = param_2;
  *(undefined8 *)(param_1 + 0xf8) = param_3;
  *(char *)(param_1 + 0x6a) = (param_2 != 0) << 6;
  return uVar1;
}

