
undefined8 sqlite3_trace(long param_1,long param_2,undefined8 param_3)

{
  undefined8 uVar1;
  undefined1 uVar2;
  
  uVar1 = *(undefined8 *)(param_1 + 0xf8);
  uVar2 = 0;
  if (param_2 != 0) {
    uVar2 = 0x40;
  }
  *(long *)(param_1 + 0xf0) = param_2;
  *(undefined8 *)(param_1 + 0xf8) = param_3;
  *(undefined1 *)(param_1 + 0x6a) = uVar2;
  return uVar1;
}

