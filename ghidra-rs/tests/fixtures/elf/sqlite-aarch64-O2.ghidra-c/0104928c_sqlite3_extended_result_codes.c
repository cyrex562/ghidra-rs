
undefined8 sqlite3_extended_result_codes(long param_1,int param_2)

{
  undefined4 uVar1;
  
  uVar1 = 0xff;
  if (param_2 != 0) {
    uVar1 = 0xffffffff;
  }
  *(undefined4 *)(param_1 + 0x54) = uVar1;
  return 0;
}

