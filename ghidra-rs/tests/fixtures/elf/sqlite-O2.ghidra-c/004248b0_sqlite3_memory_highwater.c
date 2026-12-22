
undefined8 sqlite3_memory_highwater(int param_1)

{
  undefined8 uVar1;
  
  uVar1 = DAT_004db8f0;
  if (param_1 != 0) {
    DAT_004db8f0 = sqlite3Stat;
  }
  return uVar1;
}

