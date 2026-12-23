
undefined8 sqlite3VdbeFinishMoveto(long param_1)

{
  undefined8 uVar1;
  int local_4;
  
  uVar1 = sqlite3BtreeTableMoveto
                    (*(undefined8 *)(param_1 + 0x30),*(undefined8 *)(param_1 + 0x50),0,&local_4);
  if ((int)uVar1 == 0) {
    if (local_4 == 0) {
      uVar1 = 0;
      *(undefined1 *)(param_1 + 3) = 0;
      *(undefined4 *)(param_1 + 0x20) = 0;
    }
    else {
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x142fd,&DAT_01004379);
      uVar1 = 0xb;
    }
  }
  return uVar1;
}

