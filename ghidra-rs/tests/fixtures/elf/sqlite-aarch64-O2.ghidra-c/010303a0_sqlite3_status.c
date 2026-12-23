
undefined8 sqlite3_status(uint param_1,undefined4 *param_2,undefined4 *param_3,int param_4)

{
  undefined8 uVar1;
  undefined8 uVar2;
  
  if (param_1 < 10) {
    uVar1 = (&DAT_0111a548)[param_1];
    if (param_4 != 0) {
      (&DAT_0111a548)[param_1] = (&sqlite3Stat)[param_1];
    }
    uVar2 = 0;
    *param_2 = (int)(&sqlite3Stat)[param_1];
    *param_3 = (int)uVar1;
  }
  else {
    uVar2 = 0x15;
    sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x57a6,&DAT_01004379);
  }
  return uVar2;
}

