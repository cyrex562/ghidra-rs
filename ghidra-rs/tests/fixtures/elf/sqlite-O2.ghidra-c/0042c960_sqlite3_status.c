
undefined8 sqlite3_status(uint param_1,undefined4 *param_2,undefined4 *param_3,int param_4)

{
  undefined8 uVar1;
  long lVar2;
  
  if (9 < param_1) {
    sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x57a6,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    return 0x15;
  }
  lVar2 = (long)(int)param_1 + 10;
  uVar1 = (&sqlite3Stat)[lVar2];
  if (param_4 != 0) {
    (&sqlite3Stat)[lVar2] = (&sqlite3Stat)[(int)param_1];
  }
  *param_2 = (int)(&sqlite3Stat)[(int)param_1];
  *param_3 = (int)uVar1;
  return 0;
}

