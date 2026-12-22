
undefined8 sqlite3_status64(uint param_1,undefined8 *param_2,undefined8 *param_3,int param_4)

{
  undefined8 uVar1;
  long lVar2;
  
  if (9 < param_1) {
    sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x57a6,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    return 0x15;
  }
  uVar1 = (&sqlite3Stat)[(int)param_1];
  lVar2 = (long)(int)param_1 + 10;
  *param_2 = uVar1;
  *param_3 = (&sqlite3Stat)[lVar2];
  if (param_4 != 0) {
    (&sqlite3Stat)[lVar2] = uVar1;
  }
  return 0;
}

