
void sqlite3RowidConstraint(undefined8 *param_1,undefined4 param_2,undefined8 *param_3)

{
  undefined8 uVar1;
  undefined8 uVar2;
  
  if (*(short *)((long)param_3 + 0x34) < 0) {
    uVar1 = sqlite3MPrintf(*param_1,"%s.rowid",*param_3);
    uVar2 = 0xa13;
  }
  else {
    uVar1 = sqlite3MPrintf(*param_1,"%s.%s",*param_3,
                           *(undefined8 *)
                            ((long)*(short *)((long)param_3 + 0x34) * 0x10 + param_3[1]));
    uVar2 = 0x613;
  }
  sqlite3HaltConstraint(param_1,uVar2,param_2,uVar1,0xfffffff9,2);
  return;
}

